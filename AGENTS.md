# AGENTS.md

Guidance for coding agents working in this repository.

TunFrame benchmarks DNS tunneling detectors against adversarial evasion (bachelor's thesis project). A host-side controller (`main.py`) drives an isolated Docker DNS environment, replays benign/tunnel pcaps and runs a modified DNSExfiltrator live, feeds every logged query/response to the detectors, and evaluates them per window. The `documentation/` pages are the authoritative spec; read the relevant one before changing behaviour.

## Commands

```bash
source .venv/bin/activate                     # CPython 3.15 venv; keep code 3.9-compatible where it costs nothing
pip install -r requirements-dev.txt
python3 scripts/install_detectors.py          # packages of the active detectors (--dry-run; detection/detectors/<Name>/requirements.txt)
python3 -m pytest tests                       # full suite, no Docker needed
python3 -m pytest tests/test_paxson_bound.py  # one module
python3 -m pytest tests/test_config.py -k until_finished   # one test by name

python3 main.py                               # live run; needs Docker, reads ./config.yaml (unversioned; template: example_config.yaml) or the file given as argument
python3 scripts/dashboard.py                  # dashboard on 127.0.0.1:8050 (--results DIR --port N)
python3 scripts/pcap_remap.py --check --benign pcaps/<file>.pcap   # do pcaps fit the network model? without --check: writes <file>__remapped.pcap
TUNFRAME_DOCKER_TESTS=1 python3 -m pytest tests/test_docker_integration.py   # opt-in, real containers
python3 scripts/validate_paxson_bound.py results/<run>   # offline check: bound I >= decoded payload P per window
```

The only argument of `main.py` is the config file: running it starts a real experiment, so never use it as a smoke test. Run the pytest suite after every change to `main.py`, `detection/` or `scripts/`. Dashboard server tests bind a local port and skip where that is not allowed. There is no linter configured.

`docker/dnsexfiltrator-tests/` holds separate unittest suites that model an older protocol version of the tool (see its README); they are not part of `pytest tests`.

## Architecture

**Run flow** (all in the main thread of `main.py`, no detection thread): `setup → peacetime → benign-only window → tunnel replay window(s) → one window per DNSExfiltrator configuration → evaluation`. Every phase is optional. `run_setup()`, `run_peacetime_phase()`, `run_wartime_phase()` and `main()` are the entry points; each phase is bounded by a cancellable `PhaseTimer` plus watchers (`TransferWatcher`, `ProcessEndWatcher`) that set stop reasons (`timer`, `all_detected`, `transfer_complete`, `replay_complete`, `client_exited`, `user_skip`, …). Stop events live in `detection/evaluate.py` (`wartime_stop_event`, `peacetime_stop_event`, …) and are reset by `tests/conftest.py`. A timer or a finished tunnel ends a phase only after it has caught up with the log as it was at that moment (the evaluation can lag seconds behind the collector); `all_detected`, `tunnel_blocked` and dashboard requests (`request_wartime_stop()` / `request_peacetime_stop()`) end it at once.

**Network model** (`documentation/network-model.md`, settings in `config/network_model.py`): stub clients in 172.16.0.0/16, one resolver, monitor between them. `scripts/pcap_remap.py` rewrites recorded pcaps before a run (`x__remapped.pcap` plus manifest `x__remapped.json`); `main.py` never rewrites, it replays the configured files and only copies their manifests to `network_model.json` (`save_network_manifest()`). `detection/shadow_cache.py` marks cached queries (`tunframe.cached`), never removes a line, and must be flushed together with BIND (`flush_tunnel_cache()`). `detectors.cache_filter` / `Detector.drops_cached_queries` decide who drops them; `run_cache_ablation()` evaluates the same log lines again with the filter inverted. With all switches off results must equal `tests/data/before_network_model.json`.

**Data path:** the DNS-collector container writes every query/response the resolver sees (plus packets tcpreplay sends on dummy interface `replay0`) as JSON lines to `docker/dns-collector/logs/dnslogs.json`. Each line also carries the whole DNS message (`extracted.dns_payload`, collector option `extract.add-payload`), parsed by `detection/wire.py` because the collector's JSON is lossy (rdata `"-"` for NULL/unknown types, qtype `"UNKNOWN"`, unescaped labels, EDNS option data). `detection/detector_base/readfile.py` follows that file from the byte offset where each phase started (the log is cleared only at setup, never truncated mid-run). `detection/evaluate.py` loads detectors, runs the peacetime/wartime loops over the log, applies the protocol filter, allowlists and the predetector, and calls each detector's `detect()`.

**Detectors** live in `detection/detectors/<Name>/detector.py` (contents unversioned except `MarkAll`), subclass `Detector` from `detection/detector_base/detector_base.py`, and add the registered domain (`get_registered_domain()`) to `self.alarms`. `Detector.evaluate()` computes domain-level TP/FP/FN/TN per window plus leakage fields. Peacetime alarms become each detector's allowlist; before every window `Detector.reset()` runs each detector's `__init__` again (only the allowlist is kept), so all detector state must live on the instance. A detector's packages go into its own optional `requirements.txt`, never into TunFrame's; detectors with missing packages are skipped after a console confirmation (`detection/detector_requirements.py`, `confirm_skipped_detectors()`).

**Key invariants:**

- Registered domain (eTLD+1, via `tldextract` against the ICANN section of the PSL bundled with the pinned version) is the single key for ground truth, allowlists and alarms. Reverse DNS names are the one exception to eTLD+1: their key is the zone formed by the valid address labels next to the suffix, at most a /24 (`2.0.192.in-addr.arpa`) or /48 (12 nibbles under `ip6.arpa`), so `ExtractResult.domain` can contain dots; the DNSExfiltrator server lacks this rule, hence its domains must not be under `.arpa` (`validate_dnsexfil_domains()`). Always go through `split_name()` / `registered_domain()` in `feature_extraction.py`: calling `TLDExtract` directly parses the name as a URL (`:`, `/`, `?`, `#`, `@` break it). Case folding is ASCII only. `tldextract` is pinned in both `requirements.txt` and `docker/dnsexfiltrator-server/requirements.txt`; change both together.

- Every line first gets its lossless query name (`restore_raw_names()`: from the raw message, decoded as Latin-1, one character per wire byte; a line without `dns_payload` raises `MissingRawMessage` and ends the run; also sets `tunframe.qtype_num`, `tunframe.channels` and `tunframe.dotted_label`, and restores `name` and `rdata` of the response's records the same way; leak volumes and bounds read the raw message, never this text), then passes the always-on protocol filter (`detection/protocol_filter.py`: malformed packets, unassigned OPCODEs, several questions are dropped before any counter; `rules.block_after` consecutive violations block a domain for the window, all tunnel domains blocked → `tunnel_blocked`). Empty label / no registered domain → dropped everywhere. Suspicious features (`tunframe.suspicious`, `detection/predetector.py`) act per `rules.predetector.mode`: `off` (default) records only, `predetector` alarms for *every* detector (`rule_alarms`; with the default `alarm_on` the former malformed-name rule), `detector` adds the pseudo-detector `RulesSuspicious`.

- Leaked volume before the alarm: `net_up_bytes` (ULV) and `net_down_bytes` (DLV), LV is their sum. DNSExfiltrator windows are **Exact** (decoded file bytes up, 0 down; `detection/exfil_payload.py`), tunnel replays **Paxson** (the bound per direction). Report and console use only the names Exact/Paxson ULV/DLV/LV and never average the two together. The dashboard shows tunnel replays and DNSExfiltrator windows separately (one switch, `currentSource()` in `app.js`): no chart, mean, ranking or comparison mixes them. Every mean says *Mean*. Leak shares (ULV/DLV %) relate the leak to the whole volume of the window (file size, or the window's Paxson bound in replays), so a missed tunnel is 100 %. The benign-only window is excluded from all tunnel aggregates.

- `detection/paxson_bound.py` is a lossless upper bound (Paxson et al. 2013) over names, query types, classes and timing (uplink), and over response records, RCODE and timing (downlink, `net_down_bytes`); hop-by-hop fields (ID, flags, EDNS) are bounded apart (`I_hop`). `pyppmd` is pinned because it determines the numbers (`dnspython` is a test dependency only). Data channels per direction: `documentation/detectors.md#data-channels`.

**Results:** `detection/reporting.py` manages `results/<name>_<timestamp>/` (`run.json`, `run.log`, `configs/<window>.json`); `detection/monitoring.py` writes `metrics.jsonl` and reads `control.json` (dashboard skip/stop); `detection/report_charts.py` writes charts and `report.html`. `scripts/dashboard.py` + `scripts/dashboard_static/` (plain JS, no build step) serve the live dashboard from those files; it is localhost-only and its only write is `control.json`.

**Docker** (`docker/docker-compose.yml`, images pinned by digest): profile `essential` = BIND resolver (172.16.0.2), root/TLD simulators, collector, pcap-replayer; profile `dnsexfiltrator` = client (172.16.40.40) and server (192.168.4.4). BIND configs and per-run rndc keys are generated by `config/dns_config_generator.py` from `config/templates/`; only DNSExfiltrator domains are routed to the server, in `forward only` zones. The collector runs with `config.generated.yml`, which `docker/pcap-replayer/entrypoint.sh` renders from `config.yml` (one sniffer per interface; a sniffer on all interfaces logs replayed packets twice).

## Conventions

- Adding or renaming a `config.yaml` key: update `KNOWN_CONFIG_KEYS` / `RENAMED_CONFIG_KEYS` / `IGNORED_CONFIG_KEYS` in `main.py`, `example_config.yaml`, `documentation/configuration.md`, and `tests/test_config.py`.
- `tests/test_wartime_wiring.py` asserts on `main.py` source text (e.g. loop headers like `for replay in replays`, call order of Docker steps). Renaming or reordering those lines breaks it; prefer behaviour tests where Docker is not needed.
- Behaviour changes ship with the matching `documentation/*.md` update in the same commit.
- Commits use Conventional Commits with a scope: `feat(metrics): …`, `fix(main): …`, `docs: …`, `test: …`.
