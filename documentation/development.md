# Development

## Project structure

```text
TunFrame/
├── main.py                        # Controller: setup, phases, windows, evaluation, results
├── example_config.yaml            # Template for config.yaml (config.yaml itself is not versioned)
├── requirements.txt               # TunFrame's packages (detectors have their own requirements.txt)
├── config/
│   ├── dns_config_generator.py    # BIND configs and rndc keys from the templates
│   ├── network_model.py           # Settings and addresses of the network model, cache limits of the resolver
│   └── templates/                 # resolver, root and TLD named.conf templates
├── detection/
│   ├── capture.py                 # Reads pcaps; merges the per-interface traffic captures of a window
│   ├── detector_requirements.py   # Checks the packages a detector declares
│   ├── evaluate.py                # Detector loading, peacetime and wartime loops, allowlists
│   ├── exfil_payload.py           # Decodes DNSExfiltrator traffic: init, data, dilution, net volume
│   ├── paxson_bound.py            # Paxson bound: upper bound on the bytes tunnel queries (and responses) can carry
│   ├── reporting.py               # Run directory: run.json, run.log, configs/
│   ├── monitoring.py              # Live metrics (metrics.jsonl) and dashboard control requests
│   ├── shadow_cache.py            # Marks queries the resolver would have answered from its cache; check against BIND
│   ├── report_charts.py           # Charts and report.html of a run
│   ├── wire.py                    # Parses the raw DNS message the collector adds (exact labels, types, RDLENGTH, EDNS)
│   ├── detector_base/
│   │   ├── detector_base.py       # Detector base class and metrics
│   │   ├── feature_extraction.py  # Helpers for DNS-collector events, registered domains
│   │   ├── metrics.py             # TPR / FPR helpers
│   │   └── readfile.py            # Follows the DNS-collector JSON log
│   └── detectors/                 # One directory per detection method (only MarkAll is versioned)
├── docker/
│   ├── docker-compose.yml         # Resolver, simulated root/TLD, collector, replayer, DNSExfiltrator
│   ├── dnsexfiltrator-client/     # Client source and image; data/ holds the files to exfiltrate
│   ├── dnsexfiltrator-server/     # Server image; volume/ holds the server script
│   ├── dnsexfiltrator-tests/      # Protocol test suites for the tool
│   ├── dns-collector/             # Collector config; logs/ holds dnslogs.json
│   └── pcap-replayer/             # tcpreplay and tcpdump image; its entrypoint sets up replay0 and the collector's interface
├── documentation/                 # This documentation
├── tests/                         # pytest suite (no Docker needed)
└── scripts/
    ├── dashboard.py               # Live dashboard (http://127.0.0.1:8050)
    ├── dashboard_static/          # Dashboard page, styles and charts
    ├── pcap_remap.py              # Rewrites recorded pcaps into the network model, before a run
    ├── install_detectors.py       # Installs the packages the detectors declare
    └── validate_paxson_bound.py   # Paxson bound vs. known payload of DNSExfiltrator windows
```

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests
```

The suite runs without Docker. Run it after every change to `main.py`, `detection/` or `scripts/`.

| Module | Covers |
| --- | --- |
| `test_detector_base.py` | Confusion counts, leakage volumes, allowlist, `reset()`, feature helpers |
| `test_detector_requirements.py` | Checking a detector's `requirements.txt`, skipping detectors with missing packages, the confirmation, `install_detectors.py` (pip is mocked) |
| `test_wartime_evaluation.py` | Peacetime and wartime evaluation, stop reasons, malformed names, subdomain case, FPR without allowlist |
| `test_rules.py` | Lossless query names, protocol filter and domain block (`tunnel_blocked`), suspicious features and the predetector modes |
| `test_log_reader.py` | Collector log reader; timer and transfer-complete window ends, which catch up with the log first; a dashboard stop, which does not |
| `test_config.py` | `config.yaml` validation: DNSExfiltrator configurations, durations, replays, pcaps |
| `test_watchers.py` | Phase timers, transfer and process-end watchers, transfer progress |
| `test_docker_commands.py` | Container commands and the generated BIND configuration (Docker is mocked) |
| `test_exfil_volume.py` | DNSExfiltrator net volume, ULV/DLV shares, Paxson bound per window |
| `test_paxson_bound.py` | The Paxson bound itself (`detection/paxson_bound.py`) |
| `test_wire.py` | Raw DNS message parser (`detection/wire.py`) on packets built with dnspython (EDNS, NULL, TXT, unknown types, SVCB, compression, truncation, dotted labels), names and types restored from it, eTLD+1 without URL parsing, reverse DNS zones (/24, /48) |
| `test_data_channels.py` | Bytes per data channel and the downlink (C2) Paxson bound per window and detector |
| `test_capture.py` | Merging the per-interface traffic captures (`detection/capture.py`) |
| `test_collector_setup.py` | The collector's interfaces: entrypoint of the replayer (with a fake `ip`), compose file |
| `test_pcap_remap.py` | Roles, exclusions, warnings, host selection, address allocation, rewriting and its checks, command line |
| `test_shadow_cache.py` | Shadow cache rules, validation against BIND's query log, cache filter, paired ablation |
| `test_reproducibility.py` | Same results as before the network model when it is switched off (`tests/data/before_network_model.json`) |
| `test_network_model_run.py` | A whole run of `main.py` with Docker mocked: remapping, shadow cache, manifest, no duplicates |
| `test_docker_integration.py` | Opt-in, real containers: a replayed packet is logged once, tunnel queries do not leave for the internet |
| `test_run_report.py` | Run directory, `run.json`, `run.log`, charts, `report.html`, metrics, dashboard controls |
| `test_dashboard.py` | Dashboard server: run listing, control endpoint protection, log chunks |
| `test_wartime_wiring.py` | Order of the Docker orchestration steps in `main.py`, checked on its source |

The dashboard server tests bind a local port and are skipped where that is not permitted. Tests that rewrite pcaps need `tcprewrite` and are skipped without it.

After a change to `docker/`, the BIND templates or the collector configuration, also run the tests against real containers. They start and stop TunFrame's containers, so no run may be active:

```bash
TUNFRAME_DOCKER_TESTS=1 python3 -m pytest tests/test_docker_integration.py
```

After a run with DNSExfiltrator windows, check the bound against the known payload:

```bash
python3 scripts/validate_paxson_bound.py results/<run>
```

It prints the bound I, the file bytes that crossed the tunnel P (`tunnel_net_up_bytes`), I/P and both rates per window, and exits non-zero if I < P anywhere: the encrypted archive is incompressible, so a bound below it is a bug.

## DNSExfiltrator test suites

`docker/dnsexfiltrator-tests/` holds two suites from the protocol review of the tool:

```bash
cd docker/dnsexfiltrator-tests
python3 -m unittest test_contract_differential -v   # 22 contract tests
python3 test_phase_d_fixes.py                        # 5 checks of the fixes
```

Both are self-contained Python re-implementations of the client and server logic; they do not run the C# client or the server script. They were written before base64 was removed and before the sequence number moved into its own label, so they model that earlier protocol. See the suite's [README](../docker/dnsexfiltrator-tests/README.md).

## Dependencies

`tldextract` is pinned in both `requirements.txt` and `docker/dnsexfiltrator-server/requirements.txt`: the Public Suffix List snapshot bundled with that version defines the registered domains (eTLD+1) used for ground truth, allowlists, alarms and the server's domain check. Change both pins together. The [reverse-zone rule](detectors.md#registered-domains) on top of it exists only in `split_name()`.

The BIND and DNS-collector images in `docker/docker-compose.yml` are pinned by digest, so every run uses the same resolver and collector versions (the git commit in `run_info` identifies them). To update, pull the new image, take its digest from `docker image inspect --format '{{index .RepoDigests 0}}' <image>`, replace it in the compose file and rerun a short experiment.

`pyppmd` is pinned for the [Paxson bound](detectors.md#paxson-bound): the PPMd implementation determines the compressed sizes. Its version is stored in every window file (`metadata.paxson_bound.versions`). `dnspython` (`requirements-dev.txt`) only builds the DNS messages of the tests.

Packages of a detector do not belong in TunFrame's `requirements.txt` but in the detector's own, see [Requirements](detectors.md#requirements). `packaging` reads those files.

On the host: `tcprewrite` (tcpreplay) to rewrite the pcaps, see [Network model](network-model.md#remapping). Optional: `editcap` (Wireshark) to cut the peacetime part off the benign pcap, see [Run lifecycle](run-lifecycle.md#2-peacetime-optional).

## Adding a detector

See [Writing a detector](detectors.md#writing-a-detector).

## Adding a tunneling tool

Pre-recorded tunnel traffic needs no integration: replay it in a tunnel replay window (`traffic.tunnel.replay` with `traffic.tunnel.pcaps`, or `traffic.tunnel.pcap` and `traffic.tunnel.tunneling_domains` for a single pcap); several pcaps run in separate windows.

A live tool needs:

1. separate client and server images,
2. both containers in `docker/docker-compose.yml`, the client on `client-network` (querying the resolver at `172.16.0.2`), the server on `server-network` (`192.168.0.0/16`); the simulated TLD forwards the routed domains to `DNSEXFIL_SERVER_IP` in `main.py` (`192.168.4.4`), so a second live tool needs its own address there,
3. integration in `main.py` like DNSExfiltrator: its domains passed to `generate_all_configs` so they are routed to the server, a window per run of the tool with the tool's domains as ground truth, and starting and stopping the tool per window.

`traffic.tunnel.tunneling_domains` does not route anything; it only declares the domains of a replayed pcap.
