# Output

Every run gets its own directory in `output.logdir`, named `<global.name>_<YYYYmmdd-HHMMSS>`:

```text
results/<name>_<timestamp>/
├── run.json              # run state, updated live: phase, progress, status and detector summary per window
├── run.log               # console log of the run
├── collector_config.yml  # the collector configuration of the run (interface, transform thresholds)
├── network_model.json    # how the replayed pcaps were rewritten into the network model, if they were
├── metrics.jsonl         # live metrics every 2 s: DNS rates, response codes, top domains, record types, transfer progress, CPU/memory
├── control.json          # requests from the dashboard (skip configuration, stop run), if any
├── exfil-server.log      # DNSExfiltrator server output of the run (copied at the end), if any
├── exfil-client.log      # DNSExfiltrator client output of the run (copied at the end), if any
├── configs/<window>.json # full results of one window
├── captures/<window>.pcap # DNS traffic of the window (and peacetime.pcap), with output.capture_pcaps
├── charts/*.png          # bars and heatmaps per metric, recall vs. FPR, sweeps; light and -dark
└── report.html           # static report with the charts and the tables behind them
```

Window files in `configs/` are named after the window: `benign_only.json`, one per tunnel replay (`tunnel_replay.json` for a single pcap, otherwise the names from `traffic.tunnel.pcaps`, by default `tunnel_replay_<pcap name>.json`), one per DNSExfiltrator configuration (`baseline.json`, `<sweep>_<parameter>_<value>.json`, `<profile>.json`), or `wartime.json` for a run without any tunnel source.

### Traffic captures

With `output.capture_pcaps: true`, `captures/` holds one pcap per window (named like its window file) and `peacetime.pcap`: the DNS traffic (port 53) the collector sniffs during that window, recorded with one tcpdump per interface in the pcap-replayer container and merged by timestamp:

- `replay0`: the benign replay and the tunnel replay as tcpreplay sent them, with the timing of the replay,
- the resolver's `client-network` interface: live tools (the DNSExfiltrator client's queries and the resolver's responses).

The resolver's recursion (`internet` network) is not part of it, as the collector's keeplist drops it too. The files are classic pcap with Ethernet headers and nanosecond timestamps, so Wireshark reads them and tcpreplay can replay them. A window skipped after its start keeps the capture up to that point. If the two interfaces' link types differ, the files are kept apart as `<window>.replay0.pcap` and `<window>.client.pcap`. Captures of long windows can be large.

A run that fails or is interrupted after setup still gets `run.json` with status `failed` or `interrupted`; windows that never started are listed with their reason.

### network_model.json

A list with the manifest of every replayed pcap that [`scripts/pcap_remap.py`](network-model.md#remapping) rewrote. Missing if none was.

| Field | Content |
| --- | --- |
| `file` | The replayed pcap |
| `seed`, `host_selection`, `fixed_host`, `exclude_hosts`, `benign_hosts` | The settings used |
| `client_network`, `resolver`, `tunnel_client` | The model's addresses |
| `benign_host` | Recorded address of the benign client that shares the address of the live DNSExfiltrator client |
| `tunnel_window_seconds` | `--window`: longest DNSExfiltrator window, clients active for less time were not eligible; 600 if not given, `null` without a benign pcap |
| `warnings` | What to keep in mind |
| `pcaps` | One entry, the recorded pcap: `status`, number of clients and servers (and of `hosts`, if clients were merged), `map` (recorded address → address in the model), `client_statistics` with the minutes each client is active and why it was excluded as benign host, `skipped_packets`, and `validation` (packets, queries, answered queries, queries unanswered in the recording) |

The file contains the recorded client addresses; keep that in mind before sharing a run directory.

## run.json

Replaced atomically, so the dashboard can read it while the run is going. Main fields:

| Field | Content |
| --- | --- |
| `status`, `status_reason` | `running`, `completed`, `interrupted` or `failed` |
| `mode` | `benign_only` for a benign-only run (no tunnel windows), otherwise `tunnel` |
| `phase`, `phase_detail`, `progress` | Current phase (`setup`, `peacetime`, `wartime`, `done`) and progress line |
| `planned_configs` | All windows in run order |
| `config_groups` | Group of every window: `Benign-only`, `Tunnel replay`, `Baseline`, the sweep name, or `Profiles`, with the sweep parameter and value |
| `configs` | One entry per finished window: status, reason, file, start and end, `dataset_statistics` (without the detail lists `paxson_groups`, `paxson_down_groups` and `dropped_names`, which stay in the window file; `paxson_group_count`, `paxson_down_group_count` and `dropped_domains` give their size), `wartime_end`, and a per-detector summary (main metrics, `fp_domains_per_hour`, `allowlist_size`, `total_alarms`, up to ten falsely flagged domains; in the benign-only window also `fpr_global_allowlist`, `fp_global_allowlist`, `fpr_no_allowlist`, `fp_no_allowlist`) |
| `current` | The running window: name, index, parameters, log offsets |
| `warnings` | Warnings shown above the run in the dashboard (e.g. a missing pcap or a skipped detector), each with `time` and `text` |
| `timing` | `replay_duration`, `dnsexfiltrator_duration`, `wartime_duration` (each `null` with `until_finished`), `peacetime_duration`, `benign_only_duration`, in seconds |
| `run_info`, `complete_config` | As in the window files |

## Window files

Each file in `configs/` contains `metadata` and `detectors`.

| Field | Content |
| --- | --- |
| `metadata.run_status` | `completed`, `interrupted`, `skipped` or `failed`, with a reason. Skipped and failed windows also get a file |
| `metadata.wartime_end` | How the window ended (`reason`: `transfer_complete`, `replay_complete`, `client_exited`, `all_detected`, `tunnel_blocked`, `timer`, `log_ended`, `interrupted`, `user_skip`, `user_stop`) and, with a watched DNSExfiltrator transfer, whether and after how many seconds it completed |
| `metadata.window_type` | `benign_only` for the benign-only window, otherwise `tunnel` |
| `metadata.experiment` | Name, description, start and end, durations, `subdomain_case`, and `rules` (`block_after`, `predetector.mode`, `predetector.alarm_on`) |
| `metadata.traffic_config` | Benign and tunnel replay settings, the window's tunneling domains and those that appeared |
| `metadata.dnsexfiltrator_config` | The exact configuration of a DNSExfiltrator window |
| `metadata.dataset_statistics` | See below |
| `metadata.run_info` | Git commit and dirty flag, Python, library and Docker versions, and `detector_libraries`: per loaded detector directory the installed versions of the packages in its [`requirements.txt`](detectors.md#requirements) |
| `metadata.complete_config` | The full `config.yaml` |
| `metadata.paxson_bound` | Parameters of the Paxson bound: compressors and their settings, time resolution, grouping, library versions, and per tunnel domain the letter-case decision with its reason (see [Detectors and metrics](detectors.md#paxson-bound)) |
| `detectors` | Per-detector results, see [Detectors and metrics](detectors.md#metrics). With the shadow cache also `cache_ablation` (`with_filter`, `without_filter`: main metrics of the [paired evaluation](network-model.md#cache-filter)) and, if the cache filter is active, `cached_lines_withheld` |

`dataset_statistics`:

- `total_loglines`, `total_queries`, `total_responses`, `unique_domains`,
- `tunnel_loglines`, `tunnel_queries`, `tunnel_responses`, `tunnel_percentage` (tunnel share of queries), `tunnel_up_bytes`, `tunnel_down_bytes` (end-to-end channels), `tunnel_up_bytes_by_channel`, `tunnel_down_bytes_by_channel` (every [data channel](detectors.md#data-channels), also the hop-by-hop ones `edns`, `records` and `rest`),
- `window_seconds`: the window's length (benign-only, tunnel replay and fallback windows),
- Dropped and flagged lines (see [Detectors and metrics](detectors.md#what-reaches-detect)): `dropped_lines`, `dropped_queries`, `dropped_tunnel_lines`, and `dropped_names`, keyed by registered domain (`(no registered domain)` for names without one), tunneling domains first, then by number of lines: `lines`, `queries`, `tunnel`, `reasons` (lines per reason: `protocol_violation`, `domain_blocked`, `non-DNS character`, `empty label`, `no registered domain`, or a feature from `rules.predetector.alarm_on` in peacetime), `auto_alarm` (the predetector flagged the domain for every detector; such lines are also counted as normal lines and enter the Paxson bound) and up to five lossless `examples`. Up to 1000 domains are kept; lines of further domains are only counted in `dropped_other_domains_lines`. The run log gets one summary line per phase (a warning if tunnel lines were dropped),
- Protocol filter: `protocol_violation_lines` (dropped for a protocol violation), `protocol_violations_by_rule` (`malformed_packet`, `opcode`, `qdcount`), `domain_blocked_lines` (dropped because their domain was blocked) and `blocked_domains` (one entry per blocked domain: `domain`, `time` (capture time of the line that triggered the block), `tunnel`, `violations` (its violating lines so far)),
- Suspicious features: `suspicious_lines` (lines with at least one feature) and `suspicious_features` (lines per feature, split into `tunnel` and `benign`),
- Paxson bound (tunnel windows): `paxson_bound_bytes` (bound of all tunnel queries), `paxson_tunnel_queries`, `paxson_one_transfer` (DNSExfiltrator: the domains carry one transfer), `tunnel_active_seconds` (first to last tunnel query), `exfil_rate_bytes_per_s`, `paxson_by_domain` (`I`, `I_name`, `I_type`, `I_class`, `I_time`, `I_hop`, `L`, clients, active seconds and rate per domain) and `paxson_groups` (one entry per client and domain: the bound and its parts, variant A or B, winning compressor per stream, `L`, `D`, `hop_queries`, case and reason), `paxson_up_hop_bound_bytes`, `paxson_hop_queries`; the downlink bound `paxson_down_bound_bytes`, `paxson_tunnel_responses`, `paxson_down_by_domain`, `paxson_down_groups` (`I`, `I_records`, `I_rcode`, `I_time`, `I_hop`, `L`), `paxson_down_hop_bound_bytes`, and `tunnel_net_down_bytes` with `tunnel_net_down_method` (`paxson_bound` in tunnel replays; `decoded`, exactly 0, in DNSExfiltrator windows); DNSExfiltrator windows also `net_rate_bytes_per_s` (`tunnel_net_up_bytes` over `tunnel_active_seconds`) and `paxson_net_ratio` (`paxson_bound_bytes` over `tunnel_net_up_bytes`, at least 1 if the bound is correct),
- Shadow cache (see [Network model](network-model.md#shadow-cache)): `cached_queries`, `tunnel_cached_queries`, `paxson_cached_filtered` (`queries` and `responses` the Paxson bound left out), `paxson_bound_ablation` (`with_filter`, `without_filter`: the bound with and without the cached-query filter), and in DNSExfiltrator windows `cache_validation`: `available`, `queries`, `precision`, `recall`, `agreement` (share of equal verdicts) and the four counts behind them (`cached_not_forwarded`, `cached_but_forwarded`, `not_cached_not_forwarded`, `not_cached_forwarded`),
- `tunnel_net_up_bytes`: the window's net volume, with `tunnel_net_method`: `decoded` (DNSExfiltrator windows: file bytes of all unique data chunks) or `paxson_bound` (tunnel replays: equal to `paxson_bound_bytes`; `net_rate_bytes_per_s` then equals `exfil_rate_bytes_per_s`),
- DNSExfiltrator windows: `tunnel_init_queries`, `tunnel_data_queries`, `tunnel_dilution_queries`, `tunnel_retried_queries`, `init_encoding`, the archive size from the init (`exfil_file_bytes`) and from the server log (`exfil_file_bytes_server`), the size of the source file (`source_file_bytes`), and `net_volume_check`: `match` when the decoded data equals the announced size, `incomplete` when the transfer did not finish in the window, `mismatch` or `unknown` otherwise.
