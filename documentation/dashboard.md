# Dashboard and report

## Live dashboard

```bash
python3 scripts/dashboard.py                              # http://127.0.0.1:8050
python3 scripts/dashboard.py --results ./results --port 8051
```

Without `--results` the results directory comes from `output.logdir` in `config.yaml`. The dashboard listens on `127.0.0.1` only, answers only requests addressed to `127.0.0.1:<port>` or `localhost:<port>`, and lists every run directory, so earlier runs stay browsable. It switches to a newly started run unless an older run was picked in the run selector (picking the newest run follows new runs again). Dark is the default theme; use the toggle or `?theme=light`.

The data comes from the run directory (see [Output](output.md)): `run.json` for state and results, `metrics.jsonl` for live metrics, which `main.py` writes every two seconds (DNS rates and record details from the collector log, transfer progress from the DNSExfiltrator server log, CPU and memory from `docker stats` every six seconds, and per interval the lines the protocol filter dropped (`rules.pv`: protocol violations, `rules.bl`: lines of blocked domains) and the lines with a suspicious feature (`rules.sf`)).

### Views

**Tunnel replays and DNSExfiltrator are shown separately.** They carry different payloads, sizes and durations, and their leakage is measured differently, so no chart, mean, ranking or comparison mixes them. The switch *Tunnel replays / DNSExfiltrator* in the header of detection results, heatmap, detectors, configuration ranking, compare, Paxson bound by domain and leakage over false alarms chooses which windows these cards cover; it applies to all of them at once. Until one is picked, the dashboard shows the DNSExfiltrator windows once one has finished, the replays before that. The switch is hidden in runs with only one kind. Sweeps only have DNSExfiltrator windows. The list of all configurations shows both kinds, without aggregates.

- **Warnings:** a banner above the key figures for run warnings such as a missing pcap; while `main.py` waits for the answer, it says to answer in the console.
- **Key figures:** status and phase, running time, estimated end (from the average length of finished windows, plus the latest possible end; with `until_finished` windows there is no latest end, and the estimate appears once a tunnel window has finished), window `i / n`, DNSExfiltrator transfer progress, DNS queries per second and the tunnel share.
- **Current configuration:** the running window with its parameters and progress; all windows (status, how each ended, tunnel queries, uploaded volume (Exact or Paxson) and exfiltration rate, F1 per detector; FPR for the benign-only window) in an expandable list.
- **DNS traffic:** queries per second over the run, with window boundaries, in two panels on the same time axis: all queries, and tunnel queries on their own scale (with their share of all queries), so changes in the small tunnel rate stay visible.
- **CPU and memory:** per container and of `main.py`. A container appears once it runs; the DNSExfiltrator containers only exist from the first DNSExfiltrator configuration on.
- **Detection results:** any metric (the [leaked volumes](#leaked-volumes), F1, precision, recall, FPR, runtime) per window and detector, as bars or a table. Default: LV. DNSExfiltrator windows are grouped by origin: baseline, each sweep, profiles.
- **Heatmap:** detector × window for any of these metrics.
- **Detectors**, with a *Wartime / Benign-only* switch in runs with a benign-only window:
  - *Wartime:* a ranking of all detectors over the finished tunnel windows of the chosen kind: mean leaked volumes, mean F1, precision, recall and FPR, in how many windows the detector flagged a tunnel domain, and total runtime. By default highest mean F1 first, then the smallest leaked volume. Click a column header to sort, again to reverse. Selecting a detector shows the same means as key figures, precision/recall/F1 per window, ULV, DLV and LV per window, and its full per-window table.
  - *Benign-only:* the benign-only window's length and how it ended, queries, benign registered domains, where the allowlists came from, lowest and mean FPR; per detector its FPR in the benign-only window, its FPR with the global allowlist only (*FPR global AL*) and without any allowlist (*FPR no AL*), its mean FPR over the finished tunnel windows of the chosen kind and the change, falsely flagged and TN domains, false-alarm domains per hour, allowlist size and up to ten falsely flagged domains (the full list is in the window's json). Sortable by every numeric column, lowest benign-only FPR first by default. The card opens on this view until the first tunnel window has finished; a benign-only run has only this view.
- **Configuration ranking:** which tunnel window leaked the most data: leaked volumes and F1 as means over the detectors, how many detectors flagged it, exfiltration rate, file size (DNSExfiltrator only), tunnel queries, window length and how it ended. Largest mean LV first. Click a column to sort; the first click puts the most evasive windows first. Selecting a configuration (its row, or the list below the ranking) shows its status, how it ended and a link to its json; means over the detectors, uploaded volume, exfiltration rate, tunnel queries and window length as key figures; its parameters, with the baseline's value next to each one that differs (tunnel replays: the pcap); precision/recall/F1 and ULV, DLV and LV per detector; and its full per-detector table. Each kind of window keeps its own selection.
- **Compare:** two detectors or two tunnel windows of the chosen kind side by side.
  - *Two detectors:* per metric (leaked volumes, F1, precision, recall, FPR, runtime) both means, in how many windows each was better, and which has the better mean; a bar chart of one metric per window with both detectors; and a table of every window with both values per metric (the better one in bold) and which detector did better there (metrics won, F1 decides a draw).
  - *Two configurations* (e.g. two profiles): the windows' uploaded volume, exfiltration rate, tunnel queries, file size, length and how many detectors flagged them; per metric which configuration was harder for the detectors (lower F1, precision or recall, larger leaked volume) and for how many; the chart per detector; and a table per detector with the harder configuration in bold.
  Pick A and B in the two lists (⇄ swaps them); each mode keeps its own choice, *Two configurations* one per kind.
- **Paxson bound by domain:** every tunnel domain of every finished window of the chosen kind with its [Paxson bound](detectors.md#paxson-bound) and the parts from names, types and timing, queries, bound per query, rate (first to last query to the domain), active time, the bound over the net file bytes (DNSExfiltrator windows) and the letter-case setting. Largest bound first; click a column to sort. The top 20 rows are shown, the rest on request.
- **Leakage over false alarms:** a leaked volume (LV by default) over the false positive rate; lower left is better. By default one point per detector (mean volume over mean FPR); *Per configuration* shows one point per detector and window instead (recall per window is almost always 0 or 1, which is why the old recall-over-FPR view piled up on its edges). The x axis fits the data.
- **Sweeps:** any metric over each sweep's parameter values, ordered from noisy (left) to stealthy (right) and evenly spaced: `throttle`, `throttle_random`, `dilution` and `domain_count` ascending, `label_max_size` descending (longest label first), `encoding` base32 → hex → base32map (falling entropy), `file` from the largest to the smallest file (once its window has run). Other parameters keep their configured order. The report's sweep charts use the same order.
- **DNS breakdown and records:** response codes, the most queried registered domains (tunnel domains marked), and, benign vs. tunnel, the shares of query types, answer record types, query name lengths and subdomain entropy, plus average query and response sizes. Hovering a bar shows that bin's count and its share of the side; the legend gives each side's total. Name length (10 characters per bin, 250 and longer in the last) and entropy (0.5 bits per character) are continuous axes, labelled at regular steps.
- **Logs:** the run log and the DNSExfiltrator server and client output of the run (cleared at every run start, copied into the run directory at its end, so a finished run shows its own output).

#### Leaked volumes

What crossed the tunnel before a detector's alarm, in bytes. How it is measured depends on the window, and the name says which it is:

| | DNSExfiltrator window | Tunnel replay |
| --- | --- | --- |
| Uplink | **Exact ULV**: decoded file bytes | **Paxson ULV**: Paxson bound of the queries |
| Downlink | **Exact DLV**: 0, the server's answers carry no data | **Paxson DLV**: Paxson bound of the responses |
| Total | **Exact LV** = Exact ULV + Exact DLV | **Paxson LV** = Paxson ULV + Paxson DLV |

Single values (one detector in one window) are shown with *Exact* (green) or *Paxson* (amber) next to the number in the detailed tables. Exact is the true value, Paxson an upper bound: a smaller Paxson value means that less leaked, a larger one does not prove that more did. In charts and the heatmap the tooltip names the measure.

*Mean ULV*, *Mean DLV* and *Mean LV* run over the windows of the chosen kind only, so they are either all Exact or all Paxson. The [report](#static-report) keeps Exact and Paxson apart too. Every aggregated figure has *Mean* (or *Total*) in its name. A missing value shows as `–`. Runs recorded before Exact DLV existed are shown by the same rules. The shares of the transfer and the raw byte counts are in the window files only (see [Detectors and metrics](detectors.md#leakage)).

Charts with many windows keep enough room per window for its bars and its (rotated) label and scroll sideways instead of squeezing the labels into each other; names cut with … show in full on hover. Sweep values are labelled at every n-th point once they would overlap.

The benign-only window is never part of the tunnel views (results, heatmap, wartime ranking, configuration ranking, Paxson ranking, leakage over false alarms, sweeps). A benign-only run hides the views that need tunnel traffic.

### Controls

*Skip configuration* and *Stop run* (see [Run lifecycle](run-lifecycle.md#dashboard-controls)) ask for confirmation and write `control.json` into the running run's directory, which is the dashboard's only write. Requests carry a token embedded in the page and are only accepted from the dashboard's own origin.

### HTTP API

The page uses a small JSON API, which also serves scripts that follow a run. All routes answer only requests addressed to `127.0.0.1:<port>` or `localhost:<port>`. `<run>` is the name of a run directory.

| Method and route | Returns |
| --- | --- |
| `GET /api/runs` | All runs, newest first: id, name, status, mode, phase, start, last update, finished and planned window counts |
| `GET /api/run/<run>` | The run's `run.json`, plus `has_report` and the server time |
| `GET /api/run/<run>/log?offset=<n>` | Up to 64 KB of `run.log` from byte `n` (`-1` or omitted: the tail), as `{offset, size, text}` |
| `GET /api/run/<run>/metrics?offset=<n>` | Complete `metrics.jsonl` samples from byte `n`, as `{offset, size, samples}` |
| `GET /api/run/<run>/toollog?which=server\|client&offset=<n>` | DNSExfiltrator server or client output: the live log while the run is going, the copy in the run directory afterwards |
| `GET /runs/<run>/<path>` | A file of the run directory (`.html`, `.json`, `.png`, `.log`), e.g. `report.html` or `configs/baseline.json` |
| `POST /api/run/<run>/control` | Body `{"action": "skip_config"}` or `{"action": "stop_run"}`; needs the page's token in `X-TunFrame-Token` and a local `Origin`. Only for a running run (`409` otherwise) |

## Static report

At the end of every run `main.py` writes `report.html` and its charts into the run directory. Rebuild them for any run directory with

```bash
python3 -m detection.report_charts results/<run>
```

The report has the same dark/light toggle as the dashboard and contains:

- run status, start, end and git commit,
- the **benign-only baseline** (if the run had a benign-only window): per detector its benign-only FPR, its FPR with the global allowlist only and without allowlist, mean FPR with tunnel traffic and the change, FP and TN domains, false alarms per hour, allowlist size and example false alarms,
- the **detector comparison** (means over the tunnel windows, ordered by mean F1, then the leaked volume),
- the **configuration ranking** (as in the dashboard),
- all windows with status, reason, how they ended, their traffic, Paxson bound and exfiltration rate,
- charts in `charts/`, each as `<name>.png` (light) and `<name>-dark.png`: bars and heatmaps per metric, leakage over false alarms (mean Exact LV and mean Paxson LV over mean FPR), and F1 and Exact LV over each sweep. Bars and heatmaps grow with the number of windows so every label keeps its room; a chart wider than the page is shown at full size and scrolls sideways in its card,
- one table per detector with all its tunnel windows.

Charts need `matplotlib`; without it the report is written without them.
