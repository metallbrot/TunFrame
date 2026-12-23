# TunFrame

TunFrame is a benchmarking framework for evaluating DNS tunneling detection methods against adversarial evasion techniques. It runs an isolated DNS environment in Docker, generates benign and tunnel traffic, feeds every query and response to the detectors under test, and measures how well and how early they detect the tunnel and how much data leaks before they do.

> Developed as part of the bachelor's thesis *"Evaluating adversarial evasion of DNS Tunneling Detection"*.

## What a run does

```text
setup → peacetime → benign-only window → tunnel replay window → DNSExfiltrator configurations → evaluation
```

- **Peacetime** replays benign traffic; whatever a detector flags becomes part of its allowlist.
- **Benign-only window** replays benign traffic only: every alarm is a false positive, so it measures each detector's false positive rate without adversarial load.
- **Tunnel replay window** replays a recorded tunnel pcap alongside the benign traffic.
- **DNSExfiltrator configurations** exfiltrate a file live with a modified [DNSExfiltrator](documentation/dnsexfiltrator.md), one window per configuration (baseline, parameter sweeps, attacker profiles), alongside the benign traffic.
- **Evaluation** reports per window and detector the domain-level confusion matrix, precision, recall, F1, FPR, and the volume that leaked before the first alarm (Exact ULV, DLV and LV for DNSExfiltrator, Paxson ULV, DLV and LV for tunnel replays).

All traffic is presented as that of one company network: stub clients in `172.16.0.0/16`, one internal resolver, and a monitor on the link between them. Recorded pcaps are rewritten to these addresses beforehand, so the tunnel shares its host with a benign client, and every query the resolver would have answered from its cache is marked. See [Network model](documentation/network-model.md).

Every phase is optional. A live dashboard follows the run, and every run ends with a static report.

## Prerequisites

- Python ≥ 3.9
- Docker with Docker Compose
- `tcprewrite` (part of tcpreplay: `brew install tcpreplay` or `apt install tcpreplay`) on the host, for `scripts/pcap_remap.py`, which fits recorded pcaps into the [network model](documentation/network-model.md)
- Optional: `editcap` (part of Wireshark) on the host, so later windows continue the benign pcap after the part replayed in peacetime

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp example_config.yaml config.yaml
```

Then:

1. Put your pcaps (benign traffic, optionally a tunnel recording) into `pcaps/`. Then fit them into the network model and use the resulting `*__remapped.pcap` files in `config.yaml` (see [Remapping](documentation/network-model.md#remapping)):

   ```bash
   python3 scripts/pcap_remap.py --benign pcaps/benign.pcap --tunnel pcaps/tunnel.pcap tunnel.com
   ```

2. For DNSExfiltrator runs, put the files to exfiltrate into `docker/dnsexfiltrator-client/data/` (e.g. `synthetic_cc_data_100.csv`).
3. Add your detectors under `detection/detectors/<name>/detector.py` (see [Adding a detector](#adding-a-detector)) and install their packages with `python3 scripts/install_detectors.py`.
4. Optionally provide a global allowlist, e.g. the Tranco list in `allowlists/`.
5. Edit `config.yaml` (see [Configuration](documentation/configuration.md)).

**Replay speed:** keep `traffic.benign.pps` and `traffic.tunnel.pps` unset (or `0`), so tcpreplay replays every pcap with its original timing. A fixed packet rate erases the timing of the capture (bursts, pauses, query–response gaps) that timing-based detectors and the Paxson bound measure, distorts which queries count as cached, and changes how much traffic a window holds, so per-hour figures such as FP / h no longer describe the original traffic. Use `pps` only to speed up a quick functional test, not for results (see [Replay speed](documentation/configuration.md#replay-speed)).

## Running

```bash
python3 main.py                     # runs the experiment described in config.yaml (next to main.py)
python3 main.py my_config.yaml      # runs another config file
python3 scripts/dashboard.py        # live dashboard on http://127.0.0.1:8050 (second terminal)
```

Results go to `results/<name>_<timestamp>/`: one JSON file per window, the run state, the live metrics, the logs, charts and `report.html` (see [Output](documentation/output.md)).

Tests (no Docker needed):

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests
```

## Adding a detector

Create `detection/detectors/ManyNames/detector.py` with a subclass of `Detector`:

```python
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain, extract_subdomain_string


class ManyNames(Detector):
    """Alarms on a registered domain with more than 300 different subdomains."""

    def __init__(self):
        super().__init__()
        self.names = {}  # all state lives on the instance

    def detect(self, logline: dict):
        domain = get_registered_domain(logline)
        names = self.names.setdefault(domain, set())
        names.add(extract_subdomain_string(logline))
        if len(names) > 300:
            self.alarms.add(domain)
```

Then add the directory name to `detectors.active` in `config.yaml`:

```yaml
detectors:
  active: ["ManyNames"]
```

- Packages the detector needs go into `detection/detectors/<name>/requirements.txt`; `python3 scripts/install_detectors.py` installs them into the same virtual environment. A detector whose packages are missing is skipped after a confirmation (see [Requirements](documentation/detectors.md#requirements)).
- `detect()` is called for every DNS query and response. Raise an alarm by adding the registered domain to `self.alarms`; TunFrame does the allowlisting, timing and metrics.
- **Every window starts with a newly initialised detector:** TunFrame runs `__init__` again, so nothing learned in peacetime or an earlier window carries over, except the allowlist.

[Writing a detector](documentation/detectors.md#writing-a-detector) has the full rules, the available fields and helpers, and how to try a detector without Docker. The [Feature extraction API](documentation/feature-extraction.md) lists every helper function and has a template to adapt.

## Documentation

| Page | Contents |
| --- | --- |
| [Architecture](documentation/architecture.md) | Docker services, networks, the simulated DNS hierarchy |
| [Network model](documentation/network-model.md) | The modelled company network: vantage point, pcap remapping, shadow cache, limits |
| [Run lifecycle](documentation/run-lifecycle.md) | Every phase and window, how windows end, dashboard controls |
| [Configuration](documentation/configuration.md) | Every `config.yaml` key, validation, examples |
| [DNSExfiltrator](documentation/dnsexfiltrator.md) | The modified exfiltration tool and how TunFrame drives it |
| [Detectors and metrics](documentation/detectors.md) | Writing a detector, its lifecycle, every metric |
| [Feature extraction API](documentation/feature-extraction.md) | The interface for detectors: helper functions and a template |
| [Dashboard and report](documentation/dashboard.md) | The live dashboard and `report.html` |
| [Output](documentation/output.md) | The run directory and the results files |
| [Development](documentation/development.md) | Project structure, tests, adding a tunneling tool |

## Credits

The exfiltration tool is [DNSExfiltrator](https://github.com/Arno0x/DNSExfiltrator) by Arno0x, as modified by Kristijan Žiža for Žiža, K., Tadić, P. & Vuletić, P., *DNS exfiltration detection in the presence of adversarial attacks and modified exfiltrator behaviour*, Int. J. Inf. Secur. (2023), <https://doi.org/10.1007/s10207-023-00723-w>, and further adapted for TunFrame. Please cite the paper if you use the tool.
