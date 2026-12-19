# Detectors and metrics

## Writing a detector

1. Create a directory under `detection/detectors/`, named after the method, with a `detector.py` in it. The name must be a valid Python package name (letters, digits, `_`; no `-` or spaces). Only `MarkAll` in `detection/detectors/` is versioned; your own detectors are ignored by git.
2. In `detector.py`, subclass `Detector` from [`detection/detector_base/detector_base.py`](../detection/detector_base/detector_base.py) and implement `detect(logline)`. Add the [registered domain](#registered-domains) (`get_registered_domain(logline)`) to `self.alarms` when it should raise an alarm.
3. Set up all internal state (windows, trackers, sketches, models) in `__init__`, after `super().__init__()`. `__init__` must work without arguments.
4. If the detector needs packages, list them in a `requirements.txt` next to `detector.py` and install them (see [Requirements](#requirements)).
5. Add the directory name to `detectors.active` in `config.yaml`.

```python
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain, extract_subdomain_string


class ManyNames(Detector):
    """Alarms on a registered domain with more than 300 different subdomains."""

    def __init__(self):
        super().__init__()
        self.names = {}  # registered domain -> subdomains seen in this window

    def detect(self, logline: dict):
        domain = get_registered_domain(logline)
        names = self.names.setdefault(domain, set())
        names.add(extract_subdomain_string(logline))
        if len(names) > 300:
            self.alarms.add(domain)
```

A detector that judges every line on its own needs no `__init__`; see [`MarkAll`](../detection/detectors/MarkAll/detector.py).

Only concrete `Detector` subclasses defined in `detector.py` itself are loaded; imported helper classes are ignored. Results are listed under the class name, `detectors.active` selects by directory name. A listed detector that is missing or fails to load aborts the run; without the list, every detector is loaded and failing ones are skipped with their traceback. Missing packages are handled differently, see below.

### Requirements

TunFrame and the detectors share one virtual environment, but their packages are installed separately: TunFrame's from `requirements.txt` in the repository root, a detector's from its own optional `detection/detectors/<Name>/requirements.txt`.

```bash
python3 scripts/install_detectors.py                # detectors.active of config.yaml, or all detectors without that list
python3 scripts/install_detectors.py ManyNames      # by directory name
python3 scripts/install_detectors.py --dry-run      # only show what pip would install
```

- **One resolution.** The script passes TunFrame's `requirements.txt` and the files of all chosen detectors to a single `pip install`. Installed packages that fit stay as they are; packages that contradict TunFrame's pins (`tldextract`, `pyppmd`) or another chosen detector make pip stop with an error.
- **Pin what determines the results**, e.g. the `scikit-learn` version a pickled model was trained with. The installed versions of the listed packages are stored in `run_info.detector_libraries` of every run.
- **Local packages** (e.g. a C extension in the detector's directory) are written relative to the repository root: `./detection/detectors/<Name>/<package>`.
- **Conflicting detectors** cannot share a run. Create a second virtual environment, install TunFrame and one of the detectors there, and run them separately.

At the start of a run, TunFrame compares each file with the installed packages. A detector with a missing package or a wrong version is **skipped**, and so is one that imports a module that is not installed (a package missing from its file, or a local one). The console and the dashboard name the detectors and packages, and the console asks whether to continue without them. Anything but `y` (or no interactive console) aborts the run, and so does a run with no detector left. Lines with pip options (`-r other.txt`), bare paths and bare URLs are installed but not checked at the start.

### Rules for state

Before every window TunFrame resets each detector by running its `__init__` again on an emptied instance (`Detector.reset()`, see [Lifecycle](#lifecycle)). There is no reset method to implement, but:

- **Keep state on the instance.** Mutable module or class variables (`SEEN = {}`, `class X: cache = []`) are not reset and would carry one window's traffic into the next.
- **Nothing learned in peacetime survives except the allowlist.** A detector that needs a benign baseline must load it in `__init__`, e.g. from a model trained beforehand.
- **`__init__` runs once per window**, so a model is loaded again each time. This happens before the window starts and takes none of its time.
- **Do not override `reset()` or `clear_window()`**, and do not change `self.allowlist`.
- **Use the time of the log line** (`extract_timestamp()`, whole Unix seconds, or `extract_timestamp_date()`) for time windows, not the wall clock: the evaluation can run seconds behind the traffic.
- **Keep the instance copyable** with `copy.deepcopy` (no locks, threads or open files on it): the benign-only window runs copies with smaller allowlists. A detector that cannot be copied still runs, but has no FPR for those allowlists.

### Cached queries

TunFrame marks every query the resolver would have answered from its cache (see [Shadow cache](network-model.md#shadow-cache)). By default all detectors see these lines. If the method drops them itself, like the cached query filter of Paxson et al. (§6.1), declare it on the class and TunFrame withholds them from `detect()`:

```python
class MyDetector(Detector):
    drops_cached_queries = True
```

[`detectors.cache_filter`](configuration.md#detectors) can override this for all detectors. To use the mark in another way, read `tunframe.cached`.

### Trying a detector without Docker

`main.py` always starts a real run. To check that a detector loads, alarms and resets, feed it synthetic lines from the repository root (needs `requirements-dev.txt`):

```python
from detection.evaluate import load_detectors
from tests.helpers import evt

detector = load_detectors("detection/detectors", ["ManyNames"])[0]
for i in range(301):
    detector.process_line(evt(f"n{i}.example.com"), istunnel=True)
print(detector.alarms)   # {'example.com'}

detector.reset()         # what TunFrame does before every window
print(detector.alarms, detector.names)   # set() {}
```

### Log lines

`detect()` receives one parsed DNS-collector event per query or response the resolver saw, e.g. `dns.qname` (its subdomain labels in the case set by [`global.subdomain_case`](configuration.md#global), by default as captured), `dns.qtype`, `dns.flags.qr` (response), `dns.rcode`, `dns.resource-records.an` (answers), `network.query-ip`, `dnstap.timestamp-rfc3339ns`, `tunframe.suspicious` (the suspicious features, see below), and from the raw DNS message `tunframe.qtype_num`, `tunframe.qclass_num` and `tunframe.channels` (bytes per data channel, see [Data channels](#data-channels)); the names and record data in `dns.resource-records` are restored from the raw message too (step 1 below). [`detection/detector_base/feature_extraction.py`](../detection/detector_base/feature_extraction.py) has helpers for them, among others `get_fqdn`, `get_registered_domain`, `extract_subdomain_string`, `shannon_entropy`, `is_response`, `extract_record_type`, `extract_ttl`, `extract_packet_size`, `extract_query_ip`, `extract_timestamp`, `get_txt_content`, `query_payload_bytes` and `answer_payload_bytes`.

### Registered domains

The registered domain is the eTLD+1 of a name or, for reverse DNS names, its zone (at most a /24 or /48, see below). It is computed with `tldextract` against the ICANN section of the Public Suffix List snapshot bundled with the pinned `tldextract` version (private suffixes are not suffixes); ground truth, allowlists and alarms all use this key. Only the PSL lookup on the dot-separated labels is used (`split_name()`), never tldextract's URL parsing: a query name may contain `:`, `/`, `?`, `#` or `@`, and `a:b.tunnel.com` is still a name under `tunnel.com` (URL parsing would give it no registered domain and drop it), while `a.tunnel.com/x.org` belongs to `com/x.org`. Letter case is folded for ASCII letters only (RFC 4343).

**Reverse DNS names.** `in-addr.arpa` and `ip6.arpa` are public suffixes, so the PSL rule alone would aggregate a whole /8 or /4. The zone an attacker can get delegated is typically a /24 or a /48, so `split_name()` uses that zone as the registered domain: the run of valid address labels directly left of the suffix, at most 3 under `in-addr.arpa` (decimal numbers 0–255 without leading zeros) and at most 12 under `ip6.arpa` (one hex digit each). Everything left of it is the subdomain, canonical or not. With fewer valid labels the key is shorter; without a valid label next to the suffix the PSL result stays; a bare suffix has no registered domain.

| Name | Registered domain | Subdomain |
| --- | --- | --- |
| `5.2.0.192.in-addr.arpa` | `2.0.192.in-addr.arpa` | `5` |
| `data.5.2.0.192.in-addr.arpa` | `2.0.192.in-addr.arpa` | `data.5` |
| `5.0/25.2.0.192.in-addr.arpa` (RFC 2317) | `2.0.192.in-addr.arpa` | `5.0/25` |
| `data.192.in-addr.arpa` | `192.in-addr.arpa` | `data` |
| `x.in-addr.arpa` | `x.in-addr.arpa` | (none) |
| `f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.ip6.arpa` | `b.a.9.8.7.6.5.4.3.2.1.0.ip6.arpa` | `f.e.d.c` |

A key never covers the zones below it: a ground-truth or allowlist entry `192.in-addr.arpa` does not match queries for `5.2.0.192.in-addr.arpa`, so list the /24 or /48 zones themselves.

### What reaches `detect()`

**Model.** The detectors only see traffic that a standard-conforming resolver would accept. Every line passes four steps, in this order:

1. **Lossless name.** The collector writes `dns.qname` as JSON text, which turns every byte that is not valid UTF-8 into U+FFFD (three bytes). `restore_raw_names()` ([`feature_extraction.py`](../detection/detector_base/feature_extraction.py)) takes the name from the raw DNS message instead and puts it into `dns.qname`, decoded as Latin-1: **every byte on the wire is exactly one character** (U+0000–U+00FF). The name is lossless, its length is its length on the wire, and every library can encode it. ASCII names are unchanged; a non-ASCII name appears as DNS defines it, as bytes (UTF-8 `ä` is the two characters `Ã¤`). Payload bytes, the Paxson bound and the name checks below all use this name. Letter case is ASCII only (RFC 4343): `global.subdomain_case` and the Paxson bound never change bytes 0x80–0xFF. A label that contains the byte 0x2E looks like two labels in this string; such a line gets `tunframe.dotted_label` and the labels in `tunframe.qname_labels`, counts as `non_dns_character`, and the payload bytes and the Paxson bound use its real labels.
   **Answers are treated the same way.** In every record of a response (`dns.resource-records.an`, `ns`, `ar`) `name` and `rdata` are replaced by the bytes on the wire, one Latin-1 character per byte: CNAME, NS, PTR and DNAME as the target name, MX and SRV as numbers and target name, TXT as its strings concatenated (the boundaries between strings are not kept, as in the collector's text), and every type the collector writes as `"-"` (NULL, unknown types, ...) as its raw RDATA. A, AAAA, SOA, SVCB and HTTPS keep the collector's text, which can still contain U+FFFD in the names inside SOA, SVCB and HTTPS. RDATA that breaks the format of its type is given as sent. This concerns only what detectors read: leak volumes and bounds never use this text, they read the raw message.
2. **Protocol filter** (always on, [`protocol_filter.py`](../detection/protocol_filter.py)). A line **violates the protocol** if the collector marked the packet as malformed (`dns.malformed-packet`; a truncated response, `qr` and `tc`, is exempt: its missing records are expected), if its OPCODE is 3 or 7–15 (unassigned), or if it is a standard query (OPCODE 0) with more than one question (`dns.qdcount` > 1). Such a line is **dropped before anything counts it**: no `detect()`, no window counter, no leak, no Paxson bound; only the filter's statistics record it.
   **Domain block.** Once `rules.block_after` (default 3) **consecutive** queries of a registered domain, or as many consecutive responses for it, violate the protocol, every further line of that domain is dropped for the rest of the window. A conforming query ends the query streak, a conforming response the response streak; queries and responses are counted apart, so a well-formed error response to a malformed query cannot end the streak. The block applies to every domain and in every phase (peacetime included), raises no alarm, and is lifted when the next window starts. It models a transfer **of the tool** that breaks off because the resolver keeps refusing its packets, not the behaviour of the resolver itself (a resolver answers or drops each packet on its own). When every tunneling domain of a window is blocked, the window ends with `tunnel_blocked` (see [Run lifecycle](run-lifecycle.md#how-a-window-ends)). `rules.block_after: 0` disables blocks. The run log names every blocked domain.
3. **Name rules.** Events without a query name are skipped. Names with an **empty label** (`a..b.example.com`, a leading dot; on the wire a label that starts or ends with the byte 0x2E, so it also counts as `non_dns_character`, and `predetector` mode raises its alarm instead) or **without a registered domain** (`localhost`, mDNS `….local`) are dropped for every detector, the counts and the Paxson bound.
4. **Suspicious features and predetector** ([`predetector.py`](../detection/predetector.py)). Every remaining line gets `tunframe.suspicious`, one flag per feature:

| Feature | Source | Set when |
| --- | --- | --- |
| `non_dns_character` | TunFrame (`query_name_problem()`) | the lossless name has a character other than ASCII letters, digits, `-`, `_` and the dots between labels: a non-ASCII byte, a control character, a space, `*`, `/`, a backslash, or a dot inside a label |
| `long_domain` | collector `suspicious.long-domain` | the name is longer than `threshold-qname-len` (100) |
| `large_packet` | collector `suspicious.large-pkt` | the packet is larger than `threshold-packet-len` (1000 bytes) |
| `uncommon_qtypes` | collector `suspicious.uncommon-qtypes` | the query type is not in `common-qtypes` |
| `excessive_labels` | collector `suspicious.excessive-number-labels` | the name has more than `threshold-max-labels` (10) dots |
| `unallowed_chars` | collector `suspicious.unallowed-chars` | the name contains `"`, `==`, `/` or `:` |
| `high_entropy` | collector `suspicious.high-entropy` | the name or one of its labels (at least 8 characters each) has a Shannon entropy above `threshold-entropy` (4.0 bits per character) |

The collector's `slow-domain` and `malformed-pkt` are not taken over (latency is not a property of the name; malformed packets go through the protocol filter). The collector skips names matching `whitelist-domains` (`\.ip6\.arpa`). The thresholds are the collector's defaults (DNS-collector v3.3.9, `pkg/config/transformers.go`), for which the collector gives no published rationale; change them in `docker/dns-collector/config/config.yml` (every run keeps a copy as `collector_config.yml`). What the features do depends on `rules.predetector.mode` (see [Configuration](configuration.md#rules)):

| Mode | Wartime | Peacetime |
| --- | --- | --- |
| `off` (default) | Features are only recorded; every line reaches every detector | Same |
| `predetector` | A line with a feature from `rules.predetector.alarm_on` adds its registered domain to the alarms of **every** detector (unless allowlisted), as if each had flagged it. The line counts as a normal line (query, tunnel query, leak) and enters the Paxson bound, but never reaches `detect()` or the DNSExfiltrator decoder. A run-log line names each domain flagged this way, and each result lists them in `rule_alarms` / `rule_alarm_count` (part of `alarms_raised`, TP and FP) | Such lines are dropped without an alarm, so they never end up in an allowlist |
| `detector` | The pseudo-detector `RulesSuspicious` alarms on the registered domain of a line with a feature from `alarm_on`, for itself only; it is loaded in addition to `detectors.active`. Every line reaches every detector, so the other detectors' results do not change | `RulesSuspicious` takes part like any detector: its peacetime alarms become its allowlist |

With the default `alarm_on: [non_dns_character]`, `predetector` is exactly the former malformed-name rule (TunFrame's behaviour before `rules` existed).

Every phase records the dropped lines (and, in `predetector` mode, the flagged lines whose name breaks a name rule) per registered domain, with the reasons (`protocol_violation`, `domain_blocked`, `non-DNS character`, `empty label`, `no registered domain`, or the triggering feature), whether the predetector flagged the domain, and a few names, in the window file (`dataset_statistics.dropped_names`, see [Output](output.md#window-files)) and as one summary line in the run log. The window file also has the filter's statistics and the lines per suspicious feature, split into tunnel and benign lines.

**Comparability.** Leak values (`traffic_volume_up_bytes`, `tunnel_up_bytes`, ULV %, the Paxson bound) are not directly comparable with runs from before this change: a byte that is not UTF-8 used to count three bytes (U+FFFD), and by default (`mode: off`) names with non-DNS characters now reach the detectors instead of raising an alarm for all of them. Names with underscores or long labels have reached the detectors since an earlier change; FPR and TN are not comparable with runs before that one either. Since the raw DNS message is parsed (`extract.add-payload`), downlink volumes count RDLENGTH of every record in all three sections (before: the collector's text of the answer section, 1 byte for NULL and every other type it does not decode), the uplink bound includes `I_class`, names with `:`, `/`, `?`, `#`, `@` or `[` keep their registered domain (before: dropped or attributed to the wrong domain), and non-ASCII letters are no longer case-folded; leak values and the bound differ slightly from earlier runs, NULL- and TXT-based tunnels' downlink a lot. Restoring the records of responses and counting `rest` changed no leak value or bound for well-formed messages; a detector that reads answers can decide differently only for names or record data that are not UTF-8, for types the collector writes as `"-"`, and with a `global.subdomain_case` other than `preserve` (it now covers the owner names of records).

Reverse DNS names used to be aggregated per /8 (`192.in-addr.arpa`) and /4 (`4.ip6.arpa`), now per /24 and /48 (see [Registered domains](#registered-domains)). Reverse domains, their counters (and so the number of benign domains, TN and FPR of a window that contains them), allowlists and Paxson bounds are therefore not comparable with older runs. Nothing changed for any other name.

For every line that is evaluated normally, per detector:

1. If its registered domain is in the detector's **allowlist**, `detect()` is not called. Tunnel traffic skipped this way is counted separately (`allowlisted_tunnel_*`) and counts as leaked.
2. If the detector has **already flagged** the domain in the current phase, `detect()` is not called either; the decision for that domain is final (counted as `alarmed_lines_skipped`).
3. Otherwise `detect()` runs and its time is measured.

## Lifecycle

| Moment | What happens to each detector |
| --- | --- |
| Run start | Fresh instance; empty allowlist |
| Peacetime | Sees all lines as benign |
| End of peacetime | Its alarms become its allowlist, together with the global allowlist. Nothing else is kept |
| Before every window (benign-only, each tunnel replay, each DNSExfiltrator configuration) | Reset: `__init__` runs again, as for a new instance (models are reloaded). Only the allowlist is kept |

Alarms and internal state are therefore always per window: a domain flagged in one window is inspected again in the next, and traffic of peacetime or an earlier window never counts towards a threshold.

## Metrics

After every window `Detector.evaluate()` classifies every registered domain seen in that window (the window's domain universe; domains of other phases never count):

| Class | Domains |
| --- | --- |
| TP | flagged tunneling domains |
| FP | flagged domains that are not tunneling domains |
| FN | tunneling domains seen in the window but not flagged |
| TN | all other domains seen in the window |

Tunneling domains are the window's ground truth (see [Run lifecycle](run-lifecycle.md#4-tunnel-windows-wartime)) that actually appeared in it; if no tunnel traffic appeared, there are none. Alarms on allowlisted domains are discarded.

From these: `precision`, `recall` (= `tpr`), `f1`, `fpr` = FP / (FP + TN), `accuracy`. All are 0 when undefined. The lists `alarms_raised`, `true_positives_list`, `false_positives_list` and `false_negatives_list` are stored as well, plus `rule_alarms` and `rule_alarm_count`: the alarms the predetector raised (`rules.predetector.mode: predetector`) (see [What reaches `detect()`](#what-reaches-detect)), so a detector's own alarms can be told apart.

### Leakage

| Field | Meaning |
| --- | --- |
| `traffic_volume_up_bytes` | Query payload (all subdomain label bytes) of tunnel queries that passed before the detector flagged their domain; the alarming line itself is not counted |
| `traffic_volume_down_bytes` | RDATA bytes (RDLENGTH) of all records of tunnel responses before the alarm: answer, authority and additional section (OPT excluded) |
| `traffic_volume_up_bytes_by_channel`, `traffic_volume_down_bytes_by_channel` | The same lines' bytes per [data channel](#data-channels), hop-by-hop channels included (`allowlisted_tunnel_*_by_channel` for allowlisted lines) |
| `allowlisted_tunnel_*` | Lines, queries, responses and bytes of tunnel traffic that the allowlist kept from the detector |
| `net_up_bytes` | **Exact ULV** (DNSExfiltrator) or **Paxson ULV** (tunnel replay) in the dashboard and the report: the bytes that left before the alarm. DNSExfiltrator windows: file bytes of the unique data chunks that passed before the alarm, decoded exactly from the traffic (see [DNSExfiltrator](dnsexfiltrator.md#what-the-metrics-read-from-the-traffic)); `net_volume_method: "decoded"`. Tunnel replays (no decoder): the Paxson bound of the queries before the alarm, i.e. `paxson_up_bytes`; `net_volume_method: "paxson_bound"` |
| `estimated_real_traffic_up_bytes` | Equal to `net_up_bytes` in DNSExfiltrator windows; otherwise `traffic_volume_up_bytes / expansion_factor` (`net_volume_method: "expansion_factor"`) |
| `ulv_percent` | Uplink leaked share: `net_up_bytes` over the whole transfer. DNSExfiltrator: `net_up_bytes` over the file size the client announced (`ulv_basis: "file"`), i.e. how much of the zipped, encrypted file left before the alarm. Tunnel replays: `net_up_bytes` over the Paxson bound of all tunnel queries of the window (`ulv_basis: "paxson_bound"`). Otherwise the share of the window's raw tunnel uplink (`ulv_basis: "tunnel_payload"`) |
| `dlv_percent` | Downlink leaked share of the window's raw tunnel response bytes (`traffic_volume_down_bytes` over `tunnel_down_bytes`) |
| `net_down_bytes` | **Exact DLV** or **Paxson DLV** (C2): the bytes that reached the client before the alarm. DNSExfiltrator windows: 0, exactly (`net_down_method: "decoded"`); the server answers with random octets and the acknowledged sequence number, which is protocol overhead like the sequence number on the uplink. Tunnel replays: the downlink Paxson bound of the tunnel responses before the alarm, i.e. `paxson_down_bytes` (`net_down_method: "paxson_bound"`). **Exact LV** / **Paxson LV** is `net_up_bytes` + `net_down_bytes` |
| `paxson_down_bytes`, `paxson_dlv_percent` | Downlink bound (see below) before the alarm, and its share of the window's (`paxson_down_bound_bytes`); `paxson_down_bytes_by_domain` has the parts |
| `paxson_up_hop_bytes`, `paxson_down_hop_bytes` | Bound of the hop-by-hop fields before the alarm (see [Data channels](#data-channels)); not part of any other figure |
| `paxson_up_bytes` | Paxson bound (see below) of the tunnel queries that passed before the alarm: at most this many bytes left, whatever the tunnel's encoding. Summed over the window's tunnel domains; `paxson_up_bytes_by_domain` has the parts |
| `paxson_ulv_percent` | `paxson_up_bytes` over the Paxson bound of all tunnel queries of the window (`paxson_bound_bytes`) |
| `exfil_rate_bytes_per_s` | Exfiltration rate of the window, the same for every detector: Paxson bound of all tunnel queries over the time from the first to the last tunnel query (`null` with fewer than two) |

Allowlisted tunnel traffic counts as leaked in `ulv_percent`, `dlv_percent`, `paxson_ulv_percent` and `paxson_dlv_percent`. They are `null` when the window had no tunnel traffic to relate to.

### Data channels

A tunnel can carry data in every field an endpoint controls, in both directions: uplink (exfiltration, queries) and downlink (C2, responses). TunFrame's collector sits on the hop between client and resolver. A channel is **end-to-end** if it crosses a recursive resolver, i.e. it reaches the tunnel server or comes from it; a **hop-by-hop** field only reaches the next hop. Through TunFrame's resolver only end-to-end channels reach the DNSExfiltrator server, but a replayed tool may have queried its server directly (dnscat2 and iodine can), so the hop-by-hop channels are measured too. Every channel is read from the raw DNS message ([Architecture](architecture.md#what-the-collector-decodes-and-what-tunframe-reads-from-the-raw-message)).

| Direction | Channel | Reach | Raw bytes (`*_by_channel`) | Bound |
| --- | --- | --- | --- | --- |
| up | labels left of the registered domain | end-to-end | `name` (label bytes, a 0x2E byte inside a label included) | `I_name` |
| up | letter case of the name | end-to-end, unless the resolver uses 0x20 | – | `I_name` (case kept, see below) |
| up | query type, query class | end-to-end | – (fixed width) | `I_type`, `I_class` |
| up | query timing | end-to-end | – | `I_time` |
| up | ID, flags (RD, CD, AD, Z, OPCODE) | hop-by-hop | – | `I_hop` |
| up | EDNS: UDP size, version, DO and Z bits, options (padding, cookie, unknown codes, ECS) | hop-by-hop (a resolver may forward ECS) | `edns` (OPT RDLENGTH) | `I_hop` |
| up | records in a query (answer, authority, additional; OPT excluded) | hop-by-hop | `records` (owner name + RDLENGTH) | `I_hop` |
| down | records of the response: type, class, TTL, owner name, RDATA, number and order | end-to-end (a resolver may cap TTLs and prune the authority and additional sections) | `answer`, `authority`, `additional` (RDLENGTH) | `I_records` |
| down | RCODE (NXDOMAIN, ...) | end-to-end | – | `I_rcode` |
| down | response timing | end-to-end | – | `I_time` |
| down | ID, flags, EDNS of the response | hop-by-hop | `edns` | `I_hop` |
| both | bytes outside every complete question and record: after the last record, or from a record that is cut off (truncated response) | hop-by-hop (a resolver writes the message anew) | `rest` | `I_hop` |
| both | transport (UDP or TCP), source port, packet size and padding, IP layer | outside DNS or hop-by-hop | not measured | – |

`tunnel_up_bytes`, `tunnel_down_bytes` and `traffic_volume_*_bytes` sum the end-to-end channels with raw bytes (`name`; `answer`, `authority`, `additional`); the `*_by_channel` fields list every channel. The echoed question of a response is not a downlink channel (it repeats the query). Channels without raw bytes (fixed-width fields, timing) only appear in the bounds, where a constant field compresses to almost nothing. With `rest`, every byte of a message that passes the protocol filter is in a channel or a bound, except the fixed header counts and the echoed question.

### Paxson bound

[`detection/paxson_bound.py`](../detection/paxson_bound.py) implements the information measurement of Paxson et al., *Practical Comprehensive Bounds on Surreptitious Communication Over DNS* (USENIX Security 2013, §2, §5.3, §6.5), as an upper-bound metric. It is not a detector: no thresholds, no fast filter, no inspected-domain list. The cached-query filter (§6.1) leaves out queries the [shadow cache](network-model.md#shadow-cache) marks, and their answers, unless `detectors.cache_filter` is `none`; `paxson_bound_ablation` gives the uplink bound both ways. It is computed for the ground-truth tunnel domains of every window and is mainly meant for **tunnel replays**, where the payload is unknown and `estimated_real_traffic_up_bytes` relies on a guessed expansion factor. In DNSExfiltrator windows the exact `net_up_bytes` stays the reference and the bound is a cross-check (`paxson_net_ratio`, [validation script](development.md#tests)).

Queries are grouped per client and [registered domain](#registered-domains) and sorted by capture time. Per group four streams are encoded reversibly and compressed with raw DEFLATE (zlib level 9), bzip2 (level 9) and PPMd8 (`pyppmd`, order 6, 16 MiB, with end mark); the smallest output of each stream counts:

| Part | Stream |
| --- | --- |
| `I_name` | The smaller of A: all names joined with `..` (an empty label, so the join can be split again), and B: the distinct names joined the same way plus their 1-based indices as 24-bit integers |
| `I_type` | Numeric query types (A = 1, AAAA = 28, TXT = 16) as 16-bit integers, from the raw message (the collector's `UNKNOWN` covers every type outside its table) |
| `I_class` | Numeric query classes (IN = 1) as 16-bit integers (not in the paper; a constant class adds only a few bytes) |
| `I_time` | Intervals between consecutive queries in units of 10 ms (rounded half up) as 32-bit integers; 0 for a single query |

`I = I_name + I_type + I_class + I_time` in bytes. Since every step is lossless, the bound never under-estimates the information the queries carry, whatever the encoding (names, codebook-style repetition, query types, timing); the one exception is the known limit under *Letter case*. Integers are big-endian; a value that does not fit is an error, never truncated. Like the paper, the bound ignores the few bits needed to tell which compressor or variant won.

**Letter case.** As in the paper, case is kept unless the configuration guarantees that it cannot carry information. Then names are lowercased:

| Condition | Case | Why |
| --- | --- | --- |
| `global.subdomain_case: "0x20"` | lowercase | A resolver with 0x20 encoding randomises case, so the attacker cannot use it |
| DNSExfiltrator window, encoding `base32`, `base32map` or `hex` | lowercase | The client lowercases every query |
| Tunnel replay, benign traffic, `subdomain_case` `preserve`, `lowercase` or `uppercase` | keep | The encoding of a recorded tool is unknown; `lowercase` and `uppercase` only change the defender's log view |

With case kept, the name is the whole query name as captured, because the case of the registered domain itself carries information; lowercased, it is the query name minus the registered domain. A DNSExfiltrator configuration whose case cannot be decided aborts the run at setup. The metric reads the lossless names (exactly the bytes on the wire), before `global.subdomain_case` rewrites them for the detectors; lowercasing touches ASCII letters only. It covers every tunnel query the detectors see or that the predetector flags; only dropped lines (protocol violations, blocked domains, empty labels, no registered domain) stay out (see [What reaches `detect()`](#what-reaches-detect)). A name that would break the `..` separator (leading or trailing dot, empty label, leading backslash) is escaped reversibly: a leading `\`, then `\` as `\\` and `.` as `\d`. A name with a dot inside a label is written label by label: `\\l`, then the labels joined with `.`, each escaped the same way, so it never equals the name with those dots as label boundaries. If such a label straddles the boundary of a reverse zone (`5.2` followed by `0.192.in-addr.arpa`), the lowercased form keeps all labels, so the bytes left of the zone still count.

*Known limit:* for every other name whose dotted label straddles the boundary of the registered domain (the label `x.tunnel` followed by `com`, which TunFrame attributes to `tunnel.com`), the lowercased form is empty. The bytes left of the boundary (`x.`) then count in `tunframe.name_payload` but not in `I_name`, so the bound is too low for such queries. With case kept, as in tunnel replays by default, the whole name counts. In DNS such a name is a direct child of `com`, not a name below `tunnel.com`, so it is not delegated to the tunnel's name server.

**Hop-by-hop part.** Per group a fifth stream holds, per query, the ID and flags, the OPT record (UDP size, extended RCODE, version, DO, Z, every option as sent) and every non-OPT record of the query, each self-delimiting. Its compressed size is `I_hop` (`paxson_up_hop_bytes`, window `paxson_up_hop_bound_bytes`); it is **not** part of `I`, so `paxson_up_bytes`, `net_up_bytes` and the validation stay comparable with the paper. Random query IDs alone make it about two bytes per query. Only queries with the raw message have one (`paxson_hop_queries`).

**Downlink bound.** Responses are grouped and sorted the same way. Per group:

| Part | Stream |
| --- | --- |
| `I_records` | Per response the number of records per section (16-bit), then per record: owner (`0` if it is the query name, else `1` and the name uncompressed), type, class, TTL, RDLENGTH and the RDATA as sent |
| `I_rcode` | The full RCODE (extended with EDNS) as 16-bit integers |
| `I_time` | Intervals between consecutive responses, as for queries |

`I = I_records + I_rcode + I_time` (`paxson_down_bytes`, window `paxson_down_bound_bytes`, per domain `paxson_down_by_domain`, per group `paxson_down_groups`); ID, flags and EDNS of the responses form the downlink `I_hop` (`paxson_down_hop_bytes`). The timing stream bounds what the server can signal by delaying its answers; the bound does not subtract what the query timing already explains, so it never under-estimates.

The window file stores the statistics per domain and per group in `dataset_statistics` and the parameters, library versions and the case decision with its reason in `metadata.paxson_bound` (see [Output](output.md#window-files)).

### Benign-only window

There is no tunnel traffic, so every alarm is a false positive and FP, TN and `fpr` are the meaningful figures. Each detector additionally gets `fp_domains_per_hour`: falsely flagged registered domains per hour of the window.

Allowlisted domains never reach `detect()`, so the window also measures what the allowlists hide. Before it starts, each detector is copied (`copy.deepcopy`, with its state after peacetime) once with the global allowlist only and once without any allowlist; the copies see the same lines and are evaluated on the same domain universe:

| Field | Meaning |
| --- | --- |
| `fpr` / `fp` | The detector itself: global allowlist plus its peacetime alarms |
| `fpr_global_allowlist` / `fp_global_allowlist` | The copy with the global allowlist only |
| `fpr_no_allowlist` / `fp_no_allowlist` | The copy without any allowlist |
| `allowlist_variants` | Per variant `fpr`, `fp`, `tn`, `allowlist_size` and `false_positives_list` (window file only) |

A variant whose allowlist equals the detector's own (no peacetime, or an empty global allowlist) reuses the detector's result instead of a copy. A detector that cannot be copied gets `null` for its variants (a warning says so). The copies cost detection time in this window only; a slow detector then gets through fewer lines of the window before its timer ends.

### Performance

`runtime` (seconds spent in `detect()`), `avg_process_time_ms` (per `detect()` call), `processed_lines`, `detect_calls`, `alarmed_lines_skipped`, `total_loglines`, plus the allowlist size and the detector-specific part of the allowlist (`unique_allowlist`).
