# Feature extraction API

The interface between TunFrame and a detector: TunFrame hands `detect()` one log line, and the functions on this page read everything a detector usually needs from it. A detector that uses only these functions does not depend on the collector's JSON layout.

```python
from detection.detector_base.feature_extraction import get_registered_domain, extract_subdomain_string
```

All functions live in [`detection/detector_base/feature_extraction.py`](../detection/detector_base/feature_extraction.py). How to create, install and activate a detector is described in [Writing a detector](detectors.md#writing-a-detector).

## The contract

| | |
| --- | --- |
| **Input** | `detect(logline)` gets one `dict` per DNS message, queries **and** responses, in log order |
| **Output** | `self.alarms.add(get_registered_domain(logline))`. Nothing is returned |
| **Key** | Always the registered domain from `get_registered_domain()`. Another key (full name, own eTLD+1 logic) does not match the ground truth and counts as a false positive |
| **Time** | Always the time of the line (`extract_timestamp()`), never the wall clock |
| **State** | On the instance, set up in `__init__`; it is reset before every window |
| **Read only** | All detectors get the same `dict`. Do not change it |

TunFrame filters before `detect()` is called, so a detector does not have to check for malformed packets, names without a registered domain, or domains that are allowlisted or already flagged (see [What reaches `detect()`](detectors.md#what-reaches-detect)).

## Template

A complete detector to adapt: it alarms when a client sends many different, random-looking subdomains of one domain within a minute.

```python
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import (
    extract_query_ip, extract_subdomain_string, extract_timestamp, get_registered_domain, is_response, shannon_entropy,
)


class RandomNames(Detector):
    WINDOW_SECONDS = 60
    MIN_NAMES = 50
    MIN_ENTROPY = 3.0

    def __init__(self):
        super().__init__()
        self.windows = {}  # (client, registered domain) -> (window number, subdomains)

    def detect(self, logline: dict):
        if is_response(logline):              # 1. choose the direction
            return

        domain = get_registered_domain(logline)           # 2. read the features
        subdomain = extract_subdomain_string(logline)
        window = extract_timestamp(logline) // self.WINDOW_SECONDS

        if shannon_entropy(subdomain) < self.MIN_ENTROPY:
            return
        key = (extract_query_ip(logline), domain)         # 3. update the state
        if key not in self.windows or self.windows[key][0] != window:
            self.windows[key] = (window, set())
        names = self.windows[key][1]
        names.add(subdomain)

        if len(names) >= self.MIN_NAMES:                  # 4. decide
            self.alarms.add(domain)
```

[Trying a detector without Docker](detectors.md#trying-a-detector-without-docker) shows how to feed it synthetic lines.

## Functions of a log line

These take the `logline` passed to `detect()`. The *Example* column refers to a query for `Ab.c.example.com`, unless it says otherwise.

### Name

| Function | Returns | Example |
| --- | --- | --- |
| `get_registered_domain(logline)` | `str`: the key for alarms, lowercase | `example.com` |
| `extract_subdomain_string(logline)` | `str`: everything left of the registered domain, `""` if there is nothing | `Ab.c` |
| `get_fqdn(logline)` | `str`: the whole query name | `Ab.c.example.com` |
| `validate_fqdn(logline)` | `bool`: valid as a **host name**. False for names with `_`, such as `_dmarc.example.com`, which are normal in DNS | `True` |

Letter case is kept in the subdomain and the full name (as set by [`global.subdomain_case`](configuration.md#global)), because it can carry payload. Fold it yourself if the method ignores case. One character is one byte on the wire, so `len()` is the length in bytes. For a reverse DNS name the registered domain is its /24 or /48 zone (see [Registered domains](detectors.md#registered-domains)).

### Message

| Function | Returns | Notes |
| --- | --- | --- |
| `is_response(logline)` | `bool` | `False` for a query |
| `extract_record_type(logline)` | `str`: query type, e.g. `A`, `TXT` | `UNKNOWN` for types the collector does not know; use `qtype_num()` for those |
| `qtype_num(logline)` | `int`: query type as a number, e.g. `16` for TXT | Exact for every type |
| `extract_type(logline)` | `str`: query **class**, usually `IN` | Despite its name not the record type |
| `extract_rcode(logline)` | `str`: e.g. `NOERROR`, `NXDOMAIN` | Only meaningful for responses; `-` for queries |
| `extract_packet_size(logline)` | `int`: size of the DNS message in bytes | Queries and responses |
| `extract_query_ip(logline)` | `str`: address of the client | The client in responses too, so it can be used to group both |

### Time

| Function | Returns | Notes |
| --- | --- | --- |
| `extract_timestamp(logline)` | `int`: Unix time in whole seconds | For time windows |
| `extract_timestamp_date(logline)` | `datetime` with time zone | For intervals below a second: `(b - a).total_seconds()` |

### Response content

| Function | Returns | Notes |
| --- | --- | --- |
| `get_txt_content(logline)` | `list` of `str`: one item per TXT record of the answer section | `[]` without TXT records |
| `extract_ttl(logline)` | `int`: TTL of the first answer record in seconds | Also `0` without an answer record; check `is_response()` and the answers first if TTL 0 matters |

For other record types read the answer records directly (`rdata` is described under [What reaches `detect()`](detectors.md#what-reaches-detect)):

```python
for record in json_safe_get(logline, "dns.resource-records.an", []) or []:
    record["name"], record["rdatatype"], record["ttl"], record["rdata"]
```

### Payload sizes

Exact sizes in bytes, read from the raw message.

| Function | Returns | Example |
| --- | --- | --- |
| `query_payload_bytes(logline)` | `int`: bytes of the subdomain labels, without dots; for responses the same value of the repeated query name | `3` |
| `answer_payload_bytes(logline)` | `int`: record data of the answer section | `0` for a query |
| `response_payload_bytes(logline)` | `int`: record data of the answer, authority and additional sections | `0` for a query |
| `channel_bytes(logline, direction)` | `dict`: bytes per [data channel](detectors.md#data-channels) for `"up"` (query) or `"down"` (response), `None` if the line has the other direction | `{"name": 3, "edns": 0, "records": 0, "rest": 0}` for `"up"` |

### Any other field

`json_safe_get(logline, path, default=None)` reads a field by its dotted path and returns `default` if it is missing:

```python
json_safe_get(logline, "dns.flags.tc", False)     # truncated?
json_safe_get(logline, "network.protocol")        # "UDP" or "TCP"
json_safe_get(logline, "tunframe.cached", False)  # the resolver would have answered from its cache
json_safe_get(logline, "tunframe.suspicious", {}) # suspicious features, one flag each
```

[Log lines](detectors.md#log-lines) lists the main fields.

## Text functions

These take strings, usually the result of `extract_subdomain_string()`.

| Function | Returns | Example |
| --- | --- | --- |
| `shannon_entropy(text)` | `float`: bits per character, `0.0` for an empty text | `"aabb"` → `1.0` |
| `count_long_consonant_sequences(text, min_length=4)` | `int`: runs of at least `min_length` consonants | `"paaanfty"` → `1` |
| `longest_common_substring(a, b)` | `int`: length of the longest shared run of characters | `"abcx"`, `"zabc"` → `3` |
| `longest_common_subsequence(a, b)` | `int`: the same, but gaps are allowed | `"abc"`, `"axc"` → `2` |
| `subdomain_labels(name)` | `list` of `str`: labels left of the registered domain | `"Ab.c.example.com"` → `["Ab", "c"]` |
| `registered_domain(name)` | `str`: registered domain of any name, e.g. a CNAME target; `""` if it has none | `"A.b.Example.co.uk"` → `"example.co.uk"` |
| `ascii_lower(text)` | `str`: lowercased the way DNS compares names (ASCII letters only) | `"Ab.C"` → `"ab.c"` |

The two `longest_common_*` functions take time proportional to `len(a) * len(b)`. That time counts towards the detector's measured runtime.

## Pitfalls

- **`extract_response_time_ms()` is not usable.** TunFrame's logs carry a latency of 0 for every line. Match a query with its response yourself (client, `network.query-port`, `dns.id`, name) and take the difference of their `extract_timestamp_date()`.
- **Queries and responses both count.** A method that counts queries must skip responses with `is_response()`, or it counts every name twice.
- **Do not parse names yourself**, neither with `tldextract` nor by taking the last two labels: `example.co.uk`, reverse zones and names containing `/` or `:` come out wrong.

## Not part of the detector API

The other functions in the module serve TunFrame itself and can change without notice: preparing lines (`restore_raw_names()`, `apply_subdomain_case_to_event()`), the name rules (`query_name_problem()`, `has_empty_label()`, `is_dotted_label()`), reading the configuration (`normalize_tunneling_domains()`, `load_domain_list()`, `parse_subdomain_case()`), leak accounting (`line_channels()`, `channel_total()`) and output (`format_bytes()`, `printable()`).
