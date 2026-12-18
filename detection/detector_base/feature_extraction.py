"""Helpers for DNS-collector events, used by the harness and by detectors.

The registered domain (eTLD+1; for reverse DNS names the /24 or /48 zone)
computed here is the key of ground truth, allowlists and alarms everywhere in
TunFrame. Event fields follow DNS-collector's JSON output (``dns.qname``,
``dns.flags.qr``, ...).
"""
import functools
import hashlib
import math
import re
from collections import Counter
from typing import Dict
import tldextract
from datetime import datetime
from fqdn import FQDN

from detection import wire

def format_bytes(bytes_val):
    """Convert bytes to the largest appropriate unit (KB, MB, GB, TB)"""
    for unit in ['bytes', 'KB', 'MB', 'GB', 'TB']:
        if bytes_val < 1000.0:
            return f"{bytes_val:.2f} {unit}"
        bytes_val /= 1000.0
    return f"{bytes_val:.2f} PB"

def json_safe_get(event, path, default=None):
    """Return the value at dotted ``path`` (e.g. ``dns.flags.qr``) in ``event``, or ``default``."""
    keys = path.split('.')
    current = event
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key, default)
        else:
            return default
    return current

def get_fqdn(event: Dict) -> str:
    """Return the query name (``dns.qname``) as captured, or ``None``."""
    fqdn = json_safe_get(event, "dns.qname")
    return fqdn


class MissingRawMessage(ValueError):
    """A collector line without the raw DNS message (``extracted.dns_payload``)."""


def restore_raw_names(event: Dict) -> Dict:
    """Read the line's DNS fields from its raw message (``extracted.dns_payload``).

    Every line must carry the whole DNS message (collector option
    ``extract.add-payload``, docker/dns-collector/config/config.yml); the
    collector's JSON is lossy (see documentation/architecture.md). The message
    is parsed by ``detection/wire.py`` and ``dns.qname`` is replaced by the
    query name exactly as it was on the wire.

    The name is decoded as Latin-1: every byte becomes exactly one character
    U+0000-U+00FF, so its length is its length on the wire and ``wire_bytes()``
    gives the bytes back. ASCII names are unchanged; a non-ASCII name looks as
    DNS defines it, as bytes (UTF-8 ``ä`` is the two characters ``Ã¤``). Labels
    are joined with ``.``; a label that itself contains the byte 0x2E cannot be
    told apart in that string, so the event then gets ``tunframe.dotted_label``
    and ``tunframe.qname_labels`` (the labels).

    The records of a response get the same treatment: ``name`` and ``rdata`` in
    ``dns.resource-records`` (``an``, ``ns``, ``ar``) are replaced by the bytes
    on the wire, see ``_restore_records()``.

    Set on the event (``tunframe``): ``qtype_num``, ``qclass_num`` (numbers,
    also for types the collector calls ``UNKNOWN``), ``name_payload`` (bytes of
    the labels left of the registered domain), ``channels`` (``{"up": {...}}``
    for a query, ``{"down": {...}}`` for a response, see
    ``wire.channel_bytes()``) and ``wire_error`` if the message could not be
    read to its end (the collector marks such a packet malformed, and the
    protocol filter drops it). A message without a question keeps the
    collector's ``dns.qname`` (``"-"``). A packet the collector marked
    malformed may be empty; it counts as unreadable, not as missing.

    Returns:
        dict: ``event``, changed in place.

    Raises:
        MissingRawMessage: A line not marked malformed has no raw message.
    """
    dns = event.get("dns") if isinstance(event, dict) else None
    if not isinstance(dns, dict):
        return event
    payload = wire.payload_of(event)
    if payload is None and dns.get("malformed-packet") is True:
        payload = b""
    if payload is None:
        raise MissingRawMessage(
            "collector line without extracted.dns_payload: the collector must run with extract.add-payload "
            "(docker/dns-collector/config/config.yml)")
    msg = wire.parse(payload)
    tunframe = _tunframe(event)
    if msg is None:
        tunframe["wire_error"] = "shorter than a DNS header"
        tunframe["name_payload"] = 0
        qr = json_safe_get(event, "dns.flags.qr") is True
        tunframe["channels"] = {"down": {"answer": 0, "authority": 0, "additional": 0, "edns": 0, "rest": 0}} if qr \
            else {"up": {"name": 0, "edns": 0, "records": 0, "rest": 0}}
        return event
    if msg.error:
        tunframe["wire_error"] = msg.error
    question = msg.questions[-1] if msg.questions else None   # the collector reports the last question
    name_payload = 0
    if question is not None:
        labels = [label.decode("latin-1") for label in question.labels]
        dns["qname"] = ".".join(labels)
        tunframe["qtype_num"] = question.qtype
        tunframe["qclass_num"] = question.qclass
        if any("." in label for label in labels):
            tunframe["dotted_label"] = True
            tunframe["qname_labels"] = labels
        name_payload = _label_payload(labels)
    tunframe["name_payload"] = name_payload
    tunframe["channels"] = {"down" if msg.qr else "up": wire.channel_bytes(msg, name_payload)}
    _restore_records(dns, payload, msg)
    return event


# Section keys of the collector's ``dns.resource-records`` and the sections of the raw message.
_RECORD_SECTIONS = (("an", "answer"), ("ns", "authority"), ("ar", "additional"))


def _collector_records(dns: Dict, section: str) -> list:
    """The collector's records of one section (``an``, ``ns``, ``ar``), ``[]`` if there are none."""
    sections = dns.get("resource-records")
    records = sections.get(section) if isinstance(sections, dict) else None
    return records if isinstance(records, list) else []


def _restore_records(dns: Dict, payload: bytes, msg) -> None:
    """Replace ``name`` and ``rdata`` of the collector's records by the bytes on the wire.

    One Latin-1 character per byte, in the collector's format (``wire.rdata_text()``):
    bytes that are not UTF-8 are no longer U+FFFD, and types the collector
    writes as ``"-"`` (NULL, unknown, ...) carry their raw RDATA. A, AAAA, SOA,
    SVCB and HTTPS keep the collector's text. Both lists have the same order;
    in a message that breaks off only the records present in both are replaced.
    """
    for key, section in _RECORD_SECTIONS:
        for record, rr in zip(_collector_records(dns, key), getattr(msg, section)):
            if not isinstance(record, dict):
                continue
            record["name"] = wire.name_text(rr.owner)
            text = wire.rdata_text(payload, rr)
            if text is not None:
                record["rdata"] = text


def _restored(event: Dict) -> Dict:
    """The event's ``tunframe`` fields, reading the raw message first if that has not been done."""
    tunframe = event.get("tunframe") if isinstance(event, dict) else None
    if not isinstance(tunframe, dict) or "channels" not in tunframe:
        restore_raw_names(event)
        tunframe = event["tunframe"]
    return tunframe


def _tunframe(event: Dict) -> Dict:
    tunframe = event.get("tunframe")
    if not isinstance(tunframe, dict):
        tunframe = event["tunframe"] = {}
    return tunframe


def _label_payload(labels: list) -> int:
    """Bytes of the labels left of the registered domain (0 without one), exact per wire label.

    Unlike counting the joined name, a byte 0x2E inside a label counts as payload. If a dotted
    label straddles the registered domain, every label byte not in the registered domain counts.
    """
    registered = registered_domain(".".join(labels))
    if not registered:
        return 0
    for k in range(len(labels)):
        if len(".".join(labels[k:])) == len(registered):
            return sum(len(label) for label in labels[:k])
    return max(0, sum(len(label) for label in labels) - (len(registered) - registered.count(".")))


def is_dotted_label(event: Dict) -> bool:
    """True if a label of the query name contains the byte 0x2E (known only from the raw message)."""
    return json_safe_get(event, "tunframe.dotted_label") is True


def channel_bytes(event: Dict, direction: str):
    """Raw bytes per data channel of the line (``tunframe.channels``), ``None`` for the other direction."""
    return _restored(event)["channels"].get(direction)


def qtype_num(event: Dict):
    """Numeric query type from the raw message, ``None`` for a message without a question."""
    return _restored(event).get("qtype_num")


def wire_bytes(name: str) -> bytes:
    """The bytes of a query name (or part of one) as ``restore_raw_names()`` wrote it (Latin-1).

    A character above U+00FF cannot come from the wire (e.g. a name written
    by hand); it is counted as UTF-8.
    """
    try:
        return name.encode("latin-1")
    except UnicodeEncodeError:
        return name.encode("utf-8", "surrogateescape")


# DNS compares names case-insensitively for ASCII letters only (RFC 4343); every other byte keeps its value.
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def ascii_lower(text: str) -> str:
    """``text`` with only the ASCII letters lowercased (RFC 4343)."""
    return text.translate(_ASCII_LOWER)


def ascii_upper(text: str) -> str:
    """``text`` with only the ASCII letters uppercased (RFC 4343)."""
    return text.translate(_ASCII_UPPER)


def printable(text) -> str:
    """``text`` with non-printable characters (control characters, lone surrogates) escaped.

    Names from the traffic can contain anything; this keeps them from driving
    the terminal or breaking a UTF-8 log file.
    """
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(text))

# Single source of truth for the public suffixes behind the registered domain.
# Offline (bundled PSL snapshot of the pinned tldextract version, no fetch, no
# cache) so results are reproducible; ICANN section only, private suffixes such as duckdns.org or
# github.io are NOT treated as public suffixes.
# Keep in sync with PSL_EXTRACT in docker/dnsexfiltrator-server/volume/dnsExfiltrator.py.
# The server has no copy of the reverse-zone rule below: main.validate_dnsexfil_domains()
# rejects domains under .arpa.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)
_ASCII_SPACE = " \t\r\n\x0b\x0c"

# Reverse DNS: suffix -> (a valid address label, most address labels in the key).
# The zone an attacker can get delegated is typically a /24 (3 octets) or a /48
# (12 nibbles), while the PSL rule alone would aggregate per /8 and per /4.
_REVERSE_ZONES = {
    "in-addr.arpa": (re.compile(r"0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5]"), 3),
    "ip6.arpa": (re.compile(r"[0-9a-fA-F]"), 12),
}


def split_name(name: str):
    """Split a DNS name into subdomain, domain and public suffix (tldextract ``ExtractResult``).

    ``TLDExtract.__call__`` parses its input as a URL: ``:``, ``/``, ``?``,
    ``#``, ``@`` and ``[`` cut the name short or drop a prefix, so the query
    ``a:b.tunnel.com`` would get no registered domain at all and
    ``a.tunnel.com/x.org`` would count as ``tunnel.com``, while the resolver
    routes it to ``com/x.org``. Query names may contain any byte, so only the
    PSL lookup on the dot-separated labels is used (``_extract_netloc()`` of the
    pinned tldextract; tests/test_wire.py checks this). Letter case is kept.

    Reverse DNS names are split at the zone that is typically delegated, not
    one label below the suffix: ``domain`` is the run of valid address labels
    directly left of ``in-addr.arpa`` (decimal 0-255 without leading zeros, at
    most 3: a /24) or ``ip6.arpa`` (one hex digit, at most 12: a /48), and
    everything left of it is the subdomain. So ``domain`` can contain dots:
    ``5.2.0.192.in-addr.arpa`` -> ``5``, ``2.0.192``, ``in-addr.arpa``. Without
    a valid address label next to the suffix the PSL result stays.
    """
    ext = _EXTRACT._extract_netloc(name, None)
    zone = _REVERSE_ZONES.get(ascii_lower(ext.suffix))
    if zone is None or not ext.domain:
        return ext
    valid_label, max_labels = zone
    labels = (ext.subdomain.split(".") if ext.subdomain else []) + [ext.domain]
    start = len(labels)
    while start > 0 and len(labels) - start < max_labels and valid_label.fullmatch(labels[start - 1]):
        start -= 1
    if start == len(labels):
        return ext
    return tldextract.tldextract.ExtractResult(
        subdomain=".".join(labels[:start]), domain=".".join(labels[start:]), suffix=ext.suffix,
        is_private=ext.is_private, registry_suffix=ext.registry_suffix)


def normalize_name(name) -> str:
    """Return a DNS name in the canonical form used everywhere in TunFrame.

    ASCII letters lowercased (RFC 4343: every other byte keeps its value, so
    ``\xc0bc.com`` and ``\xe0bc.com`` stay two domains), surrounding ASCII
    whitespace and a trailing dot removed. Ground truth, alarms and allowlists
    all compare this form. ``None`` and non-strings become ``""``.
    """
    if not isinstance(name, str):
        return ""
    return ascii_lower(name.strip(_ASCII_SPACE).rstrip('.'))


def registered_domain(name) -> str:
    """Return the registered domain (eTLD+1, ICANN PSL) of a name, or ``""``.

    Example: ``A.b.Example.CO.uk.`` -> ``example.co.uk``. For a reverse DNS name
    it is the enclosing zone, at most a /24 or /48 (see ``split_name()``):
    ``5.2.0.192.in-addr.arpa`` -> ``2.0.192.in-addr.arpa``. Names without a
    registrable part (``localhost``, a bare suffix) return ``""``.
    """
    ext = split_name(normalize_name(name))
    if not ext.domain or not ext.suffix:
        return ""
    return f"{ext.domain}.{ext.suffix}"


def subdomain_labels(name) -> list:
    """Return the labels left of the registered domain (``[]`` if there are none).

    Unlike the aggregation key, the labels keep their case: they carry the
    (possibly case-sensitive) payload, and features such as entropy use them.
    """
    if not isinstance(name, str):
        return []
    ext = split_name(name.strip(_ASCII_SPACE).rstrip('.'))
    if not ext.domain or not ext.suffix or not ext.subdomain:
        return []
    return ext.subdomain.split('.')


# Letter case of the subdomain labels as the detectors receive them
# (``global.subdomain_case``). Emulates where the detectors observe DNS:
#   preserve   as captured: the case the client sent. TunFrame's collector sits
#              on the client -> resolver hop, where this is what a sensor sees
#   lowercase  every letter lowercased (a log pipeline that normalises names)
#   uppercase  every letter uppercased
#   0x20       every letter's case randomised, as seen upstream of a resolver
#              with DNS 0x20 encoding (draft-vixie-dnsext-dns0x20), e.g. at
#              the egress or authoritative side
# Only the labels left of the registered domain change; the registered domain
# keeps its case, and the aggregation key is lowercased anyway (normalize_name).
SUBDOMAIN_CASES = ("preserve", "lowercase", "uppercase", "0x20")
DEFAULT_SUBDOMAIN_CASE = "preserve"


def parse_subdomain_case(value) -> str:
    """Validate ``global.subdomain_case`` and return it in canonical form.

    ``None`` means the default (``preserve``). An unquoted ``0x20`` in YAML is the
    integer 32 and is accepted as ``0x20``.

    Raises:
        ValueError: For any other value.
    """
    if value is None:
        return DEFAULT_SUBDOMAIN_CASE
    if isinstance(value, int) and not isinstance(value, bool) and value == 0x20:
        return "0x20"
    case = str(value).strip().lower()
    if case not in SUBDOMAIN_CASES:
        raise ValueError(f"global.subdomain_case must be one of {', '.join(SUBDOMAIN_CASES)} "
                         f"(got {value!r})")
    return case


def _dns0x20(text: str, seed: str) -> str:
    """Randomise the case of every ASCII letter in ``text``.

    The pattern is derived from ``seed`` (the lowercased query name), so the
    same name always gets the same case pattern: a query and its response stay
    consistent, and runs are reproducible.
    """
    bits = hashlib.shake_256(seed.encode("utf-8", "surrogatepass")).digest(len(text) // 8 + 1)
    out = []
    for i, char in enumerate(text):
        if char.isascii() and char.isalpha():
            upper = (bits[i // 8] >> (i % 8)) & 1
            char = char.upper() if upper else char.lower()
        out.append(char)
    return "".join(out)


@functools.lru_cache(maxsize=65536)
def apply_subdomain_case(name: str, case: str) -> str:
    """Return ``name`` with its subdomain labels in the given case.

    See ``SUBDOMAIN_CASES``. Names without a subdomain (apex queries, names
    without a registered domain) are returned unchanged, as is a trailing dot.
    """
    if case == "preserve":
        return name
    ext = split_name(name.rstrip('.'))
    prefix = ext.subdomain
    if not ext.domain or not ext.suffix or not prefix or not name.startswith(prefix):
        return name
    if case == "lowercase":
        cased = ascii_lower(prefix)
    elif case == "uppercase":
        cased = ascii_upper(prefix)
    else:
        cased = _dns0x20(prefix, name.rstrip('.').lower())
    return cased + name[len(prefix):]


def apply_subdomain_case_to_event(event: Dict, case: str) -> None:
    """Rewrite the event's ``dns.qname`` and the owner names of its records in place.

    See ``apply_subdomain_case()``. The 0x20 pattern comes from the name, so a
    record owned by the query name keeps matching it. RDATA is not changed.
    """
    if case == "preserve":
        return
    dns = event.get("dns") if isinstance(event, dict) else None
    if isinstance(dns, dict) and isinstance(dns.get("qname"), str):
        dns["qname"] = apply_subdomain_case(dns["qname"], case)
    if isinstance(dns, dict):
        for key, _ in _RECORD_SECTIONS:
            for record in _collector_records(dns, key):
                if isinstance(record, dict) and isinstance(record.get("name"), str):
                    record["name"] = apply_subdomain_case(record["name"], case)


def normalize_tunneling_domains(domains) -> list:
    """Normalise and validate ``traffic.tunnel.tunneling_domains``.

    Every entry must already be a registered domain (eTLD+1, or a reverse zone
    of at most a /24 or /48, see ``split_name()``), because that is the
    granularity detectors alarm on and the ground truth is compared at.

    Returns:
        list: Normalised domains, deduplicated, in configured order.

    Raises:
        ValueError: If an entry has no valid public suffix or is not a registered domain.
    """
    result = []
    for entry in domains or []:
        name = normalize_name(entry)
        if not split_name(name).suffix:
            raise ValueError(f"Tunneling domain '{entry}' has no valid public suffix (ICANN PSL).")
        registered = registered_domain(name)
        if registered != name:
            raise ValueError(f"Tunneling domain '{entry}' is not a registered domain (eTLD+1). "
                             f"Use '{registered}' instead.")
        if name not in result:
            result.append(name)
    return result


def _domain_list_entry(line: str) -> str:
    """Return the registered domain of one domain-list line, or ``""`` if there is none.

    Supported formats: one domain per line, CSV such as Tranco's
    ``rank,domain``, tab- or space-separated columns (hosts-file style), and
    ``#`` comments. The last column that looks like a domain is used.
    """
    line = line.split('#', 1)[0].strip()
    if not line:
        return ""
    fields = [f.strip().strip('"\'') for f in re.split(r'[,;\t ]+', line) if f.strip()]
    for field in reversed(fields):
        if '.' in field and not field.replace('.', '').isdigit():
            return registered_domain(field)
    return ""


def load_domain_list(path) -> set:
    """Load a domain list (e.g. Tranco top-1M) as a set of registered domains.

    Empty lines and ``#`` comments are skipped; entries without a registered
    domain are dropped. See ``_domain_list_entry()`` for the line formats.
    """
    domains = set()
    with open(path, 'r', encoding='utf-8', errors='replace') as file:
        for line in file:
            key = _domain_list_entry(line)
            if key:
                domains.add(key)
    return domains


def get_registered_domain(event: Dict) -> str:
    """Return the registered domain of the query name, or ``""`` (see ``registered_domain()``)."""
    return registered_domain(get_fqdn(event))

def longest_common_substring(s1: str, s2: str) -> int:
    """
    Length of longest common substring (consecutive chars).
    High value = potential subdomain reuse pattern.
    """
    m, n = len(s1), len(s2)
    if m == 0 or n == 0:
        return 0
    
    longest = 0
    lengths = [[0] * (n + 1) for _ in range(m + 1)]
    
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if s1[i - 1] == s2[j - 1]:
                lengths[i][j] = lengths[i - 1][j - 1] + 1
                longest = max(longest, lengths[i][j])
            else:
                lengths[i][j] = 0
    
    return longest


def longest_common_subsequence(s1: str, s2: str) -> int:
    """
    Length of longest common subsequence (non-consecutive, but ordered).
    """
    m, n = len(s1), len(s2)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if s1[i - 1] == s2[j - 1]:
                dp[i][j] = dp[i - 1][j - 1] + 1
            else:
                dp[i][j] = max(dp[i - 1][j], dp[i][j - 1])
    
    return dp[m][n]


def extract_subdomain_string(event: dict) -> str:
    """
    Extract the subdomain portion of the FQDN (excluding registered domain).
    Example: 'paaanfty.tunnel.com' -> 'paaanfty'; 'tunnel.com' -> ''
    """
    return '.'.join(subdomain_labels(get_fqdn(event)))


def query_payload_bytes(event: Dict) -> int:
    """Return the size of the encoded payload carried in a query name.

    The payload is every label left of the registered domain, counted in bytes
    without the separating dots. Example: ``seq.abcdef.tunnel.com`` carries
    ``len("seq") + len("abcdef") = 9`` bytes. Apex queries carry 0 bytes.
    Counted per wire label from the raw message (a 0x2E byte inside a label
    counts), for queries and responses alike.

    Args:
        event: Parsed DNS-collector event.

    Returns:
        int: Payload size in bytes.
    """
    return _restored(event)["name_payload"]


def answer_payload_bytes(event: Dict) -> int:
    """Return the RDATA volume carried by the answer section of a response.

    The sum of the RDLENGTH of every answer record, from the raw message
    (``tunframe.channels.down.answer``), whatever its type (NULL, TXT with its
    length octets, compressed names as sent, ...). Queries and responses
    without answer records (for example NXDOMAIN) carry 0 bytes.

    Args:
        event: Parsed DNS-collector event.

    Returns:
        int: Answer payload in bytes.
    """
    channels = channel_bytes(event, "down")
    return channels["answer"] if channels is not None else 0


# Data channels whose bytes cross a recursive resolver (end-to-end): they make up the raw
# volumes tunnel_up_bytes / tunnel_down_bytes and traffic_volume_*. The hop-by-hop channels
# (EDNS options, records in a query) are only reported per channel. documentation/detectors.md,
# Data channels.
END_TO_END_CHANNELS = {"up": ("name",), "down": ("answer", "authority", "additional")}


def line_channels(event: Dict) -> tuple:
    """``(direction, {channel: bytes})`` of a line from its raw message; ``"up"`` (query) or ``"down"``."""
    direction, channels = next(iter(_restored(event)["channels"].items()))
    return direction, channels


def channel_total(direction: str, channels: dict) -> int:
    """Bytes of the end-to-end channels among ``channels``."""
    return sum(channels.get(channel, 0) for channel in END_TO_END_CHANNELS[direction])


def response_payload_bytes(event: Dict) -> int:
    """RDATA bytes of all records of a response (answer, authority, additional; OPT excluded).

    The RDLENGTH from the raw message; 0 for a query.
    """
    direction, channels = line_channels(event)
    return channel_total("down", channels) if direction == "down" else 0


def count_long_consonant_sequences(text: str, min_length: int = 4) -> int:
    """
    Count consecutive consonant strings >= min_length.
    High count = likely base32/base64 encoded data.
    Example: 'paaanfty' has 'nfty' (4 consonants)
    """
    consonants = 'bcdfghjklmnpqrstvwxyz'
    count = 0
    current_streak = 0
    
    for char in text.lower():
        if char in consonants:
            current_streak += 1
        else:
            if current_streak >= min_length:
                count += 1
            current_streak = 0
    
    # Check final streak
    if current_streak >= min_length:
        count += 1
    
    return count


def shannon_entropy(text: str) -> float:
    """
    Calculate Shannon entropy (bits per character).
    Higher entropy = more randomness (typical for tunneling).
    """
    if not text:
        return 0.0
    
    counter = Counter(text)
    length = len(text)
    entropy = 0.0
    
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    
    return entropy


def entropy_full_domain(qname: str) -> float:
    """Entropy of the entire domain name (including dots)."""
    return shannon_entropy(qname)


def extract_record_type(event: Dict) -> str:
    """
    Extract DNS query type (A, AAAA, TXT, NULL, etc.).
    Tunneling often uses TXT, NULL, CNAME, MX.
    """
    return json_safe_get(event, 'dns.qtype')


def extract_ttl(event: Dict) -> int:
    """
    Extract TTL from first answer record.
    Tunneling often uses TTL=0 to avoid caching.
    """
    an_records = json_safe_get(event, 'dns.resource-records.an', [])
    if an_records and isinstance(an_records, list) and len(an_records) > 0:
        return an_records[0].get('ttl', 0)
    return 0


def extract_packet_size(event: Dict) -> int:
    """
    DNS packet size (from dns.length).
    Tunneling often has larger packets (200-300 bytes vs 50-100 for normal).
    """
    return json_safe_get(event, 'dns.length', 0)


def extract_response_time_ms(event: Dict) -> float:
    """
    Extract latency in milliseconds.
    High latency can indicate tunneling (especially relay tunnels).
    """
    latency = json_safe_get(event, 'dnstap.latency', 0)
    # Latency is often in nanoseconds or seconds, normalize to ms
    if isinstance(latency, (int, float)):
        return latency / 1_000_000 if latency > 1000 else latency
    return -1


def extract_rcode(event: Dict) -> str:
    """
    Response code (NOERROR, NXDOMAIN, SERVFAIL, etc.).
    Tunneling usually succeeds (NOERROR).
    """
    return json_safe_get(event, 'dns.rcode', 'NOERROR')

def rfc3339ns_to_int(timestamp_str: str) -> int:
    """Convert an RFC 3339 timestamp to whole Unix seconds. Raises ValueError if it is empty or invalid."""
    dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
    return int(dt.timestamp())

def extract_timestamp_date(event: Dict) -> datetime:
    """
    Extract timestamp from the event.
    Used for temporal analysis and sequencing of DNS queries.
    """
    timestamp_str = json_safe_get(event, 'dnstap.timestamp-rfc3339ns', '')
    return datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))

def extract_timestamp(event: Dict) -> int:
    """Return the capture time (``dnstap.timestamp-rfc3339ns``) in whole Unix seconds; ValueError if missing."""
    timestamp_str = json_safe_get(event, 'dnstap.timestamp-rfc3339ns', '')
    return rfc3339ns_to_int(timestamp_str)

def extract_type(event: Dict) -> str:
    """Return the query *class* (``dns.qclass``, usually ``IN``); for the record type use ``extract_record_type()``."""
    return json_safe_get(event, 'dns.qclass')

def extract_query_ip(event: Dict) -> str:
    """Return the client address that sent the query (``network.query-ip``)."""
    return json_safe_get(event, 'network.query-ip')

def get_txt_content(logline: dict) -> list:
    """TXT record data of a response, one item per record (its strings concatenated).

    One character per byte on the wire (``restore_raw_names()``).
    """
    txt_records = []
    for rr in json_safe_get(logline, "dns.resource-records.an", []) or []:
        if not isinstance(rr, dict) or str(rr.get("rdatatype", "")).upper() != "TXT":
            continue
        rdata = rr.get("rdata", "")
        if isinstance(rdata, list):
            txt_records.extend(rdata)
        elif rdata:
            txt_records.append(rdata)
    return txt_records

def is_response(event: Dict) -> bool:
    """True for a response (``dns.flags.qr``), False for a query."""
    return json_safe_get(event, 'dns.flags.qr') is True


def validate_fqdn(logline: Dict) -> bool:
    """True if the query name is a syntactically valid FQDN (``fqdn`` package)."""
    fqdn = get_fqdn(logline)
    if not fqdn or not isinstance(fqdn, str):
        return False
    try:
        return FQDN(fqdn).is_valid
    except (ValueError, TypeError, UnicodeError):
        return False

# Characters a DNS name may contain on the wire as TunFrame treats it: ASCII letters, digits,
# hyphen and underscore (_dmarc, _domainkey, _tcp), with dots between the labels. Anything else
# (bytes 0x80-0xFF, control characters, spaces, '*', '/', backslashes) is a non-DNS character.
_NON_DNS_CHARACTER = re.compile(r"[^A-Za-z0-9_.-]")


def has_empty_label(qname) -> bool:
    """True for a leading dot or ``..`` inside the name (one trailing root dot is fine), or no name."""
    if not isinstance(qname, str):
        return True
    name = qname[:-1] if qname.endswith(".") else qname
    return not name or name.startswith(".") or ".." in name


def query_name_problem(qname, dotted_label: bool = False):
    """Why a query name breaks TunFrame's name rules, or ``None`` if it does not.

    * ``"non_dns_character"``: a character other than ASCII letters, digits,
      ``-``, ``_`` and the dots between labels; also a dot inside a label
      (``dotted_label``, see ``is_dotted_label()``). One of the suspicious features
      (``detection/predetector.py``); what happens to the line depends on
      ``rules.predetector``.
    * ``"empty_label"``: a leading dot or ``..`` inside the name (one trailing
      root dot is fine), see ``has_empty_label()``. Dropped.
    * ``None``: only DNS characters, including underscores (valid DNS, though
      not valid in host names). A wire label has at most 63 bytes; the
      collector marks a longer one malformed (protocol filter).

    A name with both problems reports ``non_dns_character``. A name without a
    registered domain is checked separately by the caller.
    """
    if not isinstance(qname, str):
        return "empty_label"
    name = qname[:-1] if qname.endswith(".") else qname
    if dotted_label or _NON_DNS_CHARACTER.search(name):
        return "non_dns_character"
    if has_empty_label(qname):
        return "empty_label"
    return None
