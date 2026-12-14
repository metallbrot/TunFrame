"""Paxson bound: an upper bound on the bytes a stream of DNS queries can carry.

Implements the information measurement of Paxson et al., "Practical
Comprehensive Bounds on Surreptitious Communication Over DNS" (USENIX Security
2013, §2, §5.3, §6.5) as a leakage METRIC, not as a detector: there are no
thresholds, no fast filter (§6.4), no cached-query filter (§6.1) and no
inspected-domain list (§6.6).

Per group of queries (default key: client and registered domain, eTLD+1) three
streams are encoded reversibly and compressed with several lossless
compressors; the smallest output of each stream counts:

    I_name = min(A, B)
        A = best(b"..".join(names) + b"..")
        B = best(b"..".join(D) + b"..") + best(pack_u24(idx))
            D: distinct names in order of first occurrence, idx: 1-based index into D
    I_type = best(pack_u16(qtypes))                  numeric RR types (A=1, AAAA=28, TXT=16)
    I_time = best(pack_u32(round(dt / R)))           R = 10 ms; 0 if L < 2
    I      = I_name + I_type + I_time                bytes

``best(b) = min over compressors C of len(C(b))``. ``".."`` is an empty label,
which no DNS name contains, so the concatenations can be split again. Because
every encoding and compressor is lossless, ``I`` never under-estimates the
information in the queries, whatever encoding the tunnel uses.

Letter case (``resolve_case``): case is kept, as in the paper, unless the
configuration guarantees that it cannot carry information; then names are
lowercased. In keep mode the name is the whole query name as captured, because
the case of the registered domain itself carries information (§5.3). In
lowercase mode it is the query name minus the eTLD+1.

Like the paper, the bound does not count the few bits a decoder would need to
know which compressor and which variant (A/B) won, nor the stream lengths.
"""
from __future__ import annotations

import bz2
import platform
import re
import zlib
from dataclasses import dataclass, field
from importlib import metadata as _metadata
from typing import Callable, Iterable, Optional

import dns.rdataclass
import dns.rdatatype
import pyppmd

from detection import wire
from detection.detector_base.feature_extraction import (
    split_name, ascii_lower, is_raw_qname, qtype_num, json_safe_get, is_response, registered_domain, wire_bytes,
)

# Assumed timing resolution of the attacker (§5.3: median jitter 32 ms, a quarter of clients < 10 ms).
TIME_RESOLUTION_NS = 10_000_000
SEPARATOR = b".."
CASE_KEEP = "keep"
CASE_LOWER = "lowercase"
GROUPING = "client_etld1"

# DNSExfiltrator encodings whose output is lowercase only (the client calls
# ToLower() on every init part and data chunk, docker/dnsexfiltrator-client/dnsExfiltrator.cs).
LOWERCASE_ENCODINGS = frozenset({"base32", "base32map", "hex"})


# --------------------------------------------------------------------------- compressors

@dataclass(frozen=True)
class Compressor:
    """A lossless compressor in raw or minimal-header form, with its inverse."""
    name: str
    params: dict
    compress: Callable[[bytes], bytes]
    decompress: Callable[[bytes], bytes]


def _deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY)
    return c.compress(data) + c.flush(zlib.Z_FINISH)


def _inflate(data: bytes) -> bytes:
    d = zlib.decompressobj(-15)
    out = d.decompress(data) + d.flush()
    if not d.eof:
        raise ValueError("raw DEFLATE stream is not terminated")
    return out


_PPMD_ORDER = 6
_PPMD_MEM = 16 << 20
_PPMD_RESTORE = pyppmd.PPMD8_RESTORE_METHOD_RESTART


def _ppmd(data: bytes) -> bytes:
    enc = pyppmd.Ppmd8Encoder(_PPMD_ORDER, _PPMD_MEM, _PPMD_RESTORE)
    # The end mark makes the stream self-delimiting: decoding needs no length.
    return enc.encode(data) + enc.flush(endmark=True)


def _unppmd(data: bytes) -> bytes:
    dec = pyppmd.Ppmd8Decoder(_PPMD_ORDER, _PPMD_MEM, _PPMD_RESTORE)
    out = dec.decode(data, -1)
    if not dec.eof:
        raise ValueError("PPMd stream has no end mark")
    return out


COMPRESSORS = {
    "deflate": Compressor("deflate", {"library": "zlib", "level": 9, "wbits": -15, "mem_level": 9,
                                      "format": "raw DEFLATE (RFC 1951), no header"},
                          _deflate, _inflate),
    "bzip2": Compressor("bzip2", {"library": "bz2", "level": 9,
                                  "format": "bzip2 stream (4-byte header and end-of-stream marker cannot be omitted)"},
                        lambda b: bz2.compress(b, 9), bz2.decompress),
    "ppmd": Compressor("ppmd", {"library": "pyppmd", "variant": "PPMd8 (var. I rev. 1)", "max_order": _PPMD_ORDER,
                                "mem_size": _PPMD_MEM, "restore_method": "restart", "endmark": True,
                                "format": "raw range-coder stream with end mark, no header"},
                       _ppmd, _unppmd),
}
# Paxson's set (gzip, bzip2, ppmd); gzip is replaced by headerless DEFLATE.
DEFAULT_COMPRESSORS = ("deflate", "bzip2", "ppmd")


def parse_compressors(value) -> tuple:
    """Validate a compressor list (config ``metrics.paxson.compressors``); ``None`` means the default.

    Raises:
        ValueError: For an empty list or an unknown name.
    """
    if value is None:
        return DEFAULT_COMPRESSORS
    if isinstance(value, str) or not isinstance(value, (list, tuple)) or not value:
        raise ValueError(f"metrics.paxson.compressors must be a non-empty list (got {value!r})")
    names = []
    for entry in value:
        name = str(entry).strip().lower()
        if name not in COMPRESSORS:
            raise ValueError(f"unknown Paxson compressor {entry!r}; known: {', '.join(COMPRESSORS)}")
        if name not in names:
            names.append(name)
    return tuple(names)


def best(data: bytes, compressors: Iterable[str] = DEFAULT_COMPRESSORS) -> tuple:
    """Return ``(size, compressor name)`` of the smallest compressed form of ``data``."""
    result = None
    for name in compressors:
        size = len(COMPRESSORS[name].compress(data))
        if result is None or size < result[0]:
            result = (size, name)
    if result is None:
        raise ValueError("no compressor given")
    return result


# --------------------------------------------------------------------------- packing

def _pack(values, width: int) -> bytes:
    limit = 1 << (8 * width)
    out = bytearray()
    for v in values:
        v = int(v)
        if v < 0 or v >= limit:
            raise OverflowError(f"value {v} does not fit into an unsigned {8 * width}-bit integer")
        out += v.to_bytes(width, "big")
    return bytes(out)


def pack_u16(values) -> bytes:
    return _pack(values, 2)


def pack_u24(values) -> bytes:
    return _pack(values, 3)


def pack_u32(values) -> bytes:
    return _pack(values, 4)


def unpack(data: bytes, width: int) -> list:
    """Inverse of ``pack_u16/u24/u32``."""
    if len(data) % width:
        raise ValueError("length is not a multiple of the integer width")
    return [int.from_bytes(data[i:i + width], "big") for i in range(0, len(data), width)]


# --------------------------------------------------------------------------- queries

@dataclass(frozen=True, slots=True)
class Query:
    """One DNS query as the metric sees it.

    ``cache_hit`` is reserved for a later cached-query filter (§6.1) and is
    ignored by the metric.
    """
    timestamp_ns: int
    client: str
    qname: str
    qtype: int
    cache_hit: Optional[bool] = None
    labels: Optional[tuple] = None   # wire labels, only for a name with a dot inside a label
    qclass: int = 1
    hop: bytes = b""                 # hop-by-hop fields (hop_record()), empty without the raw message


_RFC3339 = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:\d{2})$")


def parse_timestamp_ns(text: str) -> int:
    """Parse an RFC 3339 timestamp with up to nanosecond precision to integer Unix ns.

    Raises:
        ValueError: If ``text`` is not such a timestamp.
    """
    from datetime import datetime, timezone, timedelta
    m = _RFC3339.match(str(text or "").strip())
    if not m:
        raise ValueError(f"not an RFC 3339 timestamp: {text!r}")
    year, month, day, hour, minute, second, frac, tz = m.groups()
    if tz in ("Z", "z"):
        offset = timezone.utc
    else:
        sign = 1 if tz[0] == "+" else -1
        offset = timezone(sign * timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6])))
    base = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=offset)
    frac_ns = int((frac or "0")[:9].ljust(9, "0"))
    return int(base.timestamp()) * 1_000_000_000 + frac_ns


class UnknownQueryType(ValueError):
    """A query type mnemonic without a number (the collector's ``"UNKNOWN"``, ``"-"``)."""


# Bucket for query types the collector could not name, in logs without the raw message
# (TYPE0 is reserved and never a real query type).
UNKNOWN_QTYPE = 0


def qtype_number(qtype) -> int:
    """Numeric RR type of a type mnemonic (``"AAAA"`` -> 28, ``"TYPE65"`` -> 65) or number.

    Raises:
        UnknownQueryType: If the type is unknown (a ``ValueError``).
    """
    if isinstance(qtype, int) and not isinstance(qtype, bool):
        value = qtype
    else:
        try:
            value = int(dns.rdatatype.from_text(str(qtype).strip()))
        except Exception as e:
            raise UnknownQueryType(f"unknown query type {qtype!r}") from e
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"query type {qtype!r} out of range")
    return value


def _strip_root(qname: str) -> str:
    return qname[:-1] if qname.endswith(".") else qname


def query_from_event(event: dict, qname: Optional[str] = None,
                     unknown_qtype: Optional[int] = None) -> Optional[Query]:
    """Build a ``Query`` from a DNS-collector event; ``None`` for a response.

    The query type is the number from the raw message (``tunframe.qtype_num``)
    when the line has one, else the collector's mnemonic (``dns.qtype``).

    Args:
        event: Parsed DNS-collector event.
        qname: The query name as captured. Pass it when the event's
            ``dns.qname`` has been rewritten (``apply_subdomain_case_to_event``).
        unknown_qtype: Number to use for a mnemonic without one instead of
            raising (see ``UNKNOWN_QTYPE``).

    Raises:
        ValueError: Missing query name, timestamp or an unknown query type
            (``UnknownQueryType``, unless ``unknown_qtype`` is given).
    """
    if is_response(event):
        return None
    name = qname if qname is not None else json_safe_get(event, "dns.qname")
    if not isinstance(name, str):
        raise ValueError("event has no query name")
    qtype = qtype_num(event)
    if qtype is None:
        try:
            qtype = qtype_number(json_safe_get(event, "dns.qtype"))
        except UnknownQueryType:
            if unknown_qtype is None:
                raise
            qtype = unknown_qtype
    labels = json_safe_get(event, "tunframe.qname_labels")
    msg = wire.wire_of(event)
    return Query(
        timestamp_ns=parse_timestamp_ns(json_safe_get(event, "dnstap.timestamp-rfc3339ns", "")),
        client=str(json_safe_get(event, "network.query-ip", "")),
        qname=_strip_root(name),
        qtype=qtype,
        labels=tuple(labels) if isinstance(labels, list) else None,
        qclass=_qclass(event),
        hop=hop_record(msg, records=True) if msg is not None else b"",
    )


def _qclass(event: dict) -> int:
    """Numeric query class: from the raw message, else the collector's mnemonic (0 if it has none)."""
    value = json_safe_get(event, "tunframe.qclass_num")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    try:
        return int(dns.rdataclass.from_text(str(json_safe_get(event, "dns.qclass", "IN")).strip()))
    except Exception:
        return 0


# --------------------------------------------------------------------------- raw message encodings

def _wire_name(labels) -> bytes:
    """Uncompressed wire form of a name (length-prefixed labels, root octet)."""
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def _record_bytes(rr) -> bytes:
    """One record, self-delimiting: type, class, TTL, RDLENGTH (u16, u16, u32, u16) and the RDATA as sent."""
    return rr.rtype.to_bytes(2, "big") + rr.rclass.to_bytes(2, "big") + rr.ttl.to_bytes(4, "big") + \
        rr.rdlength.to_bytes(2, "big") + rr.rdata


def hop_record(msg, records: bool) -> bytes:
    """The hop-by-hop fields of one message, reversible and self-delimiting.

    ID and flags (u16 each); the OPT record (``0`` if absent, else ``1``, UDP
    size u16, extended RCODE/version/DO/Z as u32, RDLENGTH u16 and the options
    as sent); with ``records`` (queries) also every non-OPT record: count u16,
    then per record its section (u8), its owner name uncompressed and
    ``_record_bytes()``. Prefixed with its own length (u32).
    """
    out = msg.id.to_bytes(2, "big") + msg.flags.to_bytes(2, "big")
    if msg.opt is None:
        out += b"\x00"
    else:
        o = msg.opt
        ttl = (o.ext_rcode << 24) | (o.version << 16) | (int(o.do) << 15) | o.z
        options = b"".join(code.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data for code, data in o.options)
        out += b"\x01" + o.udp_size.to_bytes(2, "big") + ttl.to_bytes(4, "big") + len(options).to_bytes(2, "big") + options
    if records:
        rrs = list(msg.records())
        out += len(rrs).to_bytes(2, "big")
        for section, rr in rrs:
            out += _SECTIONS[section] + _wire_name(rr.owner) + _record_bytes(rr)
    return len(out).to_bytes(4, "big") + out


_SECTIONS = {"answer": b"\x01", "authority": b"\x02", "additional": b"\x03"}


def response_records(msg) -> bytes:
    """The records of a response for the downlink stream, reversible and self-delimiting.

    Per section (answer, authority, additional; OPT excluded) the count (u16),
    then per record: owner ``0`` if it is the query name, else ``1`` and the
    owner uncompressed; then ``_record_bytes()``.
    """
    qname = msg.questions[-1].labels if msg.questions else None
    out = b""
    for section in ("answer", "authority", "additional"):
        rrs = getattr(msg, section)
        out += len(rrs).to_bytes(2, "big")
        for rr in rrs:
            out += b"\x00" if rr.owner == qname else b"\x01" + _wire_name(rr.owner)
            out += _record_bytes(rr)
    return out


def _text_records(event: dict) -> bytes:
    """Fallback for logs without the raw message: the records as the collector wrote them (not exact)."""
    out = b""
    for section in ("an", "ns", "ar"):
        rrs = [rr for rr in (json_safe_get(event, f"dns.resource-records.{section}") or []) if isinstance(rr, dict)]
        out += len(rrs).to_bytes(2, "big")
        for rr in rrs:
            try:
                rtype = qtype_number(rr.get("rdatatype"))
            except ValueError:
                rtype = UNKNOWN_QTYPE
            ttl = rr.get("ttl") if isinstance(rr.get("ttl"), int) else 0
            owner = str(rr.get("name", "")).encode("utf-8", "surrogateescape")
            rdata = str(rr.get("rdata", "")).encode("utf-8", "surrogateescape")
            out += rtype.to_bytes(2, "big") + (ttl & 0xFFFFFFFF).to_bytes(4, "big")
            out += len(owner).to_bytes(2, "big") + owner + len(rdata).to_bytes(2, "big") + rdata
    return out


@dataclass(frozen=True, slots=True)
class Response:
    """One DNS response as the downlink bound sees it."""
    timestamp_ns: int
    client: str
    rcode: int
    records: bytes        # response_records() (or _text_records() without the raw message)
    hop: bytes = b""      # hop_record(records=False), empty without the raw message
    exact: bool = True    # False: built from the collector's text


_RCODES = {"NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "NOTIMP": 4, "REFUSED": 5, "YXDOMAIN": 6,
           "YXRRSET": 7, "NXRRSET": 8, "NOTAUTH": 9, "NOTZONE": 10, "DSOTYPENI": 11, "BADSIG": 16, "BADKEY": 17,
           "BADTIME": 18, "BADMODE": 19, "BADNAME": 20, "BADALG": 21, "BADTRUNC": 22, "BADCOOKIE": 23}


def response_from_event(event: dict) -> Optional[Response]:
    """Build a ``Response`` from a DNS-collector event; ``None`` for a query.

    Raises:
        ValueError: Missing or invalid timestamp.
    """
    if not is_response(event):
        return None
    timestamp = parse_timestamp_ns(json_safe_get(event, "dnstap.timestamp-rfc3339ns", ""))
    client = str(json_safe_get(event, "network.query-ip", ""))
    msg = wire.wire_of(event)
    if msg is not None:
        return Response(timestamp, client, msg.rcode, response_records(msg), hop_record(msg, records=False))
    rcode = _RCODES.get(str(json_safe_get(event, "dns.rcode", "")), 0xFFFF)
    return Response(timestamp, client, rcode, _text_records(event), exact=False)


# --------------------------------------------------------------------------- case

def resolve_case(subdomain_case: str, source: str, encoding: Optional[str] = None) -> tuple:
    """Decide whether letter case can carry information to the attacker.

    Args:
        subdomain_case: ``global.subdomain_case`` (already parsed).
        source: ``"dnsexfiltrator"``, ``"replay"`` or anything else (unknown traffic).
        encoding: The DNSExfiltrator encoding of the configuration.

    Returns:
        tuple: ``(case, reason)`` with case ``"lowercase"`` or ``"keep"``.

    Raises:
        ValueError: For a DNSExfiltrator source whose encoding is missing or
            unknown (case cannot be decided from the configuration).
    """
    if subdomain_case == "0x20":
        return CASE_LOWER, ("global.subdomain_case is 0x20: a resolver with 0x20 encoding randomises letter case, "
                            "so case carries no information to the attacker (Paxson §5.3)")
    if source == "dnsexfiltrator":
        enc = str(encoding or "").strip().lower()
        if enc in LOWERCASE_ENCODINGS:
            return CASE_LOWER, f"DNSExfiltrator with encoding {enc}: the client lowercases every query"
        raise ValueError(f"cannot decide letter case for DNSExfiltrator encoding {encoding!r}: "
                         f"known lowercase encodings are {', '.join(sorted(LOWERCASE_ENCODINGS))}")
    what = "tunnel replay: the encoding of the recorded tool is unknown" if source == "replay" else \
        "traffic of unknown origin"
    return CASE_KEEP, f"{what}; case is kept as in Paxson §5.3 (global.subdomain_case={subdomain_case} only changes the log view)"


def query_name(qname: str, case: str, labels: Optional[tuple] = None) -> str:
    """The name that enters the name stream, see the module docstring.

    A name that would break the ``".."`` separator (leading or trailing dot,
    an empty label inside) or that starts with a backslash is escaped
    reversibly (``escape_name()``); every other name is used as is. A name
    whose wire ``labels`` contain a dot inside a label is encoded label by
    label (``escape_labels()``), so it stays distinct from the name with
    those dots as label boundaries.

    Raises:
        ValueError: For an unknown case mode.
    """
    if labels and any("." in label for label in labels):
        return escape_labels(_case_labels(list(labels), case))
    qname = _strip_root(qname)
    if case == CASE_KEEP:
        name = qname
    elif case == CASE_LOWER:
        name = ascii_lower(split_name(qname).subdomain)   # DNS case is ASCII only; other bytes keep their value
    else:
        raise ValueError(f"unknown case mode {case!r}")
    if name.startswith((".", "\\")) or name.endswith(".") or ".." in name:
        return escape_name(name)
    return name


def escape_name(name: str) -> str:
    """Reversible form without dots for a name that would break the ``".."`` separator.

    ``"\\"`` + the name with ``\\`` -> ``\\\\`` and ``.`` -> ``\\d``. The
    result contains no dot and is the only kind of name that starts with a
    backslash, so the name stream stays splittable and decodable. Only names
    with non-DNS characters (malformed-name rule) can need it.
    """
    return "\\" + name.replace("\\", "\\\\").replace(".", "\\d")


def _case_labels(labels: list, case: str) -> list:
    """The wire labels that enter the name stream in ``case`` mode (all, or those left of the eTLD+1)."""
    if case == CASE_KEEP:
        return labels
    if case != CASE_LOWER:
        raise ValueError(f"unknown case mode {case!r}")
    registered = registered_domain(".".join(labels))
    keep = len(labels)
    if registered:
        keep = next((k for k in range(len(labels)) if len(".".join(labels[k:])) == len(registered)), 0)
    return [ascii_lower(label) for label in labels[:keep]]


def escape_labels(labels: list) -> str:
    r"""Reversible form of a name whose labels contain dots.

    ``\\l`` (two backslashes and ``l``) + the labels joined by ``.``, each with
    ``\`` -> ``\\`` and ``.`` -> ``\d``. An ``escape_name()`` result starts
    with one backslash followed by any character but a backslash, or with
    three backslashes; a plain name never starts with one. So the forms cannot
    collide, and no empty label (``..``) occurs.
    """
    return LABELS_PREFIX + ".".join(label.replace("\\", "\\\\").replace(".", "\\d") for label in labels)


def unescape_labels(name: str) -> list:
    """Inverse of ``escape_labels()``: the labels."""
    if not name.startswith(LABELS_PREFIX):
        raise ValueError(f"not an escaped label name: {name!r}")
    body = name[len(LABELS_PREFIX):]
    return [unescape_name("\\" + part) for part in body.split(".")] if body else []


LABELS_PREFIX = "\\\\l"


def unescape_name(name: str) -> str:
    """Inverse of ``escape_name()``; names without the leading backslash are returned unchanged."""
    if not name.startswith("\\"):
        return name
    out, i, body = [], 0, name[1:]
    while i < len(body):
        if body[i] != "\\":
            out.append(body[i])
            i += 1
        elif i + 1 < len(body) and body[i + 1] in ("\\", "d"):
            out.append("\\" if body[i + 1] == "\\" else ".")
            i += 2
        else:
            raise ValueError(f"not an escaped name: {name!r}")
    return "".join(out)


def _encode(name: str) -> bytes:
    return name.encode("utf-8", "surrogateescape")


# --------------------------------------------------------------------------- streams and bound

@dataclass
class Streams:
    """The uncompressed streams of one group (inputs of the compressors)."""
    names: bytes          # variant A
    distinct: bytes       # variant B: D
    index: bytes          # variant B: idx as u24
    types: bytes          # u16
    times: bytes          # u32 intervals in units of R (empty if L < 2)
    count: int            # L
    distinct_count: int   # |D|
    classes: bytes = b""  # u16 query classes
    hop: bytes = b""      # hop_record() of every query that has one


def encode_streams(queries: list, case: str, resolution_ns: int = TIME_RESOLUTION_NS) -> Streams:
    """Encode a group's queries into the five streams (sorted by time, stable)."""
    ordered = sorted(queries, key=lambda q: q.timestamp_ns)
    names = [_encode(query_name(q.qname, case, q.labels)) for q in ordered]
    first = {}
    for n in names:
        first.setdefault(n, len(first) + 1)
    distinct = list(first)
    half = resolution_ns // 2
    dts = [(b.timestamp_ns - a.timestamp_ns + half) // resolution_ns for a, b in zip(ordered, ordered[1:])]
    return Streams(
        names=SEPARATOR.join(names) + SEPARATOR,
        distinct=SEPARATOR.join(distinct) + SEPARATOR,
        index=pack_u24(first[n] for n in names),
        types=pack_u16(q.qtype for q in ordered),
        times=pack_u32(dts),
        count=len(ordered),
        distinct_count=len(distinct),
        classes=pack_u16(q.qclass for q in ordered),
        hop=b"".join(q.hop for q in ordered),
    )


def split_names(stream: bytes) -> list:
    """Inverse of the name concatenation: ``b"a..bb.."`` -> ``[b"a", b"bb"]``."""
    if not stream.endswith(SEPARATOR):
        raise ValueError("name stream is not terminated")
    return stream[:-len(SEPARATOR)].split(SEPARATOR)


@dataclass
class GroupBound:
    """Paxson bound of one group of queries, in bytes."""
    I: int
    I_name: int
    I_type: int
    I_time: int
    variant: str          # "A" (all names) or "B" (distinct names + index)
    compressors: dict     # winning compressor per stream
    L: int
    D: int
    case: str
    case_reason: str = ""
    client: str = ""
    domain: str = ""
    first_ns: int = 0
    last_ns: int = 0
    I_class: int = 0
    I_hop: int = 0        # hop-by-hop fields, not part of I
    hop_queries: int = 0  # queries with the raw message (the others have no hop-by-hop fields)

    def as_dict(self) -> dict:
        return {"client": self.client, "domain": self.domain, "I": self.I, "I_name": self.I_name,
                "I_type": self.I_type, "I_class": self.I_class, "I_time": self.I_time, "I_hop": self.I_hop,
                "variant": self.variant, "compressors": self.compressors, "L": self.L, "D": self.D,
                "hop_queries": self.hop_queries, "case": self.case, "case_reason": self.case_reason}


def bound(queries: list, case: str, compressors: Iterable[str] = DEFAULT_COMPRESSORS,
          resolution_ns: int = TIME_RESOLUTION_NS) -> GroupBound:
    """Paxson bound of one group of queries.

    Raises:
        ValueError: For an empty group or a name that breaks the separator.
        OverflowError: If |D|, a query type or an interval does not fit its integer width.
    """
    if not queries:
        raise ValueError("empty group")
    compressors = tuple(compressors)
    s = encode_streams(queries, case, resolution_ns)
    a, a_c = best(s.names, compressors)
    d, d_c = best(s.distinct, compressors)
    i, i_c = best(s.index, compressors)
    if a <= d + i:
        i_name, variant, winners = a, "A", {"names": a_c}
    else:
        i_name, variant, winners = d + i, "B", {"distinct": d_c, "index": i_c}
    i_type, winners["types"] = best(s.types, compressors)
    i_class, winners["classes"] = best(s.classes, compressors)
    if s.count >= 2:
        i_time, winners["times"] = best(s.times, compressors)
    else:
        i_time = 0
    i_hop = 0
    if s.hop:
        i_hop, winners["hop"] = best(s.hop, compressors)
    stamps = [q.timestamp_ns for q in queries]
    return GroupBound(I=i_name + i_type + i_class + i_time, I_name=i_name, I_type=i_type, I_time=i_time,
                      variant=variant, compressors=winners, L=s.count, D=s.distinct_count, case=case,
                      first_ns=min(stamps), last_ns=max(stamps), I_class=i_class, I_hop=i_hop,
                      hop_queries=sum(1 for q in queries if q.hop))


@dataclass
class DownStreams:
    """The uncompressed downlink streams of one group of responses."""
    records: bytes        # response_records() of every response, in order
    rcodes: bytes         # u16
    times: bytes          # u32 intervals in units of R (empty if L < 2)
    hop: bytes            # hop_record(records=False) of every response that has one
    count: int


def encode_down_streams(responses: list, resolution_ns: int = TIME_RESOLUTION_NS) -> DownStreams:
    """Encode a group's responses into the downlink streams (sorted by time, stable)."""
    ordered = sorted(responses, key=lambda r: r.timestamp_ns)
    half = resolution_ns // 2
    dts = [(b.timestamp_ns - a.timestamp_ns + half) // resolution_ns for a, b in zip(ordered, ordered[1:])]
    return DownStreams(records=b"".join(r.records for r in ordered), rcodes=pack_u16(r.rcode for r in ordered),
                       times=pack_u32(dts), hop=b"".join(r.hop for r in ordered), count=len(ordered))


@dataclass
class DownGroupBound:
    """Downlink bound of one group of responses, in bytes."""
    I: int
    I_records: int
    I_rcode: int
    I_time: int
    I_hop: int            # hop-by-hop fields, not part of I
    L: int
    exact: bool           # every response came with the raw message
    compressors: dict
    client: str = ""
    domain: str = ""
    first_ns: int = 0
    last_ns: int = 0

    def as_dict(self) -> dict:
        return {"client": self.client, "domain": self.domain, "I": self.I, "I_records": self.I_records,
                "I_rcode": self.I_rcode, "I_time": self.I_time, "I_hop": self.I_hop, "L": self.L,
                "exact": self.exact, "compressors": self.compressors}


def bound_down(responses: list, compressors: Iterable[str] = DEFAULT_COMPRESSORS,
               resolution_ns: int = TIME_RESOLUTION_NS) -> DownGroupBound:
    """Downlink bound of one group of responses: ``I = I_records + I_rcode + I_time``.

    Raises:
        ValueError: For an empty group.
        OverflowError: If an RCODE or an interval does not fit its integer width.
    """
    if not responses:
        raise ValueError("empty group")
    compressors = tuple(compressors)
    s = encode_down_streams(responses, resolution_ns)
    winners = {}
    i_records, winners["records"] = best(s.records, compressors)
    i_rcode, winners["rcodes"] = best(s.rcodes, compressors)
    i_time = 0
    if s.count >= 2:
        i_time, winners["times"] = best(s.times, compressors)
    i_hop = 0
    if s.hop:
        i_hop, winners["hop"] = best(s.hop, compressors)
    stamps = [r.timestamp_ns for r in responses]
    return DownGroupBound(I=i_records + i_rcode + i_time, I_records=i_records, I_rcode=i_rcode, I_time=i_time,
                          I_hop=i_hop, L=s.count, exact=all(r.exact for r in responses), compressors=winners,
                          first_ns=min(stamps), last_ns=max(stamps))


# --------------------------------------------------------------------------- window collector

def _rate(nbytes, first_ns, last_ns):
    seconds = (last_ns - first_ns) / 1e9
    return (nbytes / seconds if seconds > 0 else None), seconds


@dataclass
class PaxsonWindow:
    """Collects the tunnel queries and responses of one window and computes the Paxson bounds.

    Groups are (client, eTLD+1) of the window's tunnel domains. For every
    line, ``leaked_mask`` has bit ``i`` set if it got past detector ``i`` (its
    domain was allowlisted or not yet flagged), so each detector's bound covers
    exactly the lines that passed before its alarm. Queries give the uplink
    bound, responses the downlink bound; the hop-by-hop parts of both are kept
    apart (``I_hop``, see documentation/detectors.md, Data channels).

    Args:
        case_by_domain: ``{domain: (case, reason)}`` for every tunnel domain.
        one_transfer: The domains carry one transfer (DNSExfiltrator).
        compressors: Compressor names, see ``parse_compressors``.
    """
    case_by_domain: dict
    one_transfer: bool = False
    compressors: tuple = DEFAULT_COMPRESSORS
    _groups: dict = field(default_factory=dict)
    _down: dict = field(default_factory=dict)
    qtype_fallback: int = 0   # queries whose type the log did not name (counted as UNKNOWN_QTYPE)

    def _check(self, domain: str) -> None:
        if domain not in self.case_by_domain:
            raise ValueError(f"no case setting for tunnel domain {domain!r}")

    def add(self, query: Query, domain: str, leaked_mask: int) -> None:
        self._check(domain)
        self._groups.setdefault((query.client, domain), []).append((query, leaked_mask))

    def add_response(self, response: Response, domain: str, leaked_mask: int) -> None:
        self._check(domain)
        self._down.setdefault((response.client, domain), []).append((response, leaked_mask))

    def add_event(self, event: dict, qname: str, domain: str, leaked_mask: int) -> None:
        """Add a DNS-collector event: a query to the uplink, a response to the downlink bound.

        A name restored by ``restore_raw_names()`` (one character per wire
        byte) is turned into the form the streams encode (UTF-8 with
        ``surrogateescape``), so the stream holds exactly the wire bytes.
        """
        if is_response(event):
            self.add_response(response_from_event(event), domain, leaked_mask)
            return
        if isinstance(qname, str) and is_raw_qname(event):
            qname = wire_bytes(qname, True).decode("utf-8", "surrogateescape")
        try:
            query = query_from_event(event, qname)
        except UnknownQueryType:
            # Older log without the raw message, type outside the collector's table: one
            # bucket for all of them (under-counts I_type; counted in paxson_qtype_fallback).
            self.qtype_fallback += 1
            query = query_from_event(event, qname, unknown_qtype=UNKNOWN_QTYPE)
        self.add(query, domain, leaked_mask)

    def _bound(self, queries, domain, client):
        case, reason = self.case_by_domain[domain]
        b = bound(queries, case, self.compressors)
        b.case_reason, b.client, b.domain = reason, client, domain
        return b

    def _bound_down(self, responses, domain, client):
        b = bound_down(responses, self.compressors)
        b.client, b.domain = client, domain
        return b

    @staticmethod
    def _per_detector(groups: dict, compute, n_detectors: int, keys=("I", "I_hop")):
        """Bound per group, and per detector over the lines that passed before its alarm.

        Returns:
            tuple: ``(bounds, per_detector)``; ``per_detector[i][key][domain]``.
        """
        bounds = []
        per_detector = [{key: {} for key in keys} for _ in range(n_detectors)]
        for (client, domain), entries in sorted(groups.items()):
            lines = [line for line, _ in entries]
            full = compute(lines, domain, client)
            bounds.append(full)
            for i in range(n_detectors):
                leaked = [line for line, mask in entries if mask >> i & 1]
                part = full if len(leaked) == len(entries) else (compute(leaked, domain, client) if leaked else None)
                for key in keys:
                    value = getattr(part, key) if part is not None else 0
                    per_detector[i][key][domain] = per_detector[i][key].get(domain, 0) + value
        return bounds, per_detector

    @staticmethod
    def _by_domain(bounds, keys) -> dict:
        by_domain = {}
        for b in bounds:
            agg = by_domain.setdefault(b.domain, {**{key: 0 for key in keys}, "clients": 0,
                                                  "_first": b.first_ns, "_last": b.last_ns})
            for key in keys:
                agg[key] += getattr(b, key)
            agg["clients"] += 1
            agg["_first"], agg["_last"] = min(agg["_first"], b.first_ns), max(agg["_last"], b.last_ns)
        return by_domain

    def finish(self, n_detectors: int) -> tuple:
        """Compute the bounds.

        Returns:
            tuple: ``(window, per_detector)``. ``window`` holds the window
            statistics (``paxson_bound_bytes``, ``paxson_by_domain``,
            ``paxson_groups``, ``tunnel_active_seconds``,
            ``exfil_rate_bytes_per_s``, the downlink ``paxson_down_*`` and the
            hop-by-hop ``paxson_*_hop_bound_bytes``). ``per_detector`` is a
            list with ``paxson_up_bytes``, ``paxson_up_bytes_by_domain``,
            ``paxson_up_hop_bytes``, ``paxson_down_bytes``,
            ``paxson_down_bytes_by_domain``, ``paxson_down_hop_bytes`` and
            ``exfil_rate_bytes_per_s`` per detector.
        """
        up, up_det = self._per_detector(self._groups, self._bound, n_detectors)
        down, down_det = self._per_detector(self._down, self._bound_down, n_detectors)
        by_domain = self._by_domain(up, ("I", "I_name", "I_type", "I_class", "I_time", "I_hop", "L"))
        for b in up:
            by_domain[b.domain]["case"] = b.case
        down_by_domain = self._by_domain(down, ("I", "I_records", "I_rcode", "I_time", "I_hop", "L"))
        for agg in list(by_domain.values()) + list(down_by_domain.values()):
            agg["rate_bytes_per_s"], agg["active_seconds"] = _rate(agg["I"], agg.pop("_first"), agg.pop("_last"))
        total = sum(b.I for b in up)
        down_total = sum(b.I for b in down)
        rate, active = (_rate(total, min(b.first_ns for b in up), max(b.last_ns for b in up))
                        if up else (None, 0.0))
        window = {
            "paxson_bound_bytes": total,
            "paxson_tunnel_queries": sum(g.L for g in up),
            "paxson_by_domain": by_domain,
            "paxson_groups": [g.as_dict() for g in up],
            "paxson_one_transfer": self.one_transfer,
            "paxson_qtype_fallback": self.qtype_fallback,
            "paxson_up_hop_bound_bytes": sum(b.I_hop for b in up),
            "paxson_hop_queries": sum(b.hop_queries for b in up),
            "paxson_down_bound_bytes": down_total,
            "paxson_tunnel_responses": sum(b.L for b in down),
            "paxson_down_by_domain": down_by_domain,
            "paxson_down_groups": [b.as_dict() for b in down],
            "paxson_down_hop_bound_bytes": sum(b.I_hop for b in down),
            "paxson_down_exact": all(b.exact for b in down),
            "tunnel_active_seconds": round(active, 3),
            "exfil_rate_bytes_per_s": rate,
        }
        per_detector = [{"paxson_up_bytes": sum(u["I"].values()), "paxson_up_bytes_by_domain": u["I"],
                         "paxson_up_hop_bytes": sum(u["I_hop"].values()),
                         "paxson_down_bytes": sum(d["I"].values()), "paxson_down_bytes_by_domain": d["I"],
                         "paxson_down_hop_bytes": sum(d["I_hop"].values()),
                         "exfil_rate_bytes_per_s": rate} for u, d in zip(up_det, down_det)]
        return window, per_detector

    def metadata(self) -> dict:
        return metadata(self.compressors, self.case_by_domain, self.one_transfer)


def _version(package: str) -> str:
    try:
        return _metadata.version(package)
    except Exception:
        return ""


def metadata(compressors: Iterable[str] = DEFAULT_COMPRESSORS, case_by_domain: Optional[dict] = None,
             one_transfer: bool = False) -> dict:
    """Parameters and library versions that determine the Paxson bound."""
    return {
        "metric": "Paxson bound (Paxson et al., USENIX Security 2013)",
        "grouping": GROUPING,
        "one_transfer": one_transfer,
        "time_resolution_ms": TIME_RESOLUTION_NS / 1e6,
        "separator": SEPARATOR.decode(),
        "integers": "big-endian unsigned: qtype u16, qclass u16, index u24, interval u32, rcode u16",
        "up": "I = I_name + I_type + I_class + I_time; I_hop (ID, flags, EDNS, records of a query) apart",
        "down": "I = I_records + I_rcode + I_time; I_hop (ID, flags, EDNS of a response) apart",
        "compressors": {name: COMPRESSORS[name].params for name in compressors},
        "case": {domain: {"case": c, "reason": r} for domain, (c, r) in sorted((case_by_domain or {}).items())},
        "versions": {"python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION,
                     "pyppmd": _version("pyppmd"), "dnspython": _version("dnspython"),
                     "tldextract": _version("tldextract")},
    }


def window_case(domains: Iterable[str], subdomain_case: str, source: str, encoding: Optional[str] = None) -> dict:
    """``{domain: (case, reason)}`` for every tunnel domain of a window, see ``resolve_case``."""
    return {registered_domain(d) or d: resolve_case(subdomain_case, source, encoding) for d in domains}
