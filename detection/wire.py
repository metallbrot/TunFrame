"""Exact DNS message fields from the collector's raw payload (``extracted.dns_payload``).

DNS-collector's JSON is lossy where TunFrame needs exact numbers (DNS-collector
v3.3.9, ``dnsutils/dns_parser.go`` and ``edns_parser.go``):

* RDATA is decoded only for A, AAAA, CNAME, NS, PTR, MX, SRV, SOA, TXT, SVCB
  and HTTPS; every other type (NULL, DNAME, DNSKEY, CAA, unknown, ...) is
  ``"-"``. TXT strings are concatenated without their length octets.
* Query types outside its table become ``"UNKNOWN"``; 259 is named AMTRELAY
  (IANA: 260).
* Labels are joined with ``.`` unescaped, so a label containing the byte
  0x2E cannot be told from two labels.
* EDNS option data is decoded only for ECS and Extended DNS Errors, and no
  option length is written.

With ``extract.add-payload: true`` (docker/dns-collector/config/config.yml)
every line carries the whole DNS message base64-encoded. ``parse()`` walks it
with the same structural rules as the collector (compression pointers only to
prior data, names of at most 255 bytes, label types 0x40/0x80 invalid) and
keeps every field as it was on the wire. It never raises: a message that ends
early comes back with what was read and ``error`` set. No byte is lost: what
belongs to no complete question or record is kept in ``rest``.
"""
import base64
import binascii
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

HEADER_LEN = 12
TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_SOA, TYPE_PTR, TYPE_MX, TYPE_TXT = 1, 2, 5, 6, 12, 15, 16
TYPE_AAAA, TYPE_SRV, TYPE_DNAME, TYPE_OPT, TYPE_SVCB, TYPE_HTTPS = 28, 33, 39, 41, 64, 65
MAX_NAME_WIRE = 255   # RFC 1035: length octets + label bytes + root octet


class WireError(ValueError):
    """The message ends early or breaks the name encoding."""


@dataclass
class Question:
    labels: Tuple[bytes, ...]   # the query name's labels, as on the wire (root excluded)
    qtype: int
    qclass: int


@dataclass
class Record:
    owner: Tuple[bytes, ...]    # owner name labels (compression resolved)
    rtype: int
    rclass: int
    ttl: int
    rdlength: int               # RDLENGTH as sent
    rdata: bytes                # the RDLENGTH bytes as sent (compressed names stay compressed)
    rdata_offset: int = 0       # where the RDATA starts in the message (compressed names point into it)


@dataclass
class Opt:
    udp_size: int
    ext_rcode: int              # upper 8 bits of the RCODE
    version: int
    do: bool
    z: int                      # the 15 remaining flag bits
    rdlength: int               # all options (code, length, data) on the wire
    options: List[Tuple[int, bytes]] = field(default_factory=list)
    rdata: bytes = b""          # all options as sent, also where they break the option format


@dataclass
class WireMessage:
    length: int
    id: int = 0
    flags: int = 0              # the 16 flag bits of the header (QR .. RCODE)
    qdcount: int = 0
    ancount: int = 0
    nscount: int = 0
    arcount: int = 0
    questions: List[Question] = field(default_factory=list)
    answer: List[Record] = field(default_factory=list)
    authority: List[Record] = field(default_factory=list)
    additional: List[Record] = field(default_factory=list)   # without the OPT record
    opt: Optional[Opt] = None
    error: Optional[str] = None  # why parsing stopped early, None if the whole message was read
    rest: bytes = b""           # bytes after the last completely read question or record (trailing or cut off)

    @property
    def qr(self) -> bool:
        return bool(self.flags >> 15)

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF

    @property
    def rcode(self) -> int:
        """The full RCODE (EDNS upper bits included)."""
        return (self.flags & 0xF) | ((self.opt.ext_rcode << 4) if self.opt else 0)

    @property
    def question(self) -> Optional[Question]:
        """The first question (the collector reports the last one; TunFrame drops qdcount > 1)."""
        return self.questions[0] if self.questions else None

    def records(self):
        """Every record except OPT, with its section name."""
        for section in ("answer", "authority", "additional"):
            for rr in getattr(self, section):
                yield section, rr


def name_wire_length(labels) -> int:
    """Uncompressed wire length of a name: a length octet per label plus the root octet."""
    return sum(len(label) + 1 for label in labels) + 1


def read_name(payload: bytes, offset: int) -> Tuple[Tuple[bytes, ...], int]:
    """Read a (possibly compressed) name at ``offset``.

    Returns:
        tuple: ``(labels, end)``, ``end`` being the offset right after the name
        where it was found (after the first pointer if it is compressed).

    Raises:
        WireError: Message too short, a pointer that does not point to prior
            data, a reserved label type, or a name longer than 255 bytes.
    """
    labels = []
    end = None
    run_start = offset          # pointers must point before the start of the current run
    total = 1                   # root octet
    while True:
        if offset >= len(payload):
            raise WireError("name runs past the end of the message")
        length = payload[offset]
        if length == 0:
            if end is None:
                end = offset + 1
            return tuple(labels), end
        kind = length & 0xC0
        if kind == 0xC0:
            if offset + 2 > len(payload):
                raise WireError("compression pointer runs past the end of the message")
            pointer = struct.unpack_from("!H", payload, offset)[0] & 0x3FFF
            if pointer >= run_start:
                raise WireError("compression pointer does not point to prior data")
            if end is None:
                end = offset + 2
            run_start = offset = pointer
            continue
        if kind:
            raise WireError(f"reserved label type 0x{kind:02x}")
        if offset + 1 + length > len(payload):
            raise WireError("label runs past the end of the message")
        total += length + 1
        if total > MAX_NAME_WIRE:
            raise WireError("name longer than 255 bytes")
        labels.append(bytes(payload[offset + 1:offset + 1 + length]))
        offset += 1 + length


def _record(payload: bytes, offset: int) -> Tuple[Record, int]:
    owner, offset = read_name(payload, offset)
    if offset + 10 > len(payload):
        raise WireError("record header runs past the end of the message")
    rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", payload, offset)
    offset += 10
    if offset + rdlength > len(payload):
        raise WireError("RDATA runs past the end of the message")
    return (Record(owner, rtype, rclass, ttl, rdlength, bytes(payload[offset:offset + rdlength]), offset),
            offset + rdlength)


def _opt(rr: Record) -> Opt:
    opt = Opt(udp_size=rr.rclass, ext_rcode=rr.ttl >> 24, version=(rr.ttl >> 16) & 0xFF,
              do=bool(rr.ttl & 0x8000), z=rr.ttl & 0x7FFF, rdlength=rr.rdlength, rdata=rr.rdata)
    data, i = rr.rdata, 0
    while i + 4 <= len(data):
        code, length = struct.unpack_from("!HH", data, i)
        opt.options.append((code, bytes(data[i + 4:i + 4 + length])))
        i += 4 + length
    return opt


def parse(payload: bytes) -> Optional[WireMessage]:
    """Parse a DNS message; ``None`` for anything shorter than a header.

    Sections are read in order; when one breaks off, ``error`` says why and
    the sections read so far are kept. A second OPT record is kept as an
    ordinary additional record (the collector marks such a packet malformed).
    ``rest`` holds the bytes that belong to no complete question or record:
    trailing bytes, or everything from the one that broke off.
    """
    if not isinstance(payload, (bytes, bytearray)) or len(payload) < HEADER_LEN:
        return None
    msg = WireMessage(length=len(payload))
    (msg.id, msg.flags, msg.qdcount, msg.ancount,
     msg.nscount, msg.arcount) = struct.unpack_from("!HHHHHH", payload, 0)
    offset = done = HEADER_LEN   # done: end of the last complete question or record
    try:
        for _ in range(msg.qdcount):
            labels, offset = read_name(payload, offset)
            if offset + 4 > len(payload):
                raise WireError("question runs past the end of the message")
            qtype, qclass = struct.unpack_from("!HH", payload, offset)
            offset += 4
            msg.questions.append(Question(labels, qtype, qclass))
            done = offset
        for section, count in (("answer", msg.ancount), ("authority", msg.nscount), ("additional", msg.arcount)):
            for _ in range(count):
                rr, offset = _record(payload, offset)
                if rr.rtype == TYPE_OPT and section == "additional" and msg.opt is None:
                    msg.opt = _opt(rr)
                else:
                    getattr(msg, section).append(rr)
                done = offset
    except WireError as e:
        msg.error = str(e)
    msg.rest = bytes(payload[done:])
    return msg


def name_text(labels) -> str:
    """Labels joined with ``.``, one Latin-1 character per byte (the root name is ``""``)."""
    return ".".join(label.decode("latin-1") for label in labels)


# Types whose RDATA is fixed-width numbers followed by one name: struct format of the numbers.
_NAME_RDATA = {TYPE_CNAME: "!", TYPE_NS: "!", TYPE_PTR: "!", TYPE_DNAME: "!", TYPE_MX: "!H", TYPE_SRV: "!HHH"}
# Types the collector decodes to text that TunFrame keeps, with the only valid RDLENGTH if it is fixed.
_COLLECTOR_TEXT = {TYPE_A: 4, TYPE_AAAA: 16, TYPE_SOA: None, TYPE_SVCB: None, TYPE_HTTPS: None}


def rdata_text(payload: bytes, rr: Record) -> Optional[str]:
    """The RDATA of a record as text, one Latin-1 character per byte, in the collector's format.

    * CNAME, NS, PTR, DNAME: the target name; MX and SRV: the numbers and the
      target name, separated by spaces.
    * TXT: all strings concatenated, without their length octets.
    * A, AAAA, SOA, SVCB, HTTPS: ``None``, the collector's text is kept.
    * Every other type (``"-"`` in the collector's JSON), and RDATA that breaks
      the format of its type: the RDATA as sent.
    """
    raw = rr.rdata.decode("latin-1")
    if rr.rtype in _COLLECTOR_TEXT:
        return None if _COLLECTOR_TEXT[rr.rtype] in (None, rr.rdlength) else raw
    if rr.rtype == TYPE_TXT:
        out, i = [], 0
        while i < len(raw):
            end = i + 1 + rr.rdata[i]
            if end > len(raw):
                return raw
            out.append(raw[i + 1:end])
            i = end
        return "".join(out)
    if rr.rtype in _NAME_RDATA:
        numbers = _NAME_RDATA[rr.rtype]
        start = rr.rdata_offset + struct.calcsize(numbers)
        try:
            labels, end = read_name(payload, start)
        except WireError:
            return raw
        if end != rr.rdata_offset + rr.rdlength:
            return raw
        return " ".join([str(n) for n in struct.unpack_from(numbers, rr.rdata)] + [name_text(labels)])
    return raw


def payload_of(event) -> Optional[bytes]:
    """The raw DNS message of a collector event (``extracted.dns_payload``), or ``None``."""
    extracted = event.get("extracted") if isinstance(event, dict) else None
    encoded = extracted.get("dns_payload") if isinstance(extracted, dict) else None
    if not isinstance(encoded, str) or not encoded:
        return None
    try:
        return base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None


def wire_of(event) -> Optional[WireMessage]:
    """Parse the event's raw DNS message; ``None`` if the line has none (or not even a header)."""
    payload = payload_of(event)
    return parse(payload) if payload is not None else None


def channel_bytes(msg: WireMessage, name_payload: int) -> dict:
    """Raw bytes per data channel of one message (see documentation/detectors.md, Data channels).

    Args:
        msg: The parsed message.
        name_payload: Bytes of the query name left of the registered domain
            (computed by the caller, which knows the registered domain).

    Returns:
        dict: For a query ``{"name", "edns", "records", "rest"}``, for a response
        ``{"answer", "authority", "additional", "edns", "rest"}``. ``edns`` is the
        OPT RDLENGTH (every option with its code and length), a record counts
        its RDLENGTH (``records``, i.e. records in a query, also its owner name),
        ``rest`` the bytes outside every complete question and record.
    """
    edns = msg.opt.rdlength if msg.opt else 0
    if not msg.qr:
        records = sum(name_wire_length(rr.owner) + rr.rdlength for _, rr in msg.records())
        return {"name": name_payload, "edns": edns, "records": records, "rest": len(msg.rest)}
    out = {section: sum(rr.rdlength for rr in getattr(msg, section))
           for section in ("answer", "authority", "additional")}
    out["edns"] = edns
    out["rest"] = len(msg.rest)
    return out
