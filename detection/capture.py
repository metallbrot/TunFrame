"""Merge the per-interface captures of a window into one pcap (classic libpcap format).

``main.py`` captures each window's DNS traffic in the pcap-replayer container
with one tcpdump per interface (``replay0`` for the replayed pcaps, the
resolver's client-network interface for live tools such as DNSExfiltrator),
because a single ``tcpdump -i any`` would also record the resolver's recursion
and write Linux cooked headers instead of Ethernet. ``merge_pcaps()`` interleaves
those files by timestamp into one Ethernet pcap that Wireshark and tcpreplay read.
Standard library only, so it runs on the host without Wireshark's ``mergecap``.
"""
import heapq
import struct
from pathlib import Path

# Magic numbers of the classic pcap format: microsecond and nanosecond timestamps.
MAGIC_US = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
GLOBAL_HEADER = 24
RECORD_HEADER = 16


class PcapHeader:
    """Global header of a classic pcap file: byte order, timestamp unit, snaplen, link type."""

    def __init__(self, endian: str, nanoseconds: bool, snaplen: int, linktype: int):
        self.endian, self.nanoseconds, self.snaplen, self.linktype = endian, nanoseconds, snaplen, linktype


def read_header(raw: bytes) -> PcapHeader:
    """Parse the 24-byte global header. Raises ``ValueError`` if it is not a classic pcap."""
    if len(raw) < GLOBAL_HEADER:
        raise ValueError("file shorter than a pcap header")
    for endian in ("<", ">"):
        magic = struct.unpack(endian + "I", raw[:4])[0]
        if magic in (MAGIC_US, MAGIC_NS):
            _, _, _, _, snaplen, linktype = struct.unpack(endian + "HHiIII", raw[4:GLOBAL_HEADER])
            return PcapHeader(endian, magic == MAGIC_NS, snaplen, linktype & 0x0FFFFFFF)
    raise ValueError("not a classic pcap file (pcapng is not supported)")


def _records(path: Path, header: PcapHeader, order: int):
    """Yield ``(timestamp_ns, order, orig_len, data)`` per packet; a truncated last record ends it."""
    scale = 1 if header.nanoseconds else 1000
    fmt = header.endian + "IIII"
    with open(path, "rb") as f:
        f.seek(GLOBAL_HEADER)
        while True:
            raw = f.read(RECORD_HEADER)
            if len(raw) < RECORD_HEADER:
                return
            sec, frac, incl, orig = struct.unpack(fmt, raw)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec * 1_000_000_000 + frac * scale, order, orig, data


def merge_pcaps(inputs, output) -> int:
    """Merge classic pcap files by timestamp into ``output`` (nanosecond timestamps).

    Missing, empty or unreadable inputs are skipped (a tcpdump that could not
    start leaves none). Packets with equal timestamps keep the order of
    ``inputs``.

    Returns:
        int: Packets written, or ``-1`` if no input was usable (``output`` is
        then not written).

    Raises:
        ValueError: The usable inputs have different link types, so one
            classic pcap cannot hold them.
    """
    sources = []
    for path in map(Path, inputs):
        try:
            with open(path, "rb") as f:
                header = read_header(f.read(GLOBAL_HEADER))
        except (OSError, ValueError):
            continue
        sources.append((path, header))
    if not sources:
        return -1
    linktypes = {header.linktype for _, header in sources}
    if len(linktypes) > 1:
        raise ValueError(f"different link types {sorted(linktypes)}: {', '.join(p.name for p, _ in sources)}")
    snaplen = max(header.snaplen for _, header in sources)
    count = 0
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    with open(output, "wb") as out:
        out.write(struct.pack("<IHHiIII", MAGIC_NS, 2, 4, 0, 0, snaplen, linktypes.pop()))
        streams = [_records(path, header, i) for i, (path, header) in enumerate(sources)]
        for ts, _, orig, data in heapq.merge(*streams, key=lambda r: (r[0], r[1])):
            out.write(struct.pack("<IIII", ts // 1_000_000_000, ts % 1_000_000_000, len(data), orig))
            out.write(data)
            count += 1
    return count
