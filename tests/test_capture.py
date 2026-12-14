"""Merging the per-interface captures of a window (detection/capture.py)."""
import struct

import pytest

from detection.capture import MAGIC_NS, MAGIC_US, merge_pcaps, read_header


def write_pcap(path, packets, endian='<', nanoseconds=False, linktype=1, snaplen=65535):
    """Write a classic pcap; ``packets`` are ``(seconds, fraction, data)``."""
    with open(path, 'wb') as f:
        f.write(struct.pack(endian + 'IHHiIII', MAGIC_NS if nanoseconds else MAGIC_US, 2, 4, 0, 0, snaplen, linktype))
        for sec, frac, data in packets:
            f.write(struct.pack(endian + 'IIII', sec, frac, len(data), len(data)) + data)
    return path


def read_pcap(path):
    raw = path.read_bytes()
    header = read_header(raw)
    out, pos = [], 24
    while pos < len(raw):
        sec, frac, incl, _ = struct.unpack('<IIII', raw[pos:pos + 16])
        out.append((sec * 1_000_000_000 + frac, raw[pos + 16:pos + 16 + incl]))
        pos += 16 + incl
    return header, out


def test_merge_interleaves_by_time_and_converts_to_nanoseconds(tmp_path):
    replay = write_pcap(tmp_path / '1-replay0.pcap', [(10, 1, b'r1'), (10, 500_000, b'r2')])
    client = write_pcap(tmp_path / '2-client.pcap', [(10, 250_000_000, b'c1'), (11, 0, b'c2')],
                        endian='>', nanoseconds=True)
    assert merge_pcaps([replay, client], tmp_path / 'out.pcap') == 4
    header, packets = read_pcap(tmp_path / 'out.pcap')
    assert header.nanoseconds and header.linktype == 1
    assert packets == [(10_000_001_000, b'r1'), (10_250_000_000, b'c1'), (10_500_000_000, b'r2'),
                       (11_000_000_000, b'c2')]


def test_merge_skips_missing_and_truncated_inputs(tmp_path):
    good = write_pcap(tmp_path / 'a.pcap', [(1, 0, b'x'), (2, 0, b'y')])
    with open(good, 'ab') as f:
        f.write(struct.pack('<IIII', 3, 0, 10, 10) + b'abc')  # cut off mid-record
    assert merge_pcaps([tmp_path / 'missing.pcap', good], tmp_path / 'out.pcap') == 2
    assert merge_pcaps([tmp_path / 'missing.pcap'], tmp_path / 'none.pcap') == -1
    assert not (tmp_path / 'none.pcap').exists()


def test_merge_refuses_different_link_types(tmp_path):
    a = write_pcap(tmp_path / 'a.pcap', [], linktype=1)
    b = write_pcap(tmp_path / 'b.pcap', [], linktype=113)
    with pytest.raises(ValueError):
        merge_pcaps([a, b], tmp_path / 'out.pcap')
