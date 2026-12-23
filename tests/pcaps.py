"""Synthetic pcaps for the network model tests."""
import ipaddress
import struct

from detection.capture import MAGIC_US
from tests.helpers import wire_message

START = 1_790_000_000


def frame(src, dst, sport, dport, payload, proto=17):
    """One Ethernet/IPv4 frame with correct lengths (checksums left 0: tcprewrite fills them in)."""
    if proto == 17:
        transport = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    else:
        transport = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 2, 1024, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0, 64, proto, 0,
                     ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return b"\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\x00" + ip + transport


def write_pcap(path, packets):
    """Write ``(seconds since START, frame)`` pairs as a classic pcap and return ``path``."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", MAGIC_US, 2, 4, 0, 0, 262144, 1))
        for when, data in packets:
            micros = round((START + when) * 1_000_000)
            f.write(struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000, len(data), len(data)) + data)
    return path


def lookup(when, client, server, name, txid, qtype="A", answered=True, ttl=300, rdata="192.0.2.1"):
    """The packets of one lookup: the query and, 10 ms later, its answer."""
    sport = 40000 + txid % 20000
    answers = [{"rdatatype": qtype, "rdata": rdata, "ttl": ttl}] if qtype == "A" else []
    query = (when, frame(client, server, sport, 53, wire_message(name, qtype=qtype, msg_id=txid)))
    if not answered:
        return [query]
    reply = wire_message(name, qr=True, qtype=qtype, answers=answers, msg_id=txid)
    return [query, (when + 0.01, frame(server, client, 53, sport, reply))]


def stub_traffic(clients, server="10.0.0.53", minutes=10, per_minute=3, first_txid=1):
    """Every client asks ``server`` for a few names in every minute."""
    packets, txid = [], first_txid
    for minute in range(minutes):
        for i, client in enumerate(clients):
            for n in range(per_minute):
                packets += lookup(minute * 60 + i + n * 5, client, server, f"www.site{(i + n + minute) % 7}.com", txid)
                txid += 1
    return sorted(packets, key=lambda p: p[0])
