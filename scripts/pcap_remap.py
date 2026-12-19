"""Rewrite recorded pcaps as if every client had asked TunFrame's resolver.

TunFrame models a company network: stub clients in 172.16.0.0/16, one internal
recursive resolver (172.16.0.2) and a passive monitor on the link between them.
A recorded pcap has its own clients and servers. This script maps them into the
model (documentation/network-model.md). It runs before an experiment; main.py
replays the pcaps named in config.yaml and rewrites nothing.

Pass all pcaps of one experiment in one call, so that no two hosts share an
address by accident::

    python3 scripts/pcap_remap.py --benign pcaps/benign.pcap --tunnel pcaps/iodine.pcap tunnel.com

1. every address gets a role (server, client, forwarder); a pcap recorded
   behind a resolver does not fit the vantage point and is rejected,
2. one benign client, chosen by seed, gets the tunnel client's address, so the
   tunnel hides in the traffic of an ordinary host,
3. every other client gets its own address, every server becomes the resolver
   (``--benign-hosts N`` merges the benign clients into N hosts before step 2),
4. ``tcprewrite`` rewrites the addresses; the result is checked packet by packet.

``x.pcap`` becomes ``x__remapped.pcap`` next to it, with the manifest
``x__remapped.json``; the recorded file is not changed. ``--check`` only reports
whether the pcaps fit and writes nothing. ``--exclude-host`` leaves out single
hosts. Names, payloads, TTLs and timestamps
stay as recorded. Ground truth is never an address: tunnels are identified by
their registered domain only.
"""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import math
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.network_model import (  # noqa: E402
    CLIENT_NETWORK, GATEWAY_IP, RESOLVER_IP, TUNNEL_CLIENT_IP)
from detection.capture import MAGIC_US, read_packets  # noqa: E402
from detection.detector_base.feature_extraction import normalize_name, registered_domain  # noqa: E402
from detection.wire import WireError, name_text, read_name  # noqa: E402

KEEPLIST = PROJECT_ROOT / "docker" / "dns-collector" / "config" / "ip_keeplist.txt"
BUCKET_NS = 60 * 1_000_000_000      # statistics window: one minute
# A client is the upstream side of a resolver if more than MAX_SERVERS servers answer it and its
# STUB_SERVERS busiest ones (resolv.conf allows three) give less than MIN_STUB_SHARE of the answers.
# Only answers count: an ordinary host may probe every root server although a firewall blocks it. A
# stub that runs an occasional `dig @server` gets almost everything from its own resolver.
MAX_SERVERS, STUB_SERVERS, MIN_STUB_SHARE = 10, 3, 0.9
MAX_PTR_SHARE, MAX_MX_SHARE = 0.5, 0.1   # log analysers and scanners; mail servers
ASSUMED_WINDOW_SECONDS = 600        # for the warning about a silent benign host, if no window is known
QTYPES = {1: "A", 28: "AAAA", 12: "PTR", 15: "MX", 16: "TXT", 65: "HTTPS"}
SUFFIX = "__remapped"
STATISTICS = ("query_rate_per_min", "distinct_domains", "coverage",
              *(f"share_{name}" for name in (*QTYPES.values(), "other")))


class RemapError(ValueError):
    """A pcap does not fit the network model, or the rewrite is not what the map says.

    ``manifest`` holds what was found out until then, if the run got that far.
    """
    manifest = None


# --------------------------------------------------------------------------- packets

@dataclass(frozen=True, slots=True)
class Packet:
    """The addressing of one IPv4 packet to or from port 53; ``dns`` is the UDP payload (``b""`` for TCP and fragments)."""
    src: bytes
    dst: bytes
    sport: int      # 0 in a later IP fragment
    dport: int
    udp: bool
    dns: bytes

    @property
    def from_server(self) -> bool:
        """From port 53. Between two port-53 endpoints the QR bit decides."""
        if self.sport == 53 and self.dport == 53 and len(self.dns) > 2:
            return bool(self.dns[2] >> 7)
        return self.sport == 53


def parse_packet(data: bytes):
    """``Packet`` of an Ethernet frame (VLAN tags allowed), or the reason it is not used as text."""
    offset, ethertype = 14, data[12:14]
    while ethertype in (b"\x81\x00", b"\x88\xa8"):
        ethertype, offset = data[offset + 2:offset + 4], offset + 4
    if ethertype == b"\x86\xdd":
        ports = data[offset + 40:offset + 44]
        is_dns = data[offset + 6:offset + 7] in (b"\x06", b"\x11") and b"\x00\x35" in (ports[:2], ports[2:])
        return "ipv6_dns" if is_dns else "ipv6"
    if ethertype != b"\x08\x00" or len(data) < offset + 20:
        return "not_ip"
    header = (data[offset] & 0x0F) * 4
    proto, fragment = data[offset + 9], struct.unpack_from("!H", data, offset + 6)[0]
    src, dst = data[offset + 12:offset + 16], data[offset + 16:offset + 20]
    if proto not in (6, 17):
        return "not_dns"
    if fragment & 0x1FFF:
        return Packet(src, dst, 0, 0, proto == 17, b"")
    start = offset + header
    if len(data) < start + 8:
        return "not_dns"
    sport, dport = struct.unpack_from("!HH", data, start)
    if sport != 53 and dport != 53:
        return "not_dns"
    payload = data[start + 8:offset + struct.unpack_from("!H", data, offset + 2)[0]] if proto == 17 else b""
    return Packet(src, dst, sport, dport, proto == 17, payload)


def ip_text(raw: bytes) -> str:
    return ".".join(map(str, raw))


def ip_bytes(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


# --------------------------------------------------------------------------- analysis

@dataclass
class ClientStats:
    queries: int = 0
    buckets: set = field(default_factory=set)
    domains: set = field(default_factory=set)
    qtypes: Counter = field(default_factory=Counter)
    servers: Counter = field(default_factory=Counter)      # server -> queries
    answers: Counter = field(default_factory=Counter)      # server -> answers
    macs: set = field(default_factory=set)                 # source MAC addresses of the queries

    @classmethod
    def merged(cls, parts: list) -> "ClientStats":
        """The statistics of several recorded addresses that are one host."""
        if len(parts) == 1:
            return parts[0]
        return cls(sum(p.queries for p in parts), set().union(*(p.buckets for p in parts)),
                   set().union(*(p.domains for p in parts)), sum((p.qtypes for p in parts), Counter()),
                   sum((p.servers for p in parts), Counter()), sum((p.answers for p in parts), Counter()),
                   set().union(*(p.macs for p in parts)))


@dataclass
class Analysis:
    """What ``analyse()`` found in one pcap."""
    path: Path
    clients: dict                   # address -> ClientStats
    responders: set                 # addresses that answered from port 53
    queried: set                    # addresses that were asked
    skipped: Counter                # packets that are not replayed, by reason
    packets: int = 0                # packets that are replayed
    buckets: int = 0                # length in statistics windows
    first_bucket: int = 0
    seconds: float = 0.0            # length of the replay
    excluded: Counter = field(default_factory=Counter)  # --exclude-host -> its packets in this pcap
    hosts: dict = field(default_factory=dict)           # host (one of its addresses) -> its addresses

    def is_excluded(self, packet: Packet) -> bool:
        return packet.src in self.excluded or packet.dst in self.excluded

    @property
    def answering_servers(self) -> Counter:
        """Server -> answers; server -> queries if the pcap has no answers at all."""
        answers = sum((s.answers for s in self.clients.values()), Counter())
        return answers or sum((s.servers for s in self.clients.values()), Counter())

    @property
    def forwarders(self) -> list:
        return sorted(set(self.clients) & self.responders)

    @property
    def servers(self) -> set:
        return (self.responders | self.queried) - set(self.clients)

    def statistics(self, host: bytes) -> dict:
        s = ClientStats.merged([self.clients[c] for c in self.hosts[host]])
        active = len(s.buckets)
        shares = {f"share_{name}": s.qtypes[name] / s.queries for name in (*QTYPES.values(), "other")}
        return {"queries": s.queries, "active_windows": active,
                "query_rate_per_min": s.queries / active if active else 0.0,
                "distinct_domains": len(s.domains), "coverage": active / self.buckets if self.buckets else 0.0,
                **shares, "distinct_servers": len(s.servers),
                "first_minute": min(s.buckets, default=self.first_bucket) - self.first_bucket,
                "last_minute": max(s.buckets, default=self.first_bucket) - self.first_bucket}


def analyse(path, pps=None, domains_of=None, exclude=()) -> Analysis:
    """Read a pcap once: roles, per-client statistics and what is not replayed.

    Times are replay times: the recorded ones, or with ``pps`` the position of
    the packet divided by the rate, as tcpreplay sends them.

    Args:
        path: pcap or pcapng file (Ethernet).
        pps: Replay rate in packets per second, ``None`` for the original timing.
        domains_of: Dict that receives ``{client: {registered domain: queries}}``.
        exclude: Addresses whose packets are left out, as if they had not been recorded.
    """
    result = Analysis(Path(path), {}, set(), set(), Counter(), excluded=Counter(dict.fromkeys(exclude, 0)))
    clients, known, answers = result.clients, {}, defaultdict(Counter)
    first = last = None
    for ts, _orig, data, linktype in read_packets(path):
        if linktype != 1:
            raise RemapError(f"{Path(path).name}: link type {linktype}; only Ethernet pcaps can be replayed")
        packet = parse_packet(data)
        if isinstance(packet, str):
            result.skipped[packet] += 1
            continue
        if result.is_excluded(packet):
            result.skipped["excluded_host"] += 1
            result.excluded.update({packet.src, packet.dst} & set(result.excluded))
            continue
        when = result.packets * 1_000_000_000 // pps if pps else ts
        when = int(when)
        result.packets += 1
        first = when if first is None else min(first, when)
        last = when if last is None else max(last, when)
        if not packet.sport:
            continue   # later fragment: its first one is counted
        if packet.from_server:
            result.responders.add(packet.src)
            if packet.udp:
                answers[packet.dst][packet.src] += 1
            continue
        stats = clients.get(packet.src)
        if stats is None:
            stats = clients[packet.src] = ClientStats()
        stats.macs.add(data[6:12])
        result.queried.add(packet.dst)
        if not packet.udp:
            continue       # TCP: role only, its segments are not parsed
        stats.queries += 1
        stats.buckets.add(when // BUCKET_NS)
        stats.servers[packet.dst] += 1
        try:
            labels, end = read_name(packet.dns, 12)
            qtype = struct.unpack_from("!H", packet.dns, end)[0]
        except (WireError, struct.error):
            stats.qtypes["other"] += 1
            continue
        stats.qtypes[QTYPES.get(qtype, "other")] += 1
        if labels not in known:
            known[labels] = registered_domain(name_text(labels))
        if known[labels]:
            stats.domains.add(known[labels])
            if domains_of is not None:
                domains_of.setdefault(packet.src, Counter())[known[labels]] += 1
    for client, stats in clients.items():
        stats.answers = answers[client]
    for client in [c for c, s in clients.items() if not s.queries]:
        clients[client].queries = 1    # TCP only: one client, no statistics to speak of
        clients[client].qtypes["other"] = 1
    result.hosts = {client: [client] for client in clients}
    if first is not None:
        result.first_bucket = first // BUCKET_NS
        result.buckets = last // BUCKET_NS - result.first_bucket + 1
        result.seconds = (last - first) / 1e9
    return result


def upstream_clients(analysis: Analysis) -> dict:
    """``{client: reason}`` for clients that behave like a resolver asking its upstream servers.

    Judged by the servers that answered; by those asked if the pcap has no answers at all.
    """
    found, kind = {}, "answers" if any(s.answers for s in analysis.clients.values()) else "queries"
    for client, stats in analysis.clients.items():
        servers = stats.answers if kind == "answers" else stats.servers
        total = sum(servers.values())
        if len(servers) <= MAX_SERVERS:
            continue
        share = sum(n for _, n in servers.most_common(STUB_SERVERS)) / total
        if share < MIN_STUB_SHARE:
            found[client] = (f"{ip_text(client)} uses {len(servers)} servers, only {share:.0%} of its "
                             f"{total} {kind} belong to the {STUB_SERVERS} busiest")
    return found


def pcap_problems(analysis: Analysis) -> list:
    """Why the pcap was not recorded between stub clients and their resolver (empty: it was)."""
    if not analysis.clients:
        return ["no DNS queries over IPv4"]
    problems = [f"forwarder: {ip_text(ip)} sends queries and answers from port 53" for ip in analysis.forwarders]
    problems += [f"recorded behind a resolver: {reason}" for _, reason in sorted(upstream_clients(analysis).items())]
    return problems


def merge_clients(analysis: Analysis, count: int) -> None:
    """Merge the clients of a pcap into ``count`` hosts (``analysis.hosts``), each named by its busiest address.

    Addresses that share a MAC address always stay together. These groups are
    spread so that the hosts get a similar number of queries; with more than one
    host that is a guess, the pcap does not say which groups are one device.

    Raises:
        RemapError: The pcap has fewer groups than ``count``.
    """
    groups = []         # (MAC addresses, client addresses); an address seen with several MACs joins their groups
    for client, stats in sorted(analysis.clients.items()):
        macs, members = set(stats.macs), [client]
        for group in [g for g in groups if g[0] & macs]:
            groups.remove(group)
            macs |= group[0]
            members += group[1]
        groups.append((macs, members))
    if count > len(groups):
        raise RemapError(f"{analysis.path.name}: --benign-hosts {count}, but only {len(groups)} host(s) can be told apart "
                         "by MAC address; without the option every address is a host")

    def queries(members):
        return sum(analysis.clients[c].queries for c in members)
    hosts = [[] for _ in range(count)]
    for members in sorted((sorted(g[1]) for g in groups), key=lambda m: (-queries(m), m)):
        min(hosts, key=queries).extend(members)
    analysis.hosts = {max(h, key=lambda c: (analysis.clients[c].queries, c)): sorted(h) for h in hosts}


def pcap_warnings(analysis: Analysis) -> list:
    """What an accepted pcap has and the model has not: several subnets, several resolvers, IPv6."""
    warnings, clients = [], len(analysis.clients)
    subnets = {client[:2] for client in analysis.clients}
    if len(subnets) > 1 and len(analysis.hosts) == clients:    # merged clients: the user knows
        macs = len(set().union(*(s.macs for s in analysis.clients.values())))
        warnings.append(f"clients from {len(subnets)} subnets (/16) become one; {clients} client addresses, "
                        f"{macs} MAC addresses"
                        + (": probably fewer devices than addresses (--benign-hosts)" if macs < clients else ""))
    servers = analysis.answering_servers
    if len(servers) > 1:
        busiest, count = max(servers.items(), key=lambda item: (item[1], item[0]))
        warnings.append(f"{len(servers)} servers become one resolver with one cache; the busiest, {ip_text(busiest)}, "
                        f"has {count / sum(servers.values()):.0%} of the traffic")
    lost = analysis.skipped["ipv6_dns"]
    if lost:
        warnings.append(f"{lost} DNS packets over IPv6 ({lost / (lost + analysis.packets):.1%}) are not replayed")
    return [f"{analysis.path.name}: {text}" for text in warnings]


# --------------------------------------------------------------------------- host selection

def _order(seed: int, *parts) -> bytes:
    """Reproducible pseudo-random sort key (SHA-256, so it does not depend on the Python version)."""
    return hashlib.sha256("|".join(map(str, (seed, *parts))).encode()).digest()


def _quartiles(values: list) -> tuple:
    values = sorted(values)

    def at(q):
        position = q * (len(values) - 1)
        low = math.floor(position)
        return values[low] + (values[min(low + 1, len(values) - 1)] - values[low]) * (position - low)
    return at(0.25), at(0.75)


def excluded_clients(statistics: dict, window_seconds=None) -> dict:
    """``{client: [reason, ...]}`` for clients that must not become the tunnel's cover.

    Args:
        statistics: ``{client: Analysis.statistics()}``.
        window_seconds: Length of the longest tunnel window, ``None`` if unknown.
    """
    reasons = defaultdict(list)
    for client, s in statistics.items():
        active = s["active_windows"] * BUCKET_NS / 1e9
        if window_seconds and active < window_seconds:
            reasons[client].append(f"active for {active:.0f} s, shorter than the tunnel window ({window_seconds:.0f} s)")
        if s["share_PTR"] > MAX_PTR_SHARE:
            reasons[client].append(f"{s['share_PTR']:.0%} PTR queries")
        if s["share_MX"] > MAX_MX_SHARE:
            reasons[client].append(f"{s['share_MX']:.0%} MX queries")
    return dict(reasons)


def select_host(statistics: dict, excluded: dict, seed: int = 42, selection: str = "iqr", fixed_host: str = "") -> tuple:
    """Choose the benign client that shares its address with the tunnel client.

    ``iqr``: by seed among the clients within the interquartile range of every
    statistic; if none is, among those within the range of the most statistics.
    ``random``: by seed among all clients that are not excluded. ``fixed``: the
    configured one. The only client of a pcap is always chosen.

    Returns:
        tuple: ``(client, warnings)``.

    Raises:
        RemapError: The fixed host is no client of the pcap, or every client is excluded.
    """
    if selection == "fixed":
        client = ip_bytes(fixed_host)
        if client not in statistics:
            raise RemapError(f"--fixed-host {fixed_host} sends no query in the benign pcap")
        return client, [f"--fixed-host {fixed_host} would be excluded: {'; '.join(excluded[client])}"] \
            if client in excluded else []
    if len(statistics) == 1:
        client = next(iter(statistics))
        return client, [f"the benign pcap has one client ({ip_text(client)}): it is chosen without a comparison, "
                        "and one host is no realistic subnet"]
    eligible = {c: s for c, s in statistics.items() if c not in excluded}
    if not eligible:
        raise RemapError("no benign client can cover the tunnel, all are excluded: " + "; ".join(
            f"{ip_text(c)} ({', '.join(r)})" for c, r in sorted(excluded.items())[:5])
            + " - choose one with --fixed-host")
    warnings = []
    candidates = list(eligible)
    if selection == "iqr":
        ranges = {key: _quartiles([s[key] for s in eligible.values()]) for key in STATISTICS}
        inside = {c: sum(low <= s[key] <= high for key, (low, high) in ranges.items()) for c, s in eligible.items()}
        most = max(inside.values())
        candidates = [c for c in eligible if inside[c] == most]
        if most < len(STATISTICS):
            warnings.append(f"no client lies within the interquartile range of all {len(STATISTICS)} statistics; "
                            f"chosen among the {len(candidates)} within {most} of them")
    return min(candidates, key=lambda c: _order(seed, "host", ip_text(c))), warnings


# --------------------------------------------------------------------------- addresses

class AddressAllocator:
    """Gives every (pcap, client) of a run its own address in ``CLIENT_NETWORK``, reproducibly by seed.

    The same recorded address in two pcaps is two hosts: private addresses
    repeat between networks.
    """

    RESERVED = (GATEWAY_IP, RESOLVER_IP, TUNNEL_CLIENT_IP)

    def __init__(self, seed: int):
        self.seed = seed
        self._assigned = {}
        self._used = {ipaddress.ip_address(ip) for ip in self.RESERVED}

    def assign(self, pcap: str, client: bytes) -> str:
        key = (pcap, client)
        if key not in self._assigned:
            hosts = CLIENT_NETWORK.num_addresses - 2   # without the network and the broadcast address
            if len(self._used) >= hosts:
                raise RemapError(f"more clients than addresses in {CLIENT_NETWORK}")
            index = int.from_bytes(_order(self.seed, "address", pcap, ip_text(client))[:8], "big") % hosts
            while CLIENT_NETWORK[index + 1] in self._used:
                index = (index + 1) % hosts
            self._assigned[key] = CLIENT_NETWORK[index + 1]
            self._used.add(self._assigned[key])
        return str(self._assigned[key])


def address_map(analysis: Analysis, host: bytes, allocator: AddressAllocator, name: str) -> dict:
    """``{recorded address: address in the model}``: servers -> resolver, ``host`` -> tunnel client, others -> their own."""
    mapping = {server: RESOLVER_IP for server in analysis.servers}
    for other in sorted(analysis.hosts):
        address = TUNNEL_CLIENT_IP if other == host else allocator.assign(name, other)
        mapping.update(dict.fromkeys(analysis.hosts[other], address))
    return {ip_text(a): mapping[a] for a in sorted(mapping)}


def read_keeplist(path) -> list:
    """The networks of the collector's ``keep-queryip-file``."""
    lines = (line.strip() for line in Path(path).read_text().splitlines())
    return [ipaddress.ip_network(line, strict=False) for line in lines if line and not line.startswith("#")]


def check_map(mapping: dict, analysis: Analysis, keeplist: list) -> None:
    """The map is one-to-one on hosts and stays inside the model.

    Raises:
        RemapError: Otherwise.
    """
    clients = [ip for members in analysis.hosts.values() for ip in {mapping[ip_text(c)] for c in members}]
    if len(clients) != len(analysis.hosts):
        raise RemapError("a host got several addresses")
    if len(set(clients)) != len(clients):
        raise RemapError("two clients got the same address")
    if {RESOLVER_IP, GATEWAY_IP} & set(clients):
        raise RemapError("a client got the address of the resolver or the gateway")
    if {mapping[ip_text(s)] for s in analysis.servers} != {RESOLVER_IP}:
        raise RemapError("a server is not mapped to the resolver")
    for ip in clients:
        if ipaddress.ip_address(ip) not in CLIENT_NETWORK:
            raise RemapError(f"{ip} lies outside {CLIENT_NETWORK}")
        if not any(ipaddress.ip_address(ip) in network for network in keeplist):
            raise RemapError(f"{ip} would be dropped by the collector's ip_keeplist.txt")


# --------------------------------------------------------------------------- rewrite

def write_replayable(analysis: Analysis, target) -> tuple:
    """Copy the packets the model covers (DNS between a client and a server, IPv4) into a classic pcap.

    Returns:
        tuple: ``(packets, addresses that occur, skipped packets by reason)``.
    """
    clients, servers, seen = set(analysis.clients), analysis.servers, set()
    skipped, count = Counter(), 0
    with open(target, "wb") as out:
        out.write(struct.pack("<IHHiIII", MAGIC_US, 2, 4, 0, 0, 262144, 1))
        for ts, orig, data, _ in read_packets(analysis.path):
            packet = parse_packet(data)
            if isinstance(packet, str):
                skipped[packet] += 1
                continue
            if analysis.is_excluded(packet):
                skipped["excluded_host"] += 1
                continue
            if not ((packet.src in clients and packet.dst in servers)
                    or (packet.src in servers and packet.dst in clients)):
                skipped["not_client_to_server"] += 1
                continue
            seen.update((packet.src, packet.dst))
            seconds, ns = divmod(ts, 1_000_000_000)
            out.write(struct.pack("<IIII", seconds, ns // 1000, len(data), orig))
            out.write(data)
            count += 1
    return count, seen, skipped


def tcprewrite(source, target, mapping: dict) -> None:
    """Rewrite the addresses of ``source`` with ``tcprewrite --pnat`` and recompute the checksums.

    Raises:
        RemapError: ``tcprewrite`` is missing or fails.
    """
    tool = shutil.which("tcprewrite")
    if not tool:
        raise RemapError("tcprewrite not found on the host (part of tcpreplay, e.g. `brew install tcpreplay` or "
                         "`apt install tcpreplay`)")
    pnat = ",".join(f"{old}/32:{new}/32" for old, new in mapping.items())
    result = subprocess.run([tool, f"--pnat={pnat}", "--fixcsum", f"--infile={source}", f"--outfile={target}"],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RemapError(f"tcprewrite failed: {(result.stderr or result.stdout).strip()[-500:]}")


class _Answered:
    """Counts queries and those that get an answer with the same transaction ID and 5-tuple."""

    def __init__(self):
        self.open, self.queries, self.answered = Counter(), 0, 0

    def add(self, packet: Packet) -> None:
        if not packet.udp or len(packet.dns) < 12:
            return
        txid = packet.dns[:2]
        if packet.from_server:
            key = (packet.dst, packet.dport, packet.src, txid)
            if self.open[key] > 0:
                self.open[key] -= 1
                self.answered += 1
            if not self.open[key]:
                del self.open[key]
        else:
            self.queries += 1
            self.open[(packet.src, packet.sport, packet.dst, txid)] += 1


def validate_rewrite(source, rewritten, mapping: dict, seen: set, keeplist: list) -> dict:
    """Compare the rewritten pcap with its source packet by packet.

    Only the addresses may differ, they must be the mapped ones, every query
    that had its answer (transaction ID and 5-tuple) must still have it, and
    the collector's keeplist must let every client through. Queries without an
    answer in the recording stay without one; they are counted.

    Raises:
        RemapError: Otherwise.
    """
    expected = {ip_bytes(old): ip_bytes(new) for old, new in mapping.items()}
    before, after, found, count = _Answered(), _Answered(), set(), 0
    old_packets, new_packets = read_packets(source), read_packets(rewritten)
    for ts, _, data, _ in old_packets:
        row = next(new_packets, None)
        if row is None:
            raise RemapError(f"the rewritten pcap ends after {count} packets")
        old, new = parse_packet(data), parse_packet(row[2])
        if (isinstance(new, str) or row[0] != ts or (new.src, new.dst) != (expected[old.src], expected[old.dst])
                or (new.sport, new.dport, new.udp, new.dns) != (old.sport, old.dport, old.udp, old.dns)):
            raise RemapError(f"packet {count + 1} was not rewritten as mapped")
        before.add(old)
        after.add(new)
        found.update((new.src, new.dst))
        count += 1
    if next(new_packets, None) is not None:
        raise RemapError(f"the rewritten pcap has more than {count} packets")
    if found != {expected[a] for a in seen}:
        raise RemapError("the addresses in the rewritten pcap are not those of the map")
    if after.answered < before.answered:
        raise RemapError(f"{before.answered - after.answered} queries lost their answer in the rewrite")
    outside = [ip for ip in map(ip_text, found) if ip != RESOLVER_IP
               and not any(ipaddress.ip_address(ip) in network for network in keeplist)]
    if outside:
        raise RemapError(f"dropped by the collector's ip_keeplist.txt: {', '.join(outside[:5])}")
    return {"packets": count, "addresses": len(found), "queries": after.queries, "answered_queries": after.answered,
            "unanswered_in_recording": before.queries - before.answered, "passed": True}


# --------------------------------------------------------------------------- one run

@dataclass
class Replay:
    """One pcap of an experiment. ``domains``: the tunnel domains of a tunnel pcap, empty for the benign one."""
    pcap: Path
    pps: object = None
    domains: tuple = ()

    @property
    def output(self) -> Path:
        return Path(self.pcap).with_name(f"{Path(self.pcap).stem}{SUFFIX}.pcap")


def tunnel_client(analysis: Analysis, domains_of: dict, domains) -> tuple:
    """The client that asked for the tunnel domains most often, and warnings.

    Raises:
        RemapError: No client asked for them, although the pcap has readable queries.
    """
    wanted = set(domains)
    counts = {c: sum(n for d, n in found.items() if d in wanted) for c, found in domains_of.items()}
    counts = {c: n for c, n in counts.items() if n}
    if not counts and domains_of:
        present = sum(domains_of.values(), Counter()).most_common(3)
        raise RemapError(f"{analysis.path.name}: no query for {', '.join(sorted(wanted))}; its most frequent domains are "
                         f"{', '.join(d for d, _ in present)}")
    if not counts:      # DNS over TCP only, which is not parsed
        client = max(analysis.clients, key=lambda c: (analysis.clients[c].queries, c))
        return client, [f"{analysis.path.name}: no readable query, so none for {', '.join(sorted(wanted))}; "
                        f"its busiest client {ip_text(client)} counts as the tunnel client"]
    client = max(counts, key=lambda c: (counts[c], c))
    return client, ([f"{analysis.path.name}: {len(counts)} clients ask for the tunnel domains; only the busiest, "
                     f"{ip_text(client)}, gets the tunnel client's address"] if len(counts) > 1 else [])


def unfit_hosts(analysis: Analysis) -> set:
    """The hosts without which the pcap would fit, empty if nothing would be left."""
    hosts = {*analysis.forwarders, *upstream_clients(analysis)}
    return hosts if len(hosts) < len(analysis.clients) else set()


def check_excluded_hosts(analyses: list) -> list:
    """Warnings about ``--exclude-host``: the same address in two pcaps may be two hosts.

    Raises:
        RemapError: An excluded host is in no pcap.
    """
    warnings = []
    for host in analyses[0].excluded if analyses else ():
        found = [a.path.name for a in analyses if a.excluded[host]]
        if not found:
            raise RemapError(f"--exclude-host {ip_text(host)} is in no pcap")
        if len(found) > 1:
            warnings.append(f"--exclude-host {ip_text(host)} removes packets from {', '.join(found)}")
    return warnings


def client_table(analysis: Analysis, statistics: dict, excluded: dict, mapping: dict) -> dict:
    return {ip_text(c): {"address": mapping.get(ip_text(c)), **{k: round(v, 4) for k, v in statistics[c].items()},
                         "excluded": excluded.get(c, [])} for c in sorted(statistics)}


def remap_run(benign, tunnels: list, seed: int = 42, selection: str = "iqr", fixed_host: str = "",
              window_seconds=None, keeplist=None, write: bool = True, exclude_hosts=(),
              benign_hosts=None) -> dict:
    """Rewrite the pcaps of one experiment into the network model.

    Nothing is written unless every pcap fits and every rewrite passed its check.

    Args:
        benign: ``Replay`` of the benign pcap or ``None``.
        tunnels: ``Replay`` per tunnel pcap.
        seed, selection, fixed_host: See ``select_host()`` and ``AddressAllocator``.
        window_seconds: Length of the longest tunnel window, default the longest tunnel pcap.
        keeplist: Networks the collector keeps (``read_keeplist()``), default the client network.
        write: ``False``: only check the pcaps and choose the host.
        exclude_hosts: Recorded addresses whose packets are left out of every pcap.
        benign_hosts: Merge the benign clients into this many hosts (``merge_clients()``), ``None``: one per address.

    Returns:
        dict: The manifest; ``pcaps`` has one entry per pcap.

    Raises:
        RemapError: A pcap does not fit the model or the rewrite failed. Its ``manifest`` says why.
    """
    manifest = {"seed": seed, "host_selection": selection, "fixed_host": fixed_host,
                "exclude_hosts": list(exclude_hosts), "benign_hosts": benign_hosts,
                "client_network": str(CLIENT_NETWORK), "resolver": RESOLVER_IP, "tunnel_client": TUNNEL_CLIENT_IP,
                "benign_host": None, "tunnel_window_seconds": None, "warnings": [], "pcaps": []}
    try:
        _remap_run(benign, tunnels, seed, selection, fixed_host, window_seconds, keeplist or [CLIENT_NETWORK], write,
                   [ip_bytes(ip) for ip in exclude_hosts], benign_hosts, manifest)
    except RemapError as e:
        e.manifest = manifest
        raise
    return manifest


def _remap_run(benign, tunnels, seed, selection, fixed_host, window_seconds, keeplist, write, exclude,
               benign_hosts, manifest) -> None:
    replays = [("tunnel", t) for t in tunnels] + ([("benign", benign)] if benign else [])
    names = [Path(replay.pcap).name for _, replay in replays]
    for name in names:
        if names.count(name) > 1:
            raise RemapError(f"{name} is given twice")
        if Path(name).stem.endswith(SUFFIX):
            raise RemapError(f"{name} is already rewritten; give the recorded pcap")

    allocator, jobs, problems, unfit, longest = AddressAllocator(seed), [], [], set(), 0
    for (kind, replay), name in zip(replays, names):
        domains_of = {} if kind == "tunnel" else None
        analysis = analyse(replay.pcap, replay.pps, domains_of, exclude)
        reasons = pcap_problems(analysis)
        entry = {"pcap": name, "kind": kind, "status": "excluded" if reasons else "accepted", "reasons": reasons,
                 "clients": len(analysis.clients), "servers": len(analysis.servers),
                 "replay_seconds": round(analysis.seconds, 1)}
        manifest["pcaps"].append(entry)
        jobs.append((kind, replay, name, analysis, domains_of, entry))
        if reasons:
            problems.append(f"{name}: {'; '.join(reasons)}.")
            unfit |= unfit_hosts(analysis)
        else:
            if kind == "benign" and benign_hosts:
                merge_clients(analysis, benign_hosts)
                entry["hosts"] = len(analysis.hosts)
            manifest["warnings"] += pcap_warnings(analysis)
        if kind == "tunnel":
            longest = max(longest, analysis.seconds)
    manifest["tunnel_window_seconds"] = window_seconds = window_seconds or longest or None
    manifest["warnings"] += check_excluded_hosts([job[3] for job in jobs])
    if problems:
        hint = f" To use the rest, add --exclude-host {' '.join(map(ip_text, sorted(unfit)))}" if unfit else ""
        raise RemapError("pcap excluded, it was not recorded between stub clients and their resolver: "
                         + " ".join(problems) + hint)

    finished = []
    with tempfile.TemporaryDirectory(prefix=".pcap-remap-", dir=Path(replays[0][1].pcap).parent) if write \
            else contextlib.nullcontext() as work:
        for index, (kind, replay, name, analysis, domains_of, entry) in enumerate(jobs):
            statistics = {c: analysis.statistics(c) for c in analysis.hosts}
            excluded = excluded_clients(statistics, window_seconds) if kind == "benign" else {}
            entry["client_statistics"] = client_table(analysis, statistics, excluded, {})   # kept if no host is found
            if kind == "benign":
                # A fixed host may be given by any of its addresses.
                fixed = next((ip_text(h) for h, members in analysis.hosts.items()
                              if fixed_host and ip_bytes(fixed_host) in members), fixed_host)
                host, warnings = select_host(statistics, excluded, seed, selection, fixed)
                manifest["benign_host"] = ip_text(host)
                start = statistics[host]["first_minute"]
                if start * 60 > (window_seconds or ASSUMED_WINDOW_SECONDS):
                    warnings.append(f"the benign host {ip_text(host)} sends its first query {start} minutes into the "
                                    "replay: a tunnel window that ends before has no benign traffic on the tunnel's host")
            else:
                host, warnings = tunnel_client(analysis, domains_of, replay.domains)
                entry["tunneling_domains"] = sorted(replay.domains)
            manifest["warnings"] += warnings
            mapping = address_map(analysis, host, allocator, name)
            check_map(mapping, analysis, keeplist)
            entry.update(host=ip_text(host), map=mapping,
                         client_statistics=client_table(analysis, statistics, excluded, mapping))
            if not write:
                continue

            needed, free = 2 * Path(replay.pcap).stat().st_size, shutil.disk_usage(work).free
            if free < needed:
                raise RemapError(f"{name}: the rewrite needs {needed / 1e6:.0f} MB next to the pcap, "
                                 f"{free / 1e6:.0f} MB are free")
            source, target = Path(work) / f"{index}.source.pcap", Path(work) / f"{index}.pcap"
            _, seen, skipped = write_replayable(analysis, source)
            tcprewrite(source, target, mapping)
            entry["validation"] = validate_rewrite(source, target, mapping, seen, keeplist)
            source.unlink()
            entry.update(status="rewritten", output=replay.output.name, skipped_packets=dict(skipped))
            finished.append((target, replay.output, entry))
        for target, output, entry in finished:
            shutil.move(target, output)
            output.with_suffix(".json").write_text(json.dumps({**manifest, "pcaps": [entry]}, indent=2) + "\n")


def _summary(manifest: dict) -> str:
    """What the console shows of a manifest."""
    lines = []
    for entry in manifest["pcaps"]:
        merged = f" merged into {entry['hosts']} host(s)" if "hosts" in entry else ""
        lines.append(f"{entry['pcap']}: {entry['status']}, {entry['clients']} clients{merged}, {entry['servers']} servers")
        if "host" in entry:
            host = entry["client_statistics"][entry["host"]]
            lines.append(f"  {entry['host']} becomes {manifest['tunnel_client']} (active from minute "
                         f"{host['first_minute']} to {host['last_minute']} of {entry['replay_seconds'] / 60:.0f})")
        if "validation" in entry:
            check = entry["validation"]
            lines.append(f"  {check['packets']} packets checked, {check['unanswered_in_recording']} of "
                         f"{check['queries']} queries unanswered in the recording, skipped: "
                         f"{entry['skipped_packets'] or 'none'}")
    return "\n".join(lines + [f"Warning: {text}" for text in manifest["warnings"]])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Rewrite recorded pcaps into TunFrame's network model "
                                                 "(documentation/network-model.md).")
    parser.add_argument("--benign", type=Path, metavar="PCAP", help="benign pcap")
    parser.add_argument("--tunnel", nargs="+", action="append", default=[], metavar=("PCAP", "DOMAIN"),
                        help="tunnel pcap and its tunnel domain(s); can be given several times")
    parser.add_argument("--check", action="store_true", help="only check the pcaps and choose the host, write nothing")
    parser.add_argument("--seed", type=int, default=42, help="client addresses and host selection (default 42)")
    parser.add_argument("--host-selection", choices=("iqr", "random"), default="iqr",
                        help="benign host that shares the tunnel client's address: an ordinary one or any suitable one")
    parser.add_argument("--fixed-host", default="", metavar="IP", help="choose this client (address as recorded) instead")
    parser.add_argument("--exclude-host", nargs="+", action="extend", default=[], metavar="IP",
                        help="leave out all packets of these hosts (addresses as recorded), in every pcap")
    parser.add_argument("--benign-hosts", type=int, metavar="N",
                        help="merge the clients of the benign pcap into N hosts, e.g. 1 if all addresses are one device "
                             "(default: every address is a host)")
    parser.add_argument("--window", help="length of the longest tunnel window, e.g. 10m (default: longest tunnel pcap)")
    parser.add_argument("--benign-pps", type=float, help="traffic.benign.pps, if the benign pcap is replayed at a fixed rate")
    parser.add_argument("--json", action="store_true", help="print the whole manifest")
    args = parser.parse_args(argv)
    if not args.benign and not args.tunnel:
        parser.error("give --benign and/or --tunnel")
    if args.benign_hosts is not None and (args.benign_hosts < 1 or not args.benign):
        parser.error("--benign-hosts needs --benign and a number of at least 1")
    tunnels = []
    for pcap, *domains in args.tunnel:
        if not domains:
            parser.error(f"--tunnel {pcap}: name its tunnel domain(s)")
        tunnels.append(Replay(Path(pcap), None, tuple(normalize_name(d) for d in domains)))
    for path in [r.pcap for r in tunnels] + ([args.benign] if args.benign else []):
        if not path.is_file():
            parser.error(f"{path} not found")
    for option, addresses in (("--fixed-host", [args.fixed_host] if args.fixed_host else []),
                              ("--exclude-host", args.exclude_host)):
        for address in addresses:
            try:
                ipaddress.IPv4Address(address)
            except ValueError:
                parser.error(f"{option} {address} is not an IPv4 address")
    window = None
    if args.window:
        from main import parse_duration
        window = parse_duration(args.window, "--window")
    try:
        manifest = remap_run(Replay(args.benign, args.benign_pps or None) if args.benign else None, tunnels, args.seed,
                             "fixed" if args.fixed_host else args.host_selection, args.fixed_host, window,
                             read_keeplist(KEEPLIST), write=not args.check, exclude_hosts=args.exclude_host,
                             benign_hosts=args.benign_hosts)
    except RemapError as e:
        if args.json and e.manifest:
            print(json.dumps({**e.manifest, "error": str(e)}, indent=2))
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(manifest, indent=2) if args.json else _summary(manifest))
    if not args.check:
        print("\nUse in config.yaml: " + ", ".join(entry["output"] for entry in manifest["pcaps"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
