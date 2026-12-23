"""Rewriting recorded pcaps into the network model (scripts/pcap_remap.py)."""
import ipaddress
import json
import shutil

import pytest

import main
from config.network_model import CLIENT_NETWORK, RESOLVER_IP, TUNNEL_CLIENT_IP
from detection.capture import read_packets
from scripts import pcap_remap as pr
from tests.pcaps import frame, lookup, stub_traffic, write_pcap

CLIENTS = [f"192.168.1.{n}" for n in range(10, 20)]
needs_tcprewrite = pytest.mark.skipif(not shutil.which("tcprewrite"), reason="tcprewrite is not installed")


def analysed(tmp_path, packets, **kwargs):
    return pr.analyse(write_pcap(tmp_path / "in.pcap", packets), **kwargs)


def statistics(analysis):
    return {c: analysis.statistics(c) for c in analysis.clients}


def stats(**kwargs):
    return {**{key: 0.0 for key in pr.STATISTICS}, "active_windows": 60, "query_rate_per_min": 1.0, **kwargs}


# --- roles -------------------------------------------------------------------------------------

def test_roles_of_a_stub_capture(tmp_path):
    analysis = analysed(tmp_path, stub_traffic(CLIENTS[:3]))
    assert {pr.ip_text(c) for c in analysis.clients} == set(CLIENTS[:3])
    assert {pr.ip_text(s) for s in analysis.servers} == {"10.0.0.53"}
    assert pr.pcap_problems(analysis) == []


def test_a_server_that_never_answers_is_still_a_server(tmp_path):
    analysis = analysed(tmp_path, lookup(0, CLIENTS[0], "10.0.0.54", "a.com", 1, answered=False))
    assert {pr.ip_text(s) for s in analysis.servers} == {"10.0.0.54"}


def test_forwarder_excludes_the_pcap(tmp_path):
    packets = lookup(0, CLIENTS[0], "10.0.0.53", "a.com", 1) + lookup(1, "10.0.0.53", "9.9.9.9", "a.com", 2)
    [problem] = pr.pcap_problems(analysed(tmp_path, packets))
    assert problem.startswith("forwarder: 10.0.0.53")


def test_between_two_port_53_endpoints_the_qr_bit_decides():
    from tests.helpers import wire_message
    query = pr.parse_packet(frame("10.0.0.1", "10.0.0.2", 53, 53, wire_message("a.com")))
    answer = pr.parse_packet(frame("10.0.0.2", "10.0.0.1", 53, 53, wire_message("a.com", qr=True)))
    assert (query.from_server, answer.from_server) == (False, True)


def test_resolver_upstream_capture_excluded_but_not_a_stub_that_digs(tmp_path):
    servers = [f"198.51.100.{n}" for n in range(1, 21)]
    upstream = [p for i, s in enumerate(servers) for p in lookup(i, "10.0.0.5", s, "a.com", i)]
    assert "recorded behind a resolver: 10.0.0.5" in pr.pcap_problems(analysed(tmp_path, upstream))[0]
    stub = upstream + [p for i in range(400) for p in lookup(i, "10.0.0.5", "10.0.0.53", "b.com", 100 + i)]
    assert pr.pcap_problems(analysed(tmp_path, stub)) == []


def test_host_that_probes_the_root_servers_behind_a_firewall_is_a_stub(tmp_path):
    """An ordinary laptop: its own resolver answers it, nothing it sends to the 13 root servers is answered."""
    probes = [p for i in range(260) for p in lookup(i, CLIENTS[0], f"198.51.100.{i % 13}", "a.com", i, answered=False)]
    usual = [p for i in range(20) for p in lookup(i, CLIENTS[0], "10.0.0.53", "b.com", 1000 + i)]
    assert pr.pcap_problems(analysed(tmp_path, probes + usual)) == []
    assert "behind a resolver" in pr.pcap_problems(analysed(tmp_path, probes))[0]   # only queries: they have to do


def test_pcap_without_dns_is_excluded(tmp_path):
    assert pr.pcap_problems(analysed(tmp_path, [(0, frame("10.0.0.1", "10.0.0.2", 1234, 80, b"x"))])) == \
        ["no DNS queries over IPv4"]


# --- statistics --------------------------------------------------------------------------------

def test_client_statistics(tmp_path):
    packets = (lookup(0, CLIENTS[0], "10.0.0.53", "a.example.co.uk", 1) + lookup(1, CLIENTS[0], "10.0.0.53", "b.example.co.uk", 2)
               + lookup(200, CLIENTS[0], "10.0.0.53", "1.2.0.192.in-addr.arpa", 3, qtype="PTR")
               + lookup(201, CLIENTS[0], "10.0.0.53", "x.org", 4))
    s = analysed(tmp_path, packets).statistics(pr.ip_bytes(CLIENTS[0]))
    assert (s["queries"], s["distinct_domains"], s["active_windows"]) == (4, 3, 2)
    assert s["share_A"] == 0.75 and s["share_PTR"] == 0.25
    assert s["query_rate_per_min"] == 2


def test_a_replay_rate_changes_the_time_base(tmp_path):
    packets = stub_traffic(CLIENTS[:2], minutes=10)
    recorded, fast = analysed(tmp_path, packets), analysed(tmp_path, packets, pps=len(packets))
    assert recorded.buckets >= 10
    assert fast.seconds < 1


def test_exclusion_reasons():
    table = {bytes([10, 0, 0, n]): stats(query_rate_per_min=float(n)) for n in range(1, 41)}
    assert pr.excluded_clients(table, window_seconds=600) == {}   # a high query rate alone is no reason
    a, b, c = (bytes([10, 0, 0, n]) for n in (1, 2, 3))
    table[a]["share_PTR"], table[b]["share_MX"], table[c]["active_windows"] = 0.6, 0.2, 5
    excluded = pr.excluded_clients(table, window_seconds=600)
    assert "PTR" in excluded[a][0] and "MX" in excluded[b][0] and "shorter than the window" in excluded[c][0]
    assert c not in pr.excluded_clients(table, window_seconds=None)


# --- host selection ----------------------------------------------------------------------------

def test_iqr_never_picks_an_outlier_and_is_reproducible():
    table = {bytes([10, 0, 0, n]): stats(query_rate_per_min=float(n), distinct_domains=n) for n in range(1, 21)}
    picks = {seed: pr.select_host(table, {}, seed)[0] for seed in range(30)}
    assert all(6 <= ip[3] <= 15 for ip in picks.values())
    assert len(set(picks.values())) > 1
    assert picks == {seed: pr.select_host(dict(reversed(table.items())), {}, seed)[0] for seed in range(30)}


def test_iqr_relaxes_with_a_warning_when_nobody_is_average():
    table = {b"\x0a\0\0\x01": stats(query_rate_per_min=1.0, coverage=0.9), b"\x0a\0\0\x02": stats(query_rate_per_min=9.0, coverage=0.1)}
    host, warnings = pr.select_host(table, {})
    assert host in table and "interquartile" in warnings[0]


def test_single_client_is_chosen_with_a_warning():
    host, warnings = pr.select_host({b"\x0a\0\0\x01": stats()}, {b"\x0a\0\0\x01": ["PTR"]})
    assert host == b"\x0a\0\0\x01" and "one client" in warnings[0]


def test_fixed_host_must_exist_and_warns_if_excluded():
    table = {bytes([10, 0, 0, n]): stats() for n in (1, 2)}
    assert pr.select_host(table, {bytes([10, 0, 0, 2]): ["busy"]}, 42, "fixed", "10.0.0.2") == \
        (bytes([10, 0, 0, 2]), ["--fixed-host 10.0.0.2 would be excluded: busy"])
    with pytest.raises(pr.RemapError):
        pr.select_host(table, {}, 42, "fixed", "10.0.0.9")


def test_no_eligible_client_is_an_error():
    table = {bytes([10, 0, 0, n]): stats() for n in (1, 2)}
    with pytest.raises(pr.RemapError, match="all are excluded"):
        pr.select_host(table, {c: ["x"] for c in table}, selection="random")


# --- addresses ---------------------------------------------------------------------------------

def test_allocator_never_collides_and_is_deterministic():
    clients = [(pcap, bytes([10, 0, i // 256, i % 256])) for pcap in ("a.pcap", "b.pcap") for i in range(3000)]
    first, second = pr.AddressAllocator(7), pr.AddressAllocator(7)
    addresses = [first.assign(*c) for c in clients]
    assert addresses == [second.assign(*c) for c in clients]
    assert addresses == [first.assign(*c) for c in clients]
    assert len(set(addresses)) == len(clients)
    assert not {RESOLVER_IP, TUNNEL_CLIENT_IP, "172.16.0.0", "172.16.0.1", "172.16.255.255"} & set(addresses)
    assert all(ipaddress.ip_address(a) in CLIENT_NETWORK for a in addresses)
    assert pr.AddressAllocator(8).assign(*clients[0]) != addresses[0]


def test_allocator_probes_on_when_the_network_is_nearly_full(monkeypatch):
    monkeypatch.setattr(pr, "CLIENT_NETWORK", ipaddress.ip_network("172.16.0.0/28"))
    allocator = pr.AddressAllocator(1)   # 14 hosts; the tunnel client lies outside this small network
    addresses = {allocator.assign("a", bytes([10, 0, 0, n])) for n in range(11)}
    assert len(addresses) == 11
    with pytest.raises(pr.RemapError, match="more clients"):
        allocator.assign("a", b"\x0a\0\0\x63")


def test_map_validation_rejects_collisions_and_foreign_addresses(tmp_path):
    analysis = analysed(tmp_path, stub_traffic(CLIENTS[:2]))
    good = pr.address_map(analysis, pr.ip_bytes(CLIENTS[0]), pr.AddressAllocator(1), "in.pcap")
    pr.check_map(good, analysis, [CLIENT_NETWORK])
    assert good[CLIENTS[0]] == TUNNEL_CLIENT_IP and good["10.0.0.53"] == RESOLVER_IP
    for broken in ({CLIENTS[1]: TUNNEL_CLIENT_IP}, {CLIENTS[1]: RESOLVER_IP}, {CLIENTS[1]: "10.0.0.9"},
                   {"10.0.0.53": "172.16.3.3"}):
        with pytest.raises(pr.RemapError):
            pr.check_map({**good, **broken}, analysis, [CLIENT_NETWORK])
    with pytest.raises(pr.RemapError, match="keeplist"):
        pr.check_map(good, analysis, [ipaddress.ip_network("172.16.0.0/30")])


# --- a whole run -------------------------------------------------------------------------------

def packets_of(path):
    return [pr.parse_packet(data) for _, _, data, _ in read_packets(path)]


@needs_tcprewrite
def test_run_is_rewritten_into_the_model(tmp_path):
    benign = stub_traffic(CLIENTS) + lookup(700, CLIENTS[0], "10.0.0.53", "lost.com", 9999, answered=False)
    benign.append((701, b"\x02" * 12 + b"\x86\xdd" + b"\0" * 60))   # IPv6: not part of the model
    write_pcap(tmp_path / "benign.pcap", benign)
    # The tunnel pcap has a second host, and its tunnel client has the address of a benign client.
    write_pcap(tmp_path / "tunnel.pcap", lookup(0, CLIENTS[3], "10.0.0.53", "x1.tunnel.com", 1)
               + [p for i in range(5) for p in lookup(i, "192.168.1.99", "10.0.0.53", "y.org", 10 + i)])
    benign, tunnel = pr.Replay(tmp_path / "benign.pcap"), pr.Replay(tmp_path / "tunnel.pcap", None, ("tunnel.com",))
    manifest = pr.remap_run(benign, [tunnel], window_seconds=60)

    entries = {e["kind"]: e for e in manifest["pcaps"]}
    assert entries["tunnel"]["map"][CLIENTS[3]] != TUNNEL_CLIENT_IP and "host" not in entries["tunnel"]
    assert entries["benign"]["map"][manifest["benign_host"]] == TUNNEL_CLIENT_IP
    assert manifest["seed"] == 42
    assert entries["benign"]["skipped_packets"] == {"ipv6": 1}
    assert entries["benign"]["validation"]["unanswered_in_recording"] == 1
    assert set(entries["benign"]["client_statistics"]) == set(CLIENTS)
    others = [a for e in entries.values() for a in e["map"].values() if a not in (RESOLVER_IP, TUNNEL_CLIENT_IP)]
    assert len(others) == len(set(others)) == 11   # 9 benign clients and the tunnel pcap's two clients

    for kind, entry in entries.items():
        packets = packets_of(tmp_path / f"{kind}__remapped.pcap")
        assert {pr.ip_text(a) for p in packets for a in (p.src, p.dst)} == set(entry["map"].values())
        assert json.loads((tmp_path / f"{kind}__remapped.json").read_text())["pcaps"] == [entry]
    recorded = [p.dns for p in packets_of(tmp_path / "benign.pcap") if not isinstance(p, str)]
    assert [p.dns for p in packets_of(benign.output)] == recorded
    assert sorted(f.name for f in tmp_path.iterdir()) == [
        "benign.pcap", "benign__remapped.json", "benign__remapped.pcap",
        "tunnel.pcap", "tunnel__remapped.json", "tunnel__remapped.pcap"]

    assert json.dumps(pr.remap_run(benign, [tunnel], window_seconds=60)) == json.dumps(manifest)


@needs_tcprewrite
@pytest.mark.parametrize("change", [
    lambda m: {**m, CLIENTS[1]: "172.16.9.9"},             # not the address in the file
    lambda m: {**m, "10.0.0.53": "172.16.0.9"},
])
def test_validation_finds_packets_that_do_not_match_the_map(tmp_path, change):
    source = write_pcap(tmp_path / "in.pcap", stub_traffic(CLIENTS[:2], minutes=1))
    mapping = {CLIENTS[0]: TUNNEL_CLIENT_IP, CLIENTS[1]: "172.16.5.5", "10.0.0.53": RESOLVER_IP}
    pr.tcprewrite(source, tmp_path / "out.pcap", mapping)
    seen = {pr.ip_bytes(ip) for ip in mapping}
    assert pr.validate_rewrite(source, tmp_path / "out.pcap", mapping, seen, [CLIENT_NETWORK])["passed"]
    with pytest.raises(pr.RemapError, match="not rewritten as mapped"):
        pr.validate_rewrite(source, tmp_path / "out.pcap", change(mapping), seen, [CLIENT_NETWORK])


def test_validation_finds_a_missing_packet(tmp_path):
    packets = stub_traffic(CLIENTS[:1], minutes=1)
    source, short = write_pcap(tmp_path / "in.pcap", packets), write_pcap(tmp_path / "out.pcap", packets[:-1])
    same = {CLIENTS[0]: CLIENTS[0], "10.0.0.53": "10.0.0.53"}
    with pytest.raises(pr.RemapError, match="ends after"):
        pr.validate_rewrite(source, short, same, set(), [CLIENT_NETWORK])


def test_excluded_pcap_leaves_its_reason_in_the_manifest(tmp_path):
    write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS[:2]) + lookup(0, "10.0.0.53", "9.9.9.9", "a.com", 2))
    with pytest.raises(pr.RemapError, match="add --exclude-host 10.0.0.53") as error:
        pr.remap_run(pr.Replay(tmp_path / "b.pcap"), [])
    [entry] = error.value.manifest["pcaps"]
    assert entry["status"] == "excluded" and "forwarder: 10.0.0.53" in entry["reasons"][0]


def test_missing_tcprewrite_is_named(tmp_path, monkeypatch):
    write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS[:2]))
    monkeypatch.setattr(pr.shutil, "which", lambda name: None)
    with pytest.raises(pr.RemapError, match="tcprewrite not found"):
        pr.remap_run(pr.Replay(tmp_path / "b.pcap"), [])
    assert [f.name for f in tmp_path.iterdir()] == ["b.pcap"]


def test_warns_if_the_host_is_silent_during_the_window(tmp_path):
    early, late = stub_traffic(CLIENTS[:1], minutes=2), lookup(3000, CLIENTS[1], "10.0.0.53", "a.com", 9000)
    replay = pr.Replay(write_pcap(tmp_path / "b.pcap", early + late))
    for host, warned in ((CLIENTS[0], False), (CLIENTS[1], True)):
        manifest = pr.remap_run(replay, [], selection="fixed", fixed_host=host, window_seconds=60, write=False)
        assert any("first query 50 minutes" in w for w in manifest["warnings"]) == warned


def test_silent_host_is_reported_without_a_known_window(tmp_path):
    packets = stub_traffic(CLIENTS[:1], minutes=2) + lookup(3000, CLIENTS[1], "10.0.0.53", "a.com", 9000)
    replay = pr.Replay(write_pcap(tmp_path / "b.pcap", packets))
    manifest = pr.remap_run(replay, [], selection="fixed", fixed_host=CLIENTS[1], write=False)
    assert any("first query 50 minutes" in w for w in manifest["warnings"])


# --- what the model does not have ---------------------------------------------------------------

def ipv6_frame(port):
    return b"\x02" * 12 + b"\x86\xdd" + b"\x60" + b"\0" * 5 + b"\x11\x40" + b"\0" * 32 + \
        (40000).to_bytes(2, "big") + port.to_bytes(2, "big") + b"\0" * 4


def test_one_subnet_and_one_resolver_need_no_warning(tmp_path):
    assert pr.pcap_warnings(analysed(tmp_path, stub_traffic(CLIENTS) + [(900, ipv6_frame(443))])) == []


def test_warns_about_several_subnets_resolvers_and_ipv6(tmp_path):
    packets = [p for i in range(3) for p in lookup(i, CLIENTS[0], "10.0.0.53", "a.com", i)]
    packets += lookup(5, "10.9.0.1", "10.0.0.54", "a.com", 5)
    packets += lookup(6, CLIENTS[0], "198.51.100.1", "a.com", 6, answered=False)   # asked only: no resolver
    packets += [(7, ipv6_frame(53))]
    subnets, resolvers, ipv6 = pr.pcap_warnings(analysed(tmp_path, packets))
    assert "from 2 subnets" in subnets and "2 client addresses, 1 MAC addresses: probably fewer devices" in subnets
    assert "2 servers become one resolver" in resolvers and "10.0.0.53, has 75%" in resolvers
    assert "1 DNS packets over IPv6 (10.0%)" in ipv6


def test_tunnel_pcap_needs_no_domains_and_keeps_the_tunnel_client_free(tmp_path):
    path = write_pcap(tmp_path / "t.pcap", lookup(0, CLIENTS[0], "10.0.0.53", "x.tunnel.com", 1)
                      + lookup(1, CLIENTS[1], "10.0.0.53", "y.org", 2))
    manifest = pr.remap_run(None, [pr.Replay(path)], write=False)
    [entry] = manifest["pcaps"]
    assert manifest["warnings"] == [] and manifest["tunnel_window_seconds"] is None
    assert len({entry["map"][c] for c in CLIENTS[:2]} - {TUNNEL_CLIENT_IP, RESOLVER_IP}) == 2


def test_every_tunnel_domain_must_occur(tmp_path):
    path = write_pcap(tmp_path / "t.pcap", lookup(0, CLIENTS[0], "10.0.0.53", "x.tunnel.com", 1))
    with pytest.raises(pr.RemapError, match="no query for tunel.org;"):
        pr.remap_run(None, [pr.Replay(path, None, ("tunnel.com", "tunel.org"))], write=False)


def test_without_a_window_the_benign_host_is_chosen_for_ten_minutes(tmp_path):
    early = stub_traffic(CLIENTS[:2], minutes=2)
    replay = pr.Replay(write_pcap(tmp_path / "b.pcap", early + stub_traffic(CLIENTS[2:4], minutes=12)))
    manifest = pr.remap_run(replay, [], write=False)
    assert manifest["tunnel_window_seconds"] == pr.ASSUMED_WINDOW_SECONDS
    assert manifest["benign_host"] in CLIENTS[2:4] and any("no --window given" in w for w in manifest["warnings"])
    [entry] = manifest["pcaps"]
    assert all(entry["client_statistics"][c]["excluded"] for c in CLIENTS[:2])


def test_tunnel_pcap_without_its_domain_is_an_error(tmp_path):
    path = write_pcap(tmp_path / "t.pcap", lookup(0, CLIENTS[0], "10.0.0.53", "x.tunnel.com", 1))
    with pytest.raises(pr.RemapError, match="no query for tunel.com; its most frequent domains are tunnel.com"):
        pr.remap_run(None, [pr.Replay(path, None, ("tunel.com",))], write=False)


# --- excluded hosts ----------------------------------------------------------------------------

@needs_tcprewrite
def test_excluded_hosts_are_left_out(tmp_path):
    """A forwarder rejects the pcap; without it the rest is rewritten."""
    path = write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS[:3]) + lookup(800, "10.0.0.7", "10.0.0.53", "a.com", 1)
                      + lookup(801, CLIENTS[0], "10.0.0.7", "a.com", 2))
    with pytest.raises(pr.RemapError, match="add --exclude-host 10.0.0.7$"):
        pr.remap_run(pr.Replay(path), [], write=False)
    manifest = pr.remap_run(pr.Replay(path), [], exclude_hosts=["10.0.0.7"])
    [entry] = manifest["pcaps"]
    assert manifest["exclude_hosts"] == ["10.0.0.7"]
    assert entry["skipped_packets"] == {"excluded_host": 4}
    assert set(entry["map"]) == {*CLIENTS[:3], "10.0.0.53"}
    assert len(packets_of(tmp_path / "b__remapped.pcap")) == len(packets_of(path)) - 4


def test_excluded_host_must_exist_and_warns_if_it_is_in_two_pcaps(tmp_path):
    benign = pr.Replay(write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS[:3])))
    tunnel = pr.Replay(write_pcap(tmp_path / "t.pcap", lookup(0, CLIENTS[0], "10.0.0.53", "y.org", 1)
                                  + lookup(1, "10.1.1.1", "10.0.0.53", "x.tunnel.com", 2)), None, ("tunnel.com",))
    with pytest.raises(pr.RemapError, match="10.9.9.9 is in no pcap"):
        pr.remap_run(benign, [tunnel], write=False, exclude_hosts=["10.9.9.9"])
    warnings = pr.remap_run(benign, [tunnel], write=False, exclude_hosts=[CLIENTS[0]])["warnings"]
    assert f"--exclude-host {CLIENTS[0]} removes packets from t.pcap, b.pcap" in warnings


# --- merged hosts ------------------------------------------------------------------------------

def with_mac(packets, client, mac):
    """``packets`` of one client with the source MAC address ``mac`` on its queries."""
    raw = pr.ip_bytes(client)
    return [(when, data[:6] + bytes([2, 0, 0, 0, 0, mac]) + data[12:] if data[26:30] == raw else data)
            for when, data in packets]


def test_benign_hosts_keep_the_addresses_of_a_mac_together(tmp_path):
    packets = []
    for client, mac, queries in (("10.1.0.1", 1, 5), ("10.2.0.1", 1, 1), ("10.3.0.1", 2, 4), ("10.4.0.1", 3, 1)):
        for i in range(queries):
            packets += with_mac(lookup(i, client, "10.0.0.53", "a.com", len(packets)), client, mac)
    analysis = analysed(tmp_path, packets)
    assert len(analysis.hosts) == 4 and "--benign-hosts" in pr.pcap_warnings(analysis)[0]
    pr.merge_clients(analysis, 2)
    assert {pr.ip_text(h): [pr.ip_text(c) for c in m] for h, m in analysis.hosts.items()} == {
        "10.1.0.1": ["10.1.0.1", "10.2.0.1"], "10.3.0.1": ["10.3.0.1", "10.4.0.1"]}
    assert pr.pcap_warnings(analysis) == []
    assert analysis.statistics(pr.ip_bytes("10.1.0.1"))["queries"] == 6
    mapping = pr.address_map(analysis, pr.ip_bytes("10.3.0.1"), pr.AddressAllocator(1), "in.pcap")
    pr.check_map(mapping, analysis, [CLIENT_NETWORK])
    assert mapping["10.3.0.1"] == mapping["10.4.0.1"] == TUNNEL_CLIENT_IP
    assert mapping["10.1.0.1"] == mapping["10.2.0.1"] != TUNNEL_CLIENT_IP
    with pytest.raises(pr.RemapError, match="several addresses"):
        pr.check_map({**mapping, "10.2.0.1": "172.16.9.9"}, analysis, [CLIENT_NETWORK])
    with pytest.raises(pr.RemapError, match="only 3 host"):
        pr.merge_clients(analysis, 4)


def test_an_address_seen_with_two_macs_joins_their_groups(tmp_path):
    packets = []
    for client, mac in (("10.1.0.1", 1), ("10.2.0.1", 2), ("10.3.0.1", 1), ("10.3.0.1", 2)):
        packets += with_mac(lookup(len(packets), client, "10.0.0.53", "a.com", len(packets)), client, mac)
    with pytest.raises(pr.RemapError, match="only 1 host"):
        pr.merge_clients(analysed(tmp_path, packets), 2)


@needs_tcprewrite
def test_one_device_becomes_one_host(tmp_path, capsys):
    path = write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS[:3]) + lookup(900, "10.9.0.1", "10.0.0.53", "a.com", 1))
    assert pr.main(["--benign", str(path), "--benign-hosts", "1", "--fixed-host", CLIENTS[1]]) == 0
    assert "4 clients merged into 1 host(s)" in capsys.readouterr().out
    [entry] = json.loads((tmp_path / "b__remapped.json").read_text())["pcaps"]
    assert entry["map"] == {**dict.fromkeys([*CLIENTS[:3], "10.9.0.1"], TUNNEL_CLIENT_IP), "10.0.0.53": RESOLVER_IP}
    assert len(entry["client_statistics"]) == 1 and entry["validation"]["passed"]
    assert {pr.ip_text(a) for p in packets_of(tmp_path / "b__remapped.pcap") for a in (p.src, p.dst)} == \
        {TUNNEL_CLIENT_IP, RESOLVER_IP}


# --- command line ------------------------------------------------------------------------------

def test_check_writes_nothing(tmp_path, capsys):
    path = write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS))
    assert pr.main(["--benign", str(path), "--check", "--window", "1m"]) == 0
    assert "becomes 172.16.40.40 (active from minute 0" in capsys.readouterr().out
    assert [f.name for f in tmp_path.iterdir()] == ["b.pcap"]


@needs_tcprewrite
def test_command_line_rewrites_and_names_the_files(tmp_path, capsys):
    benign = write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS))
    tunnel = write_pcap(tmp_path / "t.pcap", lookup(0, "10.1.1.1", "10.0.0.53", "x.tunnel.com", 1))
    assert pr.main(["--benign", str(benign), "--tunnel", str(tunnel), "Tunnel.com."]) == 0
    assert "Use in config.yaml: t__remapped.pcap, b__remapped.pcap" in capsys.readouterr().out
    assert json.loads((tmp_path / "t__remapped.json").read_text())["pcaps"][0]["tunneling_domains"] == ["tunnel.com"]
    assert pr.main(["--benign", str(tmp_path / "b__remapped.pcap")]) == 1
    assert "already rewritten" in capsys.readouterr().err


@pytest.mark.parametrize("args", [[], ["--tunnel", "t.pcap"], ["--benign", "missing.pcap"],
                                  ["--benign", __file__, "--exclude-host", "10.0.0"],
                                  ["--benign", __file__, "--benign-hosts", "0"],
                                  ["--tunnel", __file__, "a.com", "--benign-hosts", "1"]])
def test_command_line_errors(args, capsys):
    with pytest.raises(SystemExit):
        pr.main(args)


# --- main.py -----------------------------------------------------------------------------------

@needs_tcprewrite
def test_main_stores_the_manifests_and_warns_about_recorded_pcaps(tmp_path, results_dir):
    benign = write_pcap(tmp_path / "benign.pcap", stub_traffic(CLIENTS))
    pr.remap_run(pr.Replay(benign), [])
    for pcap, rewritten in (("benign__remapped.pcap", True), ("benign.pcap", False)):
        cfg = {"traffic": {"pcap_path": str(tmp_path), "benign": {"enabled": True, "pcap": pcap}}}
        report = main.start_run_report(cfg)
        main.save_network_manifest(cfg, [], report)
        assert (report.dir / "network_model.json").exists() == rewritten
        assert ("replayed as recorded" in (report.dir / "run.json").read_text()) == (not rewritten)
