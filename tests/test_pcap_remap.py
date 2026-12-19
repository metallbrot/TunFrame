"""Rewriting recorded pcaps into the network model (tools/pcap_remap.py)."""
import ipaddress
import json
import shutil

import pytest

import main
from config.network_model import CLIENT_NETWORK, RESOLVER_IP, TUNNEL_CLIENT_IP, NetworkModel
from detection.capture import read_packets
from tests.pcaps import frame, lookup, stub_traffic, write_pcap
from tools import pcap_remap as pr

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
    a, b, c = (bytes([10, 0, 0, n]) for n in (1, 2, 3))
    table[a]["share_PTR"], table[b]["share_MX"], table[c]["active_windows"] = 0.6, 0.2, 5
    excluded = pr.excluded_clients(table, window_seconds=600)
    assert {ip[3] for ip, r in excluded.items() if "top 5%" in r[0]} == {39, 40}
    assert "PTR" in excluded[a][0] and "MX" in excluded[b][0] and "shorter than the tunnel window" in excluded[c][0]
    assert c not in pr.excluded_clients(table, window_seconds=None)


# --- host selection ----------------------------------------------------------------------------

def test_iqr_never_picks_an_outlier_and_is_reproducible():
    table = {bytes([10, 0, 0, n]): stats(query_rate_per_min=float(n), distinct_domains=n) for n in range(1, 21)}
    picks = {seed: pr.select_host(table, {}, NetworkModel(seed=seed))[0] for seed in range(30)}
    assert all(6 <= ip[3] <= 15 for ip in picks.values())
    assert len(set(picks.values())) > 1
    assert picks == {seed: pr.select_host(dict(reversed(table.items())), {}, NetworkModel(seed=seed))[0] for seed in range(30)}


def test_iqr_relaxes_with_a_warning_when_nobody_is_average():
    table = {b"\x0a\0\0\x01": stats(query_rate_per_min=1.0, coverage=0.9), b"\x0a\0\0\x02": stats(query_rate_per_min=9.0, coverage=0.1)}
    host, warnings = pr.select_host(table, {}, NetworkModel())
    assert host in table and "interquartile" in warnings[0]


def test_single_client_is_chosen_with_a_warning():
    host, warnings = pr.select_host({b"\x0a\0\0\x01": stats()}, {b"\x0a\0\0\x01": ["PTR"]}, NetworkModel())
    assert host == b"\x0a\0\0\x01" and "one client" in warnings[0]


def test_fixed_host_must_exist_and_warns_if_excluded():
    table = {bytes([10, 0, 0, n]): stats() for n in (1, 2)}
    fixed = NetworkModel(host_selection="fixed", fixed_host="10.0.0.2")
    assert pr.select_host(table, {bytes([10, 0, 0, 2]): ["busy"]}, fixed) == \
        (bytes([10, 0, 0, 2]), ["fixed_host 10.0.0.2 would be excluded: busy"])
    with pytest.raises(pr.RemapError):
        pr.select_host(table, {}, NetworkModel(host_selection="fixed", fixed_host="10.0.0.9"))


def test_no_eligible_client_is_an_error():
    table = {bytes([10, 0, 0, n]): stats() for n in (1, 2)}
    with pytest.raises(pr.RemapError, match="all are excluded"):
        pr.select_host(table, {c: ["x"] for c in table}, NetworkModel(host_selection="random"))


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

def remap(tmp_path, benign=None, tunnels=(), model=NetworkModel(), **kwargs):
    return pr.remap_run(benign, list(tunnels), tmp_path, tmp_path / "work", model, **kwargs)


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
    tunnel = pr.Replay("tunnel.pcap", None, ("tunnel.com",))
    rewritten, manifest = remap(tmp_path, pr.Replay("benign.pcap"), [tunnel], window_seconds=60)

    entries = {e["kind"]: e for e in manifest["pcaps"]}
    assert entries["tunnel"]["map"][CLIENTS[3]] == TUNNEL_CLIENT_IP
    assert entries["benign"]["map"][manifest["benign_host"]] == TUNNEL_CLIENT_IP
    assert manifest["seed"] == 42
    assert entries["benign"]["skipped_packets"] == {"ipv6": 1}
    assert entries["benign"]["validation"]["unanswered_in_recording"] == 1
    assert set(entries["benign"]["client_statistics"]) == set(CLIENTS)
    others = [a for e in entries.values() for a in e["map"].values() if a not in (RESOLVER_IP, TUNNEL_CLIENT_IP)]
    assert len(others) == len(set(others)) == 10   # 9 benign clients and the tunnel pcap's second host

    for (kind, pcap), path in rewritten.items():
        packets = packets_of(tmp_path / path)
        assert {pr.ip_text(a) for p in packets for a in (p.src, p.dst)} == set(entries[kind]["map"].values())
    recorded = [p.dns for p in packets_of(tmp_path / "benign.pcap") if not isinstance(p, str)]
    assert [p.dns for p in packets_of(tmp_path / rewritten[("benign", "benign.pcap")])] == recorded
    assert [f.name for f in (tmp_path / "work").iterdir() if "source" in f.name] == []

    again, same = remap(tmp_path, pr.Replay("benign.pcap"), [tunnel], window_seconds=60)
    assert json.dumps(same) == json.dumps(manifest)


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
    with pytest.raises(pr.RemapError, match="tshark -r b.pcap") as error:
        remap(tmp_path, pr.Replay("b.pcap"))
    [entry] = error.value.manifest["pcaps"]
    assert entry["status"] == "excluded" and "forwarder: 10.0.0.53" in entry["reasons"][0]


def test_missing_tcprewrite_is_named(tmp_path, monkeypatch):
    write_pcap(tmp_path / "b.pcap", stub_traffic(CLIENTS[:2]))
    monkeypatch.setattr(pr.shutil, "which", lambda name: None)
    with pytest.raises(pr.RemapError, match="tcprewrite not found"):
        remap(tmp_path, pr.Replay("b.pcap"))


# --- main.py -----------------------------------------------------------------------------------

def run_config(tmp_path, enabled=True):
    return {"traffic": {"pcap_path": str(tmp_path), "benign": {"enabled": True, "pcap": "benign.pcap"}},
            "network_model": {"remap": {"enabled": enabled}}}


@needs_tcprewrite
def test_main_replays_the_rewritten_pcap_and_deletes_it(tmp_path, results_dir, monkeypatch):
    write_pcap(tmp_path / "benign.pcap", stub_traffic(CLIENTS))
    cfg = run_config(tmp_path)
    monkeypatch.setattr(main, "NETWORK_MODEL", NetworkModel())
    report = main.start_run_report(cfg)
    main.remap_pcaps(cfg, [], [60], report)
    name = main.replayed_pcap("benign", "benign.pcap")
    assert name.startswith(main.REMAP_DIR + "/") and (tmp_path / name).is_file()
    assert json.loads((report.dir / "network_model.json").read_text())["pcaps"][0]["status"] == "rewritten"
    segment = main.prepare_wartime_segment("benign", name, 10, tmp_path)
    if shutil.which("editcap"):   # the segment goes next to the rewritten pcap, so it is deleted with it
        assert segment.startswith(main.REMAP_DIR + "/") and len(packets_of(tmp_path / segment)) == \
            len(packets_of(tmp_path / name)) - 10
    main.clear_remapped(cfg)
    assert sorted(p.name for p in tmp_path.glob("*.pcap")) == ["benign.pcap"]
    assert not (tmp_path / main.REMAP_DIR).exists()
    assert main.replayed_pcap("benign", "benign.pcap") == "benign.pcap"


def test_without_remapping_the_recorded_pcap_is_replayed(tmp_path, results_dir, monkeypatch):
    write_pcap(tmp_path / "benign.pcap", stub_traffic(CLIENTS))
    cfg = run_config(tmp_path, enabled=False)
    monkeypatch.setattr(main, "NETWORK_MODEL", NetworkModel(remap=False))
    report = main.start_run_report(cfg)
    main.remap_pcaps(cfg, [], [60], report)
    assert main.replayed_pcap("benign", "benign.pcap") == "benign.pcap"
    assert not (report.dir / "network_model.json").exists() and not (tmp_path / main.REMAP_DIR).exists()


def test_excluded_pcap_ends_setup_with_a_manifest(tmp_path, results_dir, monkeypatch):
    write_pcap(tmp_path / "benign.pcap", stub_traffic(CLIENTS[:1]) + lookup(0, "10.0.0.53", "9.9.9.9", "a.com", 2))
    cfg = run_config(tmp_path)
    monkeypatch.setattr(main, "NETWORK_MODEL", NetworkModel())
    report = main.start_run_report(cfg)
    with pytest.raises(ValueError, match="forwarder"):
        main.remap_pcaps(cfg, [], [60], report)
    manifest = json.loads((report.dir / "network_model.json").read_text())
    assert manifest["pcaps"][0]["status"] == "excluded" and "forwarder" in manifest["error"]
