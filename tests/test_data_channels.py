"""Data channels in both directions: raw bytes per channel and the downlink (C2) Paxson bound."""
import os
import random

import dns.edns

import main
from detection import paxson_bound as pb
from detection import wire
from tests.helpers import FlagTunnel, Never, gen, wartime
from tests.test_wire import event, generic, query, response, rrset


def _ts(i):
    return f"2026-12-14T10:00:{i:02d}.000000000Z"


def _window(n=10, rdata=300):
    """A replay window: n queries with an EDNS padding option, each answered by one NULL record."""
    rng = random.Random(4)
    lines = []
    for i in range(n):
        q = query(f"x{i}.tunnel.com", "NULL", use_edns=0, options=[dns.edns.GenericOption(12, b"\x00" * 6)])
        q.id = rng.randrange(1 << 16)
        e = event(q, qtype="NULL")
        e["dnstap"]["timestamp-rfc3339ns"] = _ts(2 * i)
        r = response(query(f"x{i}.tunnel.com", "NULL"), generic(f"x{i}.tunnel.com", "NULL", os.urandom(rdata)))
        f = event(r, qtype="NULL")
        f["dnstap"]["timestamp-rfc3339ns"] = _ts(2 * i + 1)
        lines += [e, f]
    paxson = main.paxson_window_for({'global': {}}, {'tunnel.com'}, "replay")
    results, *_, counts = wartime([Never(), FlagTunnel()], gen(lines), paxson=paxson)
    main.add_leak_shares(results, counts)
    return counts, results[0], results[1]


def test_raw_bytes_per_channel():
    counts, never, flag = _window()
    assert counts["tunnel_up_bytes_by_channel"] == {"name": 20, "edns": 100, "records": 0}
    assert counts["tunnel_down_bytes_by_channel"] == {"answer": 3000, "authority": 0, "additional": 0, "edns": 0}
    # The raw volumes are the end-to-end channels only.
    assert (counts["tunnel_up_bytes"], counts["tunnel_down_bytes"]) == (20, 3000)
    assert never["traffic_volume_down_bytes"] == 3000
    assert never["traffic_volume_down_bytes_by_channel"]["answer"] == 3000
    assert never["traffic_volume_up_bytes_by_channel"] == {"name": 20, "edns": 100, "records": 0}
    assert flag["traffic_volume_down_bytes"] == 0


def test_downlink_bound_per_window_and_detector():
    counts, never, flag = _window()
    assert counts["paxson_tunnel_responses"] == 10
    assert counts["paxson_down_exact"] is True
    # 3000 random RDATA bytes cannot be compressed below their size.
    assert counts["paxson_down_bound_bytes"] >= 3000
    assert never["paxson_down_bytes"] == never["net_down_bytes"] == counts["tunnel_net_down_bytes"]
    assert never["net_down_method"] == "paxson_bound"
    assert (never["paxson_dlv_percent"], flag["paxson_dlv_percent"]) == (100.0, 0.0)
    assert flag["net_down_bytes"] == 0
    # Hop-by-hop fields (random IDs, EDNS) are bounded apart, never in the headline bounds.
    assert counts["paxson_hop_queries"] == 10
    assert counts["paxson_up_hop_bound_bytes"] > 0
    assert never["paxson_up_hop_bytes"] == counts["paxson_up_hop_bound_bytes"]
    assert counts["paxson_groups"][0]["I"] == sum(counts["paxson_groups"][0][k]
                                                  for k in ("I_name", "I_type", "I_class", "I_time"))


def test_response_records_are_exact_and_distinct():
    q = query("x.tunnel.com", "TXT")
    a = wire.parse(response(q, rrset("x.tunnel.com", "TXT", '"abc"'), rrset("x.tunnel.com", "TXT", '"d"')).to_wire())
    b = wire.parse(response(q, rrset("x.tunnel.com", "TXT", '"abc" "d"')).to_wire())
    ra, rb = pb.response_records(a), pb.response_records(b)
    assert ra != rb                                # one record with two strings vs two records
    assert b"\x03abc" in ra and b"\x03abc\x01d" in rb
    # Owner equal to the query name costs one byte; another owner is written out.
    c = wire.parse(response(q, rrset("y.tunnel.com", "A", "1.2.3.4")).to_wire())
    assert b"\x01y\x06tunnel\x03com\x00" in pb.response_records(c)


def test_downlink_bound_without_raw_message_is_marked_inexact():
    e = {"dns": {"qname": "x.tunnel.com", "flags": {"qr": True}, "rcode": "NOERROR",
                 "resource-records": {"an": [{"name": "x.tunnel.com", "rdatatype": "TXT", "ttl": 0, "rdata": "hi"}]}},
         "network": {"query-ip": "10.0.0.1"}, "dnstap": {"timestamp-rfc3339ns": _ts(0)}}
    r = pb.response_from_event(e)
    assert r.exact is False and b"hi" in r.records
    w = pb.PaxsonWindow({"tunnel.com": ("keep", "")})
    w.add_event(e, "x.tunnel.com", "tunnel.com", 1)
    window, det = w.finish(1)
    assert window["paxson_down_exact"] is False
    assert det[0]["paxson_down_bytes"] == window["paxson_down_bound_bytes"] > 0
