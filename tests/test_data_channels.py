"""Data channels in both directions: raw bytes per channel and the downlink (C2) Paxson bound."""
import os
import random

import dns.edns
import pytest

import main
from detection import paxson_bound as pb
from detection import wire
from detection.detector_base.feature_extraction import MissingRawMessage
from tests.helpers import FlagTunnel, Never, gen, wartime
from tests.test_wire import event, generic, query, response, rrset


def _ts(i):
    return f"2026-12-14T10:00:{i:02d}.000000000Z"


def _window(n=10, rdata=300, trailing=0):
    """A replay window: n queries with an EDNS padding option, each answered by one NULL record.

    ``trailing`` random bytes follow the last record of every message.
    """
    rng = random.Random(4)
    lines = []
    for i in range(n):
        q = query(f"x{i}.tunnel.com", "NULL", use_edns=0, options=[dns.edns.GenericOption(12, b"\x00" * 6)])
        q.id = rng.randrange(1 << 16)
        e = event(q.to_wire() + os.urandom(trailing), qtype="NULL")
        e["dnstap"]["timestamp-rfc3339ns"] = _ts(2 * i)
        r = response(query(f"x{i}.tunnel.com", "NULL"), generic(f"x{i}.tunnel.com", "NULL", rng.randbytes(rdata)))
        f = event(r.to_wire() + os.urandom(trailing), qtype="NULL")
        f["dnstap"]["timestamp-rfc3339ns"] = _ts(2 * i + 1)
        lines += [e, f]
    paxson = main.paxson_window_for({'global': {}}, {'tunnel.com'}, "replay")
    results, *_, counts = wartime([Never(), FlagTunnel()], gen(lines), paxson=paxson)
    main.add_leak_shares(results, counts)
    return counts, results[0], results[1]


def test_raw_bytes_per_channel():
    counts, never, flag = _window()
    assert counts["tunnel_up_bytes_by_channel"] == {"name": 20, "edns": 100, "records": 0, "rest": 0}
    assert counts["tunnel_down_bytes_by_channel"] == {"answer": 3000, "authority": 0, "additional": 0, "edns": 0,
                                                      "rest": 0}
    # The raw volumes are the end-to-end channels only.
    assert (counts["tunnel_up_bytes"], counts["tunnel_down_bytes"]) == (20, 3000)
    assert never["traffic_volume_down_bytes"] == 3000
    assert never["traffic_volume_down_bytes_by_channel"]["answer"] == 3000
    assert never["traffic_volume_up_bytes_by_channel"] == {"name": 20, "edns": 100, "records": 0, "rest": 0}
    assert flag["traffic_volume_down_bytes"] == 0


def test_bytes_after_the_last_record_are_counted_hop_by_hop():
    (plain, *_), (counts, never, _) = _window(), _window(trailing=100)
    for direction in ("up", "down"):
        assert counts[f"tunnel_{direction}_bytes_by_channel"]["rest"] == 1000
        assert never[f"traffic_volume_{direction}_bytes_by_channel"]["rest"] == 1000
        # Random bytes cannot be compressed: the hop-by-hop bound covers them ...
        assert counts[f"paxson_{direction}_hop_bound_bytes"] >= 1000
        # ... and the end-to-end volumes do not change.
        assert counts[f"tunnel_{direction}_bytes"] == plain[f"tunnel_{direction}_bytes"]
    assert counts["paxson_bound_bytes"] == plain["paxson_bound_bytes"]
    assert counts["paxson_down_bound_bytes"] == plain["paxson_down_bound_bytes"]


def test_downlink_bound_per_window_and_detector():
    counts, never, flag = _window()
    assert counts["paxson_tunnel_responses"] == 10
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


def test_a_window_stops_on_a_line_without_the_raw_message():
    e = event(response(query("x.tunnel.com", "TXT"), rrset("x.tunnel.com", "TXT", '"hi"')), qname="x.tunnel.com")
    del e["extracted"]
    with pytest.raises(MissingRawMessage):
        wartime([Never()], gen([e]))
