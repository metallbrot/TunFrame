"""Lossless query names, the protocol filter with its domain block, and the predetector (rules.*)."""
import base64

import pytest

from detection import evaluate as ev
from detection.detector_base.feature_extraction import query_payload_bytes, restore_raw_names
from detection.predetector import Rules, RulesSuspicious, annotate_suspicious
from detection.protocol_filter import ProtocolFilter, protocol_violation
from tests.helpers import FlagTunnel, Never, Recorder, evt, gen, resp, wartime


def raw(qname_bytes: bytes, **dns):
    """A query as the collector writes it with the extract transform: dns.qname is JSON text
    (invalid UTF-8 became U+FFFD), extracted.base64_fields holds the bytes."""
    e = evt(qname_bytes.decode("utf-8", "replace"))
    e["extracted"] = {"base64_fields": {"dns.qname": base64.b64encode(qname_bytes).decode()}}
    e["dns"].update(dns)
    return e


def bad(qname, qr=False, **dns):
    """A line that violates the protocol (malformed packet by default)."""
    e = evt(qname, qr=qr)
    e["dns"].update({"malformed-packet": True, **dns})
    return e


# --- Lossless names ----------------------------------------------------------------------------

def test_restored_name_counts_one_byte_per_byte_instead_of_three():
    e = raw(b"t\xe4.tunnel.com")
    assert query_payload_bytes(e) == 4          # "t" + U+FFFD (3 bytes)
    restore_raw_names(e)
    assert e["dns"]["qname"] == "t\xe4.tunnel.com"   # one character per wire byte (Latin-1)
    assert query_payload_bytes(e) == 2          # "t" + the one byte 0xE4


def test_restore_shows_bytes_and_keeps_events_without_the_field():
    e = raw("tä.tunnel.com".encode())
    assert restore_raw_names(e)["dns"]["qname"] == "t\xc3\xa4.tunnel.com"   # UTF-8 ä is two bytes on the wire
    assert query_payload_bytes(e) == 3
    plain = evt("a.example.com")
    assert restore_raw_names(plain)["dns"]["qname"] == "a.example.com"
    broken = evt("a.example.com")
    broken["extracted"] = {"base64_fields": {"dns.qname": "not base64!"}}
    assert restore_raw_names(broken)["dns"]["qname"] == "a.example.com"


class EncodesNames(Recorder):
    """Like third-party code (jellyfish, C extensions, file writes): encodes every name as UTF-8."""

    def detect(self, logline):
        logline["dns"]["qname"].encode("utf-8")
        super().detect(logline)


def test_wartime_judges_the_lossless_name_and_detectors_can_encode_it():
    det = EncodesNames()
    names = [b"x\xff.tunnel.com", b"\xbc\xfd\x00a.tunnel.com", b"a.tunnel.com"]   # iodine-style raw bytes
    out = wartime([det], gen([raw(n) for n in names]), stop_when_all_detected=False,
                  paxson=ev_paxson())
    assert det.seen == ["x\xff.tunnel.com", "\xbc\xfd\x00a.tunnel.com", "a.tunnel.com"]
    assert out[5]["tunnel_up_bytes"] == 2 + 4 + 1
    assert out[5]["suspicious_features"]["non_dns_character"] == {"tunnel": 2, "benign": 0}
    assert out[5]["paxson_tunnel_queries"] == 3


def test_case_rewrite_touches_ascii_letters_only():
    det = Recorder()
    wartime([det], gen([raw(b"Ab\xc4\xe4.tunnel.com")]), subdomain_case="uppercase", stop_when_all_detected=False)
    assert det.seen == ["AB\xc4\xe4.tunnel.com"]


# --- Protocol filter ---------------------------------------------------------------------------

@pytest.mark.parametrize("dns, qr, expected", [
    ({"malformed-packet": True}, False, "malformed_packet"),
    ({"malformed-packet": True}, True, "malformed_packet"),
    ({"malformed-packet": True, "flags": {"qr": False, "tc": True}}, False, "malformed_packet"),
    ({"malformed-packet": True, "flags": {"qr": True, "tc": True}}, True, None),   # truncated response
    ({"malformed-packet": False}, False, None),
    ({"opcode": 2}, False, None),
    ({"opcode": 3}, False, "opcode"),
    ({"opcode": 4}, False, None),
    ({"opcode": 6}, False, None),
    ({"opcode": 7}, False, "opcode"),
    ({"opcode": 15}, False, "opcode"),
    ({"opcode": 0, "qdcount": 1}, False, None),
    ({"opcode": 0, "qdcount": 2}, False, "qdcount"),
    ({"opcode": 4, "qdcount": 2}, False, None),   # only standard queries need one question
])
def test_protocol_violations(dns, qr, expected):
    e = evt("a.example.com", qr=qr)
    e["dns"].update(dns)
    assert protocol_violation(e) == expected


def test_dropped_line_changes_no_counter_and_no_leak():
    good = [evt("aa.tunnel.com"), resp("aa.tunnel.com", [{"rdatatype": "A", "rdata": "1.2.3.4"}]), evt("x.org")]
    with_bad = good[:1] + [bad("bbbbbbbb.tunnel.com"), bad("cc.other.org", qr=True)] + good[1:]
    runs = []
    for lines in (good, with_bad):
        det = Recorder()
        out = wartime([det], gen(lines), stop_when_all_detected=False,
                      paxson=ev_paxson())
        runs.append((out, det.seen))
    (clean, seen_clean), (dirty, seen_dirty) = runs
    keys = ("total_queries", "total_responses", "tunnel_queries", "tunnel_responses", "tunnel_up_bytes",
            "tunnel_down_bytes", "paxson_bound_bytes", "paxson_tunnel_queries")
    assert {k: dirty[5][k] for k in keys} == {k: clean[5][k] for k in keys}
    assert dirty[1] == clean[1] and dirty[4] == clean[4]
    for k in ("traffic_volume_up_bytes", "traffic_volume_down_bytes", "paxson_up_bytes", "processed_lines"):
        assert dirty[0][0][k] == clean[0][0][k]
    assert seen_dirty == seen_clean
    assert dirty[5]["protocol_violation_lines"] == 2
    assert dirty[5]["dropped_names"]["tunnel.com"]["reasons"] == {"protocol_violation": 1}


def ev_paxson():
    import main
    return main.paxson_window_for({"global": {}}, {"tunnel.com"}, "replay")


def test_block_needs_consecutive_violations_and_then_drops_every_line_of_the_domain():
    f = ProtocolFilter(3, {"tunnel.com"})
    seq = [bad("a.tunnel.com"), bad("b.tunnel.com"), evt("c.tunnel.com"),          # streak broken
           bad("d.tunnel.com"), bad("e.tunnel.com"),
           resp("e.tunnel.com", []),                                               # responses count apart
           bad("f.tunnel.com")]                                                    # third in a row: block
    verdicts = [f.check(e, "tunnel.com") for e in seq]
    assert verdicts == ["protocol_violation", "protocol_violation", None, "protocol_violation",
                        "protocol_violation", None, "protocol_violation"]
    assert f.check(evt("g.tunnel.com"), "tunnel.com") == "domain_blocked"
    assert f.check(resp("g.tunnel.com", []), "tunnel.com") == "domain_blocked"
    assert f.check(evt("a.example.com"), "example.com") is None
    counts = f.as_counts()
    assert counts["blocked_domains"][0]["domain"] == "tunnel.com"
    assert counts["blocked_domains"][0]["tunnel"] is True
    assert (counts["protocol_violation_lines"], counts["domain_blocked_lines"]) == (5, 2)


def test_block_after_zero_never_blocks():
    f = ProtocolFilter(0, {"tunnel.com"})
    for _ in range(10):
        assert f.check(bad("a.tunnel.com"), "tunnel.com") == "protocol_violation"
    assert f.check(evt("a.tunnel.com"), "tunnel.com") is None


def test_block_is_lifted_at_the_next_window():
    det = Recorder()
    lines = [bad("x%d.other.org" % i) for i in range(3)] + [evt("ok.other.org")]
    first = wartime([det], gen(lines), stop_when_all_detected=False)
    assert det.seen == []
    assert first[5]["domain_blocked_lines"] == 1
    assert first[5]["blocked_domains"][0]["domain"] == "other.org"
    second = wartime([det], gen([evt("ok.other.org")]), stop_when_all_detected=False)
    assert det.seen == ["ok.other.org"]
    assert second[5]["blocked_domains"] == []


def _blocking_lines(domains):
    for domain in domains:
        for i in range(3):
            yield bad("v%d.%s" % (i, domain))
    while True:
        yield None


def test_window_ends_when_every_tunnel_domain_is_blocked_even_until_finished():
    tunnels = {"tunnel.com", "second.net"}
    counts = wartime([Never()], _blocking_lines(sorted(tunnels)), tunnel=tunnels,
                     transfer_event=ev.transfer_complete_event, stop_when_all_detected=False)[5]
    assert counts["stop_reason"] == "tunnel_blocked"
    assert {b["domain"] for b in counts["blocked_domains"]} == tunnels


def test_window_goes_on_while_one_tunnel_domain_is_not_blocked():
    tunnels = {"tunnel.com", "second.net"}
    lines = [bad("v%d.tunnel.com" % i) for i in range(3)] + [evt("a.second.net")]
    counts = wartime([Never()], gen(lines), tunnel=tunnels, stop_when_all_detected=False)[5]
    assert counts["stop_reason"] == "log_ended"
    assert counts["tunnel_queries"] == 1


# --- Predetector -------------------------------------------------------------------------------

def collector_flags(qname, **flags):
    e = evt(qname)
    e["suspicious"] = {"score": 1.0, "malformed-pkt": False, "large-pkt": False, "long-domain": False,
                       "slow-domain": True, "unallowed-chars": False, "uncommon-qtypes": False,
                       "excessive-number-labels": False, "high-entropy": False, **flags}
    return e


def test_suspicious_features_come_from_the_collector_and_the_name_check():
    e = collector_flags("a.example.com", **{"high-entropy": True, "long-domain": True, "malformed-pkt": True})
    features = annotate_suspicious(e, None)
    assert e["tunframe"]["suspicious"] == features
    assert {f for f, on in features.items() if on} == {"high_entropy", "long_domain"}
    assert annotate_suspicious(evt("x"), "non_dns_character")["non_dns_character"] is True


def test_predetector_off_lets_non_dns_names_reach_detect_without_alarm():
    det = Recorder()
    out = wartime([det], gen([evt("tä.tunnel.com")]), stop_when_all_detected=False)
    assert det.seen == ["tä.tunnel.com"]
    assert out[0][0]["rule_alarms"] == [] and out[0][0]["tp"] == 0


def test_predetector_mode_flags_for_every_detector_on_any_configured_feature():
    rules = Rules(mode="predetector", alarm_on=("high_entropy",))
    dets = [Recorder(), Recorder()]
    lines = [collector_flags("q.tunnel.com", **{"high-entropy": True}), evt("tä.other.org")]
    out = wartime(dets, gen(lines), stop_when_all_detected=False, rules=rules)
    for r in out[0]:
        assert r["rule_alarms"] == ["tunnel.com"] and r["tp"] == 1
    # non_dns_character is not in alarm_on: that line reaches detect().
    assert all(d.seen == ["tä.other.org"] for d in dets)
    assert out[5]["tunnel_queries"] == 1   # the flagged line still counts


def test_predetector_peacetime_drops_lines_with_an_alarm_feature():
    det = Recorder()

    def lines():
        yield collector_flags("q.example.com", **{"high-entropy": True})
        yield evt("ok.example.com")
        ev.peacetime_stop_event.set()
        while True:
            yield None
    ev.run_peacetime([det], lines(), set(), rules=Rules(mode="predetector", alarm_on=("high_entropy",)))
    assert det.seen == ["ok.example.com"] and det.alarms == set()


def test_detector_mode_alarms_only_for_itself():
    lines = [evt("ok.example.com"), evt("tä.tunnel.com"), evt("b.tunnel.com")]
    plain = [FlagTunnel(), Recorder()]
    base = wartime(plain, gen(lines), stop_when_all_detected=False)[0]
    rules = Rules(mode="detector")
    with_rs = [FlagTunnel(), Recorder(), RulesSuspicious(rules.alarm_on)]
    out = wartime(with_rs, gen(lines), stop_when_all_detected=False, rules=rules)[0]
    for a, b in zip(base, out):
        assert (a["alarms_raised"], a["tp"], a["fp"]) == (b["alarms_raised"], b["tp"], b["fp"])
    assert with_rs[1].seen == plain[1].seen == ["ok.example.com", "tä.tunnel.com", "b.tunnel.com"]
    rs = out[2]
    assert (rs["detector_name"], rs["alarms_raised"], rs["rule_alarms"]) == ("RulesSuspicious", ["tunnel.com"], [])


def test_suspicious_feature_counts_split_tunnel_and_benign():
    lines = [collector_flags("a.tunnel.com", **{"long-domain": True}),
             collector_flags("b.example.com", **{"long-domain": True, "uncommon-qtypes": True})]
    counts = wartime([Never()], gen(lines), stop_when_all_detected=False)[5]
    assert counts["suspicious_features"]["long_domain"] == {"tunnel": 1, "benign": 1}
    assert counts["suspicious_features"]["uncommon_qtypes"] == {"tunnel": 0, "benign": 1}
    assert counts["suspicious_lines"] == 2
