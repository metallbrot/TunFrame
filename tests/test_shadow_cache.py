"""Shadow cache, cached-query filter, ablation and the validation against BIND's query log."""
import base64
import json

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

import main
from config.network_model import CacheLimits, read_cache_limits
from detection import evaluate as ev
from detection import shadow_cache as sc
from detection.detector_base.readfile import readjson
from detection.paxson_bound import PaxsonWindow, window_case
from tests.helpers import Recorder, evt, gen, wartime, write_log

LIMITS = CacheLimits(max_ttl=3600, max_ncache_ttl=60)
SOA = "ns.x. admin.x. 1 2 3 4 {}"


def line(when, qname, qtype="A", *, txid=1, reply=None, client="172.16.1.1"):
    """One collector line ``when`` seconds after midnight; ``reply`` is ``(rcode, answer, authority)`` in zone-file text."""
    msg = dns.message.make_query(qname, qtype, id=txid)
    if reply is not None:
        rcode, answer, authority = reply
        msg.flags |= dns.flags.QR
        msg.set_rcode(dns.rcode.from_text(rcode))
        msg.answer = [dns.rrset.from_text(*rr) for rr in answer]
        msg.authority = [dns.rrset.from_text(*rr) for rr in authority]
    seconds, fraction = divmod(when, 1)
    stamp = f"2026-12-18T{int(seconds) // 3600:02}:{int(seconds) // 60 % 60:02}:{int(seconds) % 60:02}.{round(fraction * 1e9):09}Z"
    event = evt(qname, qr=reply is not None, qtype="A", ts=stamp)
    event["network"].update({"query-ip": client, "query-port": "4711"})
    event["extracted"]["dns_payload"] = base64.b64encode(msg.to_wire()).decode()
    return event


def cache_after(*replies):
    """A cache that has seen a miss and its answer for every ``(when, qname, qtype, reply)``."""
    cache = sc.ShadowCache(LIMITS)
    for when, qname, qtype, reply in replies:
        assert cache.annotate(line(when, qname, qtype)) is False
        cache.annotate(line(when, qname, qtype, reply=reply))
    return cache


def asked(cache, when, qname, qtype="A"):
    return cache.annotate(line(when, qname, qtype))


def a_record(name, ttl, rdata="192.0.2.1"):
    return (name, ttl, "IN", "A", rdata)


# --- rules of the cache ------------------------------------------------------------------------

def test_answer_is_cached_until_its_ttl_ends():
    cache = cache_after((0, "a.com.", "A", ("NOERROR", [a_record("a.com.", 300)], [])))
    assert asked(cache, 1, "A.CoM.") is True          # names compare case-insensitively
    assert asked(cache, 299.999, "a.com.") is True
    assert asked(cache, 300, "a.com.") is False
    assert asked(cache, 1, "a.com.", "AAAA") is False
    assert asked(cache, 1, "b.com.") is False


def test_ttl_is_capped_at_max_cache_ttl():
    cache = cache_after((0, "a.com.", "A", ("NOERROR", [a_record("a.com.", 86400)], [])))
    assert asked(cache, 3599, "a.com.") is True
    assert asked(cache, 3600, "a.com.") is False


def test_answers_to_cached_queries_do_not_extend_an_entry():
    reply = ("NOERROR", [a_record("a.com.", 86400)], [])
    cache = cache_after((0, "a.com.", "A", reply))
    assert asked(cache, 3000, "a.com.") is True
    cache.annotate(line(3000, "a.com.", reply=reply))
    assert asked(cache, 3601, "a.com.") is False


def test_ttl_0_and_the_smallest_ttl_of_an_rrset():
    cache = cache_after((0, "zero.com.", "A", ("NOERROR", [a_record("zero.com.", 0)], [])))
    assert asked(cache, 0, "zero.com.") is False
    cache = sc.ShadowCache(LIMITS)
    answer = [a_record("a.com.", 300), a_record("a.com.", 10, "192.0.2.2")]
    cache.annotate(line(0, "a.com.", reply=("NOERROR", answer, [])))
    assert asked(cache, 9, "a.com.") is True
    assert asked(cache, 10, "a.com.") is False


def test_cname_chain_is_as_fresh_as_each_record():
    chain = [("www.a.com.", 600, "IN", "CNAME", "cdn.b.net."), a_record("cdn.b.net.", 60)]
    cache = cache_after((0, "www.a.com.", "A", ("NOERROR", chain, [])))
    assert asked(cache, 59, "www.a.com.") is True
    assert asked(cache, 59, "cdn.b.net.") is True            # cached record by record
    assert asked(cache, 59, "www.a.com.", "CNAME") is True
    assert asked(cache, 61, "www.a.com.") is False           # the target has expired
    assert asked(cache, 61, "www.a.com.", "CNAME") is True
    cache.annotate(line(61, "cdn.b.net.", txid=2, reply=("NOERROR", [a_record("cdn.b.net.", 900)], [])))
    assert asked(cache, 62, "www.a.com.") is True            # completed by another lookup
    assert asked(cache, 601, "www.a.com.") is False          # now the alias has expired


def test_cname_loop_ends():
    loop = [("a.com.", 600, "IN", "CNAME", "b.com."), ("b.com.", 600, "IN", "CNAME", "a.com.")]
    cache = cache_after((0, "a.com.", "A", ("NOERROR", loop, [])))
    assert asked(cache, 1, "a.com.") is False


@pytest.mark.parametrize("soa_ttl, minimum, lifetime", [(900, 900, 60), (900, 20, 20), (15, 900, 15)])
def test_nxdomain_covers_every_type_for_the_negative_ttl(soa_ttl, minimum, lifetime):
    soa = ("com.", soa_ttl, "IN", "SOA", SOA.format(minimum))
    cache = cache_after((0, "no.com.", "A", ("NXDOMAIN", [], [soa])))
    assert asked(cache, lifetime - 1, "no.com.") is True
    assert asked(cache, lifetime - 1, "no.com.", "TXT") is True
    assert asked(cache, lifetime, "no.com.") is False


def test_nodata_covers_only_its_type():
    soa = ("a.com.", 900, "IN", "SOA", SOA.format(900))
    cache = cache_after((0, "a.com.", "AAAA", ("NOERROR", [], [soa])))
    assert asked(cache, 59, "a.com.", "AAAA") is True
    assert asked(cache, 59, "a.com.", "A") is False


def test_negative_answer_at_the_end_of_a_chain():
    soa = ("net.", 900, "IN", "SOA", SOA.format(900))
    chain = [("www.a.com.", 600, "IN", "CNAME", "gone.net.")]
    cache = cache_after((0, "www.a.com.", "A", ("NXDOMAIN", chain, [soa])))
    assert asked(cache, 59, "gone.net.", "TXT") is True
    assert asked(cache, 59, "www.a.com.") is True
    assert asked(cache, 61, "www.a.com.") is False


@pytest.mark.parametrize("reply", [
    ("NXDOMAIN", [], []),                                            # no SOA: not cacheable
    ("NOERROR", [], [("a.com.", 900, "IN", "NS", "ns.a.com.")]),     # a referral
    ("SERVFAIL", [], []),
])
def test_not_cached(reply):
    assert asked(cache_after((0, "a.com.", "A", reply)), 1, "a.com.") is False


def test_any_truncated_and_unreadable_lines():
    cache = cache_after((0, "a.com.", "A", ("NOERROR", [a_record("a.com.", 300)], [])))
    assert asked(cache, 1, "a.com.", "ANY") is False
    truncated = line(0, "big.com.", reply=("NOERROR", [a_record("big.com.", 300)], []))
    data = bytearray(base64.b64decode(truncated["extracted"]["dns_payload"]))
    data[2] |= 0x02
    truncated["extracted"]["dns_payload"] = base64.b64encode(bytes(data)).decode()
    cache.annotate(truncated)
    assert asked(cache, 1, "big.com.") is False
    broken = line(1, "a.com.")
    broken["extracted"]["dns_payload"] = "AAAA"
    assert cache.annotate(broken) is False and broken["tunframe"]["cached"] is False


def test_every_query_is_marked_and_a_response_follows_its_query():
    cache, reply = sc.ShadowCache(LIMITS), ("NOERROR", [a_record("a.com.", 300)], [])
    lines = [line(0, "a.com.", txid=1), line(0.1, "a.com.", txid=2, client="172.16.1.2"),   # still in flight
             line(0.2, "a.com.", txid=1, reply=reply), line(0.3, "a.com.", txid=2, client="172.16.1.2", reply=reply),
             line(1, "a.com.", txid=3), line(1.1, "a.com.", txid=3, reply=reply), line(2, "a.com.", txid=9, reply=reply)]
    for entry in lines:
        cache.annotate(entry)
    assert [entry.get("tunframe", {}).get("cached") for entry in lines] == [False, False, False, False, True, True, None]


def test_flush_and_flushtree():
    cache = cache_after((0, "x.tunnel.com.", "A", ("NOERROR", [a_record("x.tunnel.com.", 300)], [])),
                        (0, "nottunnel.com.", "A", ("NOERROR", [a_record("nottunnel.com.", 300)], [])))
    copy = cache.copy()
    cache.flush_domains(["Tunnel.com"])
    assert asked(cache, 1, "x.tunnel.com.") is False
    assert asked(cache, 1, "nottunnel.com.") is True
    cache.flush()
    assert len(cache) == 0 and asked(copy, 1, "x.tunnel.com.") is True


def test_main_flushes_bind_and_the_shadow_cache_together(monkeypatch):
    class Done:
        returncode, stdout, stderr = 0, "", ""
    monkeypatch.setattr(main.subprocess, "run", lambda *a, **k: Done())
    monkeypatch.setattr(main, "SHADOW_CACHE", cache_after(
        (0, "a.com.", "A", ("NOERROR", [a_record("a.com.", 300)], []))))
    main.flush_tunnel_cache(["tunnel.com"])
    assert len(main.SHADOW_CACHE) == 1
    monkeypatch.setattr(main, "NETWORK_MODEL", main.NetworkModel())
    main.flush_tunnel_cache(["tunnel.com"])
    assert len(main.SHADOW_CACHE) == 0


def test_expired_entries_are_removed(monkeypatch):
    monkeypatch.setattr(sc, "PURGE_EVERY", 10)
    cache = sc.ShadowCache(LIMITS)
    for i in range(100):
        cache.annotate(line(i * 10, f"n{i}.com.", reply=("NOERROR", [a_record(f"n{i}.com.", 5)], [])))
    assert len(cache) <= 10


def test_offline_annotation_keeps_every_line(tmp_path, capsys):
    reply = ("NOERROR", [a_record("a.com.", 300)], [])
    events = [line(0, "a.com."), line(0.1, "a.com.", reply=reply), line(1, "a.com.")]
    log = write_log(tmp_path / "log.json", events)
    assert sc.main([str(log), "--out", str(tmp_path / "out.json")]) == 0
    annotated = [json.loads(row) for row in (tmp_path / "out.json").read_text().splitlines()]
    assert [e.pop("tunframe")["cached"] for e in annotated] == [False, False, True]
    assert annotated == events
    assert "1 of 2 queries cached" in capsys.readouterr().out


def test_limits_come_from_the_resolver_template():
    assert read_cache_limits(sc.RESOLVER_TEMPLATE) == LIMITS


# --- filter and ablation -----------------------------------------------------------------------

class Counting(Recorder):
    """Flags tunnel.com once it has seen three of its queries."""

    def detect(self, logline):
        super().detect(logline)
        if sum("tunnel.com" in name for name in self.seen) == 3:
            self.alarms.add("tunnel.com")


class Filtering(Counting):
    drops_cached_queries = True


def repeated_lookups():
    """tunnel.com asked three times (twice from the cache), benign.org twice."""
    out = []
    for i, name in enumerate(["x.tunnel.com.", "www.benign.org."] * 2 + ["x.tunnel.com."]):
        out += [line(i, name, txid=i), line(i + 0.1, name, txid=i, reply=("NOERROR", [a_record(name, 300)], []))]
    return out


def paxson(cached_query_filter=False):
    return PaxsonWindow(window_case({"tunnel.com"}, "preserve", "replay"), cached_query_filter=cached_query_filter)


def queries_only(events):
    return [e for e in events if not e["dns"]["flags"]["qr"]]


@pytest.mark.parametrize("mode, expected", [("none", [False, False]), ("all", [True, True]), ("per_detector", [False, True])])
def test_cache_filter_modes(mode, expected):
    detectors = [Counting(), Filtering()]
    assert ev.cache_filter_flags(detectors, mode) == expected
    results, logcount, *_, counts = wartime(detectors, gen(repeated_lookups()), shadow=sc.ShadowCache(LIMITS),
                                            drop_cached=ev.cache_filter_flags(detectors, mode),
                                            stop_when_all_detected=False)
    assert logcount == 10                              # nothing is removed from the window
    assert (counts["total_queries"], counts["cached_queries"], counts["tunnel_cached_queries"]) == (5, 3, 2)
    for detector, result, drops in zip(detectors, results, expected):
        assert result["tp"] == (0 if drops else 1)
        assert result.get("cached_lines_withheld", 0) == (6 if drops else 0)   # 3 queries and their answers
        assert detector.processed_lines == 10


def test_withheld_lines_still_count_as_passed():
    detector = Filtering()
    [result], *_, counts = wartime([detector], gen(repeated_lookups()), shadow=sc.ShadowCache(LIMITS), drop_cached=[True])
    assert result["tunneling_missed"] == 3
    assert result["traffic_volume_up_bytes"] == counts["tunnel_up_bytes"]


def test_paxson_filter_drops_cached_queries_and_their_answers():
    def run(cached_query_filter):
        *_, counts = wartime([Recorder()], gen(repeated_lookups()), shadow=sc.ShadowCache(LIMITS),
                             paxson=paxson(cached_query_filter))
        return counts
    plain, filtered = run(False), run(True)
    assert (plain["paxson_tunnel_queries"], filtered["paxson_tunnel_queries"]) == (3, 1)
    assert filtered["paxson_cached_filtered"] == {"queries": 2, "responses": 2}
    assert filtered["paxson_bound_bytes"] < plain["paxson_bound_bytes"]
    assert "paxson_cached_filtered" not in plain
    assert "cached_query_filter" in filtered["paxson_metadata"] and "cached_query_filter" not in plain["paxson_metadata"]


def test_filter_without_annotation_changes_nothing():
    *_, counts = wartime([Recorder()], gen(repeated_lookups()), paxson=paxson(True))
    assert counts["paxson_tunnel_queries"] == 3


@pytest.mark.parametrize("mode", ["per_detector", "all", "none"])
def test_ablation_pairs_every_detector_on_the_same_lines(tmp_path, mode):
    log = write_log(tmp_path / "log.json", repeated_lookups())
    start = len(log.read_bytes())
    with open(log, "a") as f:     # the window; the lines before it belong to an earlier one
        f.writelines(json.dumps(e) + "\n" for e in repeated_lookups())
    end = len(log.read_bytes())
    detectors = [Counting(), Filtering()]
    flags = ev.cache_filter_flags(detectors, mode)
    bound = paxson(mode != "none")
    reader = readjson(str(log), start_offset=start, max_idle_seconds=0)
    results, *_, counts = wartime(detectors, reader, shadow=sc.ShadowCache(LIMITS), drop_cached=flags, paxson=bound,
                                  stop_when_all_detected=False)
    assert reader.offset == end
    with open(log, "a") as f:     # lines of the next window
        f.writelines(json.dumps(e) + "\n" for e in repeated_lookups())
    before = json.loads(json.dumps(results))
    assert ev.run_cache_ablation(detectors, results, counts, log, start, reader.offset, {"tunnel.com"}, set(), flags,
                                 sc.ShadowCache(LIMITS), paxson(not bound.cached_query_filter))
    for result, old in zip(results, before):
        pair = result.pop("cache_ablation")
        assert result == old                           # the window's own result stays
        assert (pair["with_filter"]["recall"], pair["without_filter"]["recall"]) == (0, 1)
        assert (pair["with_filter"]["detect_calls"], pair["without_filter"]["detect_calls"]) == (4, 7)
    bounds = counts["paxson_bound_ablation"]
    assert bounds["with_filter"] < bounds["without_filter"]


def test_ablation_without_cached_queries_needs_no_second_pass(monkeypatch):
    detectors = [Counting()]
    results, *_, counts = wartime(detectors, gen(repeated_lookups()[:2]), shadow=sc.ShadowCache(LIMITS), paxson=paxson(True))
    monkeypatch.setattr(ev, "run_wartime", None)
    assert ev.run_cache_ablation(detectors, results, counts, "unused", 0, 0, {"tunnel.com"}, set(), [False],
                                 sc.ShadowCache(LIMITS), paxson())
    pair = results[0]["cache_ablation"]
    assert pair["with_filter"] == pair["without_filter"]


# --- validation against BIND -------------------------------------------------------------------

def bind_log(path, rows):
    path.write_text("".join(
        f"2026-12-18T00:00:{when:06.3f}Z client @0x7f01 10.1.1.1#4711 ({name}): query: {name} IN {qtype} +E(0)K (10.5.5.5)\n"
        for when, name, qtype in rows) + "2026-12-18T00:00:59.000Z all zones loaded\n")
    return path


def validated(tmp_path, queries, rows):
    check = sc.LiveValidation({"tunnel.com"}, bind_log(tmp_path / "queries.log", rows), 0)
    for when, name, qtype, cached in queries:
        check.observe(sc.parse_timestamp_ns(f"2026-12-18T00:00:{when:06.3f}Z"), sc.presentation_labels(name), qtype, cached)
    return check.finish()


def test_validation_counts_each_class(tmp_path):
    result = validated(tmp_path, [
        (1, "a.tunnel.com", 1, False), (2, "a.tunnel.com", 1, True),     # forwarded; cached and not forwarded
        (3, "b.tunnel.com", 16, False), (4, "b.tunnel.com", 16, True),   # forwarded twice: the mark is wrong
        (5, "c.tunnel.com", 1, False),                                   # never forwarded, not marked
        (6, "www.other.org", 1, True),                                   # not routed to the root server
    ], [(1.001, "a.tunnel.com", "A"), (3.001, "B.tunnel.com", "TXT"), (4.002, "b.tunnel.com", "TXT"),
        (4.003, "b.tunnel.com", "TXT"), (7, "d.tunnel.com", "A")])
    assert (result["cached_not_forwarded"], result["cached_but_forwarded"],
            result["not_cached_not_forwarded"], result["not_cached_forwarded"]) == (1, 1, 1, 2)
    assert (result["precision"], result["recall"], result["agreement"]) == (0.5, 0.5, 0.6)
    assert result["unmatched_log_lines"] == 1


def test_validation_without_cached_queries_or_without_a_log(tmp_path):
    result = validated(tmp_path, [(1, "a.tunnel.com", 10, False)], [(1, "a.tunnel.com", "TYPE10")])
    assert (result["precision"], result["recall"], result["agreement"]) == (None, None, 1.0)
    check = sc.LiveValidation({"tunnel.com"}, tmp_path / "missing.log", 0)
    assert check.finish()["available"] is False


def test_observer_gets_the_marks_the_detectors_see(tmp_path):
    cache = sc.ShadowCache(LIMITS)
    check = sc.LiveValidation({"tunnel.com"}, bind_log(tmp_path / "q.log", [(0, "x.tunnel.com", "A")]), 0)
    cache.observer = check.observe
    wartime([Recorder()], gen(repeated_lookups()), shadow=cache)
    result = check.finish()
    assert (result["queries"], result["cached_not_forwarded"], result["not_cached_forwarded"]) == (3, 2, 1)


def test_names_in_bind_notation():
    assert sc.presentation_labels(r"A\.b.\032c\\.com") == (b"a.b", b" c\\", b"com")
