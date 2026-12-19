"""With network_model switched off, a window must give exactly the results from before it existed.

tests/data/before_network_model.json was written by commit bce07dc (the last one without the network
model) with ``python -m tests.test_reproducibility > tests/data/before_network_model.json``.
"""
import json
import random
from pathlib import Path

import main
from detection import evaluate as ev
from tests.helpers import FlagTunnel, Never, Recorder, evt, gen, wartime

GOLDEN = Path(__file__).parent / "data" / "before_network_model.json"
CFG = {"traffic": {"pcap_path": "./pcaps", "benign": {"enabled": True, "pcap": "benign.pcap", "pps": 100}},
       "metrics": {"paxson": {"compressors": ["ppmd"]}},   # pinned; zlib and bz2 differ between systems
       "network_model": {"remap": {"enabled": False}, "shadow_cache": {"enabled": False}, "flush_all_caches": False}}
MEASURED = ("runtime", "avg_process_time_ms")


def traffic():
    """Reproducible benign and tunnel lines with many repeated (cacheable) queries."""
    rng, out = random.Random(1), []
    for i in range(600):
        second, tunnel = i // 10, rng.random() < 0.3
        name = f"{rng.randrange(40):04x}.tunnel.com" if tunnel else f"www.site{rng.randrange(12)}.org"
        stamp = f"2026-12-18T10:{second // 60:02}:{second % 60:02}.{i % 10}00000000Z"
        out.append(evt(name, qtype=rng.choice(["A", "TXT"]), ts=stamp))
        if rng.random() < 0.95:
            out.append(evt(name, qr=True, ts=stamp, answers=[{"rdatatype": "A", "rdata": "192.0.2.7", "ttl": 300}]))
    return out


def compute(wire_model):
    """Everything a run computes or starts, as JSON. ``wire_model()`` gives run_wartime()'s network model arguments."""
    found, commands = {}, []
    peace = [Never(), Recorder()]
    count, domains = ev.run_peacetime(peace, gen(traffic()[:200]), {"tunnel.com"})
    found["peacetime"] = [count, sorted(domains), peace[1].seen]
    for source in ("replay", "other"):
        detectors = [Never(), FlagTunnel(), Recorder()]
        results, logcount, tunnel_count, seen, alldomains, counts = wartime(
            detectors, gen(traffic()), paxson=main.paxson_window_for(CFG, {"tunnel.com"}, source),
            stop_when_all_detected=False, **wire_model(detectors))
        counts["paxson_metadata"].pop("versions")
        for result in results:
            for key in MEASURED:
                result.pop(key)
        found[source] = [results, logcount, tunnel_count, sorted(seen), sorted(alldomains), counts, detectors[2].seen]
    run, main.subprocess.run = main.subprocess.run, lambda cmd, **kw: commands.append(cmd)
    try:
        name = getattr(main, "replayed_pcap", lambda kind, pcap: pcap)("benign", "benign.pcap")
        main.managed_replay_start("benign", name, 100)
        segment = main.prepare_wartime_segment("benign", name, 0, main.PROJECT_ROOT / "pcaps")
        main.managed_replay_start("benign", segment, 100)
    finally:
        main.subprocess.run = run
    found["commands"] = commands
    return json.loads(json.dumps(found, sort_keys=True))


def test_switched_off_network_model_reproduces_old_results(monkeypatch):
    model = main.parse_network_model(CFG)
    monkeypatch.setattr(main, "NETWORK_MODEL", model)
    monkeypatch.setattr(main, "SHADOW_CACHE", None)
    now = compute(lambda detectors: {
        "shadow": main.SHADOW_CACHE, "drop_cached": main.cache_filter_flags(detectors, model.effective_cache_filter)})
    before = json.loads(GOLDEN.read_text())
    assert now.keys() == before.keys()
    for key in before:
        assert now[key] == before[key], key


if __name__ == "__main__":
    main.logger.setLevel("ERROR")
    print(json.dumps(compute(lambda detectors: {}), sort_keys=True))
