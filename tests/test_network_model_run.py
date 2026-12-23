"""A whole run of main.main() with the network model; only Docker is replaced.

The fake replayer writes every packet of the pcap it is told to replay into the collector log once, as
the collector does for replay0 (tests/test_collector_setup.py checks the sniffers themselves,
tests/test_docker_integration.py the real containers).
"""
import base64
import json
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone

import pytest
import yaml

import main
from config.network_model import CLIENT_NETWORK, RESOLVER_IP, TUNNEL_CLIENT_IP
from detection import report_charts
from detection.capture import read_packets
from detection.wire import parse
from tests.pcaps import lookup, stub_traffic, write_pcap
from scripts import pcap_remap as pr

pytestmark = pytest.mark.skipif(not shutil.which("tcprewrite"), reason="tcprewrite is not installed")
CLIENTS = [f"192.168.1.{n}" for n in range(10, 20)]


class FakeDocker:
    """Answers main.py's docker commands and replays pcaps into the collector log."""

    def __init__(self, log, pcap_dir, run):
        self.log, self.pcap_dir, self.run = log, pcap_dir, run
        self.commands, self.replayed, self.clock = [], [], 1_790_000_000 * 10**9
        self.running = False

    def __call__(self, cmd, **kwargs):
        if cmd[0] != "docker":
            return self.run(cmd, **kwargs)       # tcprewrite, editcap, git
        self.commands.append(cmd)
        if "sh" in cmd and "exec tcpreplay" in cmd[-1]:
            self.replay(cmd[-1].split("-i replay0 ./")[1].split(" >")[0])
        # pgrep: tcpreplay is seen running once, then it has exited; cat: its statistics
        code = int("pgrep" in cmd and not self.running)
        self.running = self.running and "pgrep" not in cmd
        return subprocess.CompletedProcess(cmd, code, "Actual: 100 packets", "")

    def replay(self, name):
        self.replayed.append(name)
        self.running = True
        with open(self.log, "a") as out:
            for _, _, data, _ in read_packets(self.pcap_dir / name):
                self.clock += 10**7
                out.write(json.dumps(self.line(pr.parse_packet(data))) + "\n")

    def line(self, packet):
        msg = parse(packet.dns)
        client, port = (packet.dst, packet.dport) if packet.from_server else (packet.src, packet.sport)
        seconds, ns = divmod(self.clock, 10**9)
        stamp = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ns:09}Z"
        return {"network": {"query-ip": pr.ip_text(client), "query-port": str(port),
                            "response-ip": pr.ip_text(packet.src if packet.from_server else packet.dst)},
                "dns": {"qname": "", "qtype": "A", "flags": {"qr": msg.qr}, "length": len(packet.dns), "qdcount": 1,
                        "ancount": msg.ancount, "malformed-packet": False,
                        "resource-records": {"an": [], "ns": [], "ar": []}},
                "dnstap": {"timestamp-rfc3339ns": stamp},
                "extracted": {"dns_payload": base64.b64encode(packet.dns).decode()}}


def run(tmp_path, monkeypatch, suffix="", **network_model):
    """Run main.main() on synthetic pcaps (``suffix``: on the rewritten ones); returns (fake docker, run directory, log lines)."""
    pcaps = tmp_path / "pcaps"
    pcaps.mkdir()
    write_pcap(pcaps / "benign.pcap", stub_traffic(CLIENTS, minutes=6))
    # The tunnel client has the address of a benign client of the other recording.
    tunnel = [p for i in range(40) for p in lookup(i, CLIENTS[0], "10.0.0.53", f"{i % 30:08x}.tunnel.com", i + 1)]
    write_pcap(pcaps / "tunnel.pcap", tunnel)
    if suffix:
        pr.remap_run(pr.Replay(pcaps / "benign.pcap"), [pr.Replay(pcaps / "tunnel.pcap", None, ("tunnel.com",))],
                     window_seconds=60)
    config = {"global": {"name": "model"}, "detectors": {"active": ["MarkAll"], "cache_filter": "all"},
              "timing": {"peacetime_duration": "1s", "benign_only_duration": "1s", "replay_duration": "until_finished"},
              "traffic": {"pcap_path": str(pcaps), "benign": {"enabled": True, "pcap": f"benign{suffix}.pcap"},
                          "tunnel": {"replay": True, "pcap": f"tunnel{suffix}.pcap", "tunneling_domains": ["tunnel.com"]}},
              "output": {"logdir": str(tmp_path / "results")}, "network_model": network_model}
    (tmp_path / "my.yaml").write_text(yaml.safe_dump(config))

    # Every path main.py writes to points into tmp_path: the user's collector log must not be touched.
    for name, value in {"CONFIG_PATH": tmp_path / "unused.yaml", "DOCKER_PATH": tmp_path / "docker",
                        "DOCKER_ENV_FILE": tmp_path / "docker-env", "LOGFILE": tmp_path / "dnslogs.json",
                        "COLLECTOR_CONFIG_USED": tmp_path / "config.generated.yml", "RUN_TOOL_LOGS": {},
                        "SERVER_LOG": tmp_path / "server.log", "CLIENT_LOG": tmp_path / "client.log",
                        "RESULTS_DIR": tmp_path / "results", "SHADOW_CACHE": None, "RUN_CONTROL": main.RunControl(),
                        "NETWORK_MODEL": main.NETWORK_MODEL, "_RUN_INFO": None}.items():
        monkeypatch.setattr(main, name, value)
    docker = FakeDocker(tmp_path / "dnslogs.json", pcaps, subprocess.run)
    monkeypatch.setattr(main.subprocess, "run", docker)
    monkeypatch.setattr(main, "start_monitoring", lambda domains: None)
    monkeypatch.setattr(main, "install_signal_handlers", lambda: None)
    monkeypatch.setattr(report_charts, "render_charts", lambda run_dir, state: [])   # slow, tested elsewhere
    main.main(tmp_path / "my.yaml")
    [run_dir] = (tmp_path / "results").iterdir()
    assert json.loads((run_dir / "run.json").read_text())["status"] == "completed", (run_dir / "run.log").read_text()
    return docker, run_dir, [json.loads(row) for row in (tmp_path / "dnslogs.json").read_text().splitlines()]


def window(run_dir, name):
    data = json.loads((run_dir / "configs" / f"{name}.json").read_text())
    return data["metadata"]["dataset_statistics"], {d["detector_name"]: d for d in data["detectors"]}


def test_run_with_remapping_and_shadow_cache(tmp_path, monkeypatch):
    docker, run_dir, lines = run(tmp_path, monkeypatch, suffix=pr.SUFFIX)

    manifest = json.loads((run_dir / "network_model.json").read_text())
    assert {(m["file"], m["pcaps"][0]["pcap"]) for m in manifest} == {("benign__remapped.pcap", "benign.pcap"),
                                                                     ("tunnel__remapped.pcap", "tunnel.pcap")}
    assert len(docker.replayed) == 4

    clients = {e["network"]["query-ip"] for e in lines}
    assert all(pr.ipaddress.ip_address(ip) in CLIENT_NETWORK for ip in clients)
    assert len(clients) == 11 and TUNNEL_CLIENT_IP in clients     # the tunnel pcap's client is a host of its own
    assert {e["network"]["response-ip"] for e in lines} == {RESOLVER_IP}
    # Every packet of a replay is logged once.
    assert max(Counter((e["dnstap"]["timestamp-rfc3339ns"], e["extracted"]["dns_payload"]) for e in lines).values()) == 1

    benign, _ = window(run_dir, "benign_only")
    tunnel, detectors = window(run_dir, "tunnel_replay")
    assert benign["tunnel_queries"] == 0 and 0 < benign["cached_queries"] < benign["total_queries"]
    # Ground truth is the domain, never an address.
    assert (tunnel["tunnel_queries"], tunnel["tunnel_cached_queries"]) == (40, 10)
    assert detectors["MarkAll"]["true_positives_list"] == ["tunnel.com"]
    assert set(detectors["MarkAll"]["cache_ablation"]) == {"with_filter", "without_filter"}
    bounds = tunnel["paxson_bound_ablation"]
    assert tunnel["paxson_bound_bytes"] == bounds["with_filter"] <= bounds["without_filter"]
    assert sum("flush" in c for c in docker.commands) == 2 * 3    # two windows, three servers

    assert "Shadow cache" in (run_dir / "report.html").read_text()
    assert "replayed as recorded" not in (run_dir / "run.json").read_text()


def test_run_with_everything_switched_off(tmp_path, monkeypatch):
    docker, run_dir, lines = run(tmp_path, monkeypatch, shadow_cache={"enabled": False}, flush_all_caches=False)
    assert "benign.pcap" in docker.replayed and "tunnel.pcap" in docker.replayed
    assert {e["network"]["query-ip"] for e in lines} == set(CLIENTS)
    assert not (run_dir / "network_model.json").exists()
    assert "replayed as recorded" in (run_dir / "run.json").read_text()
    stats, detectors = window(run_dir, "tunnel_replay")
    assert not {"cached_queries", "paxson_cached_filtered", "paxson_bound_ablation"} & set(stats)
    assert not {"cache_ablation", "cached_lines_withheld"} & set(detectors["MarkAll"])
    assert not any("rndc" in c for c in docker.commands)
    assert "Shadow cache" not in (run_dir / "report.html").read_text()
