"""Checks with the real containers. Opt-in, because they start and stop TunFrame's Docker environment:

    TUNFRAME_DOCKER_TESTS=1 python3 -m pytest tests/test_docker_integration.py

Needs Docker and tcprewrite, and no running TunFrame containers. Lines are appended to the collector log;
nothing is cleared. The generated BIND configurations are overwritten, as by every run.
"""
import json
import os
import shutil
import subprocess
import time
from collections import Counter

import pytest

import main
from config.dns_config_generator import generate_all_configs
from config.network_model import NetworkModel
from detection.detector_base.readfile import log_end_offset
from detection.wire import wire_of
from tests.pcaps import stub_traffic, write_pcap
from tools.pcap_remap import Replay, remap_run

pytestmark = [pytest.mark.skipif(os.environ.get("TUNFRAME_DOCKER_TESTS") != "1", reason="set TUNFRAME_DOCKER_TESTS=1"),
              pytest.mark.skipif(not shutil.which("tcprewrite"), reason="tcprewrite is not installed")]


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)


@pytest.fixture(scope="module")
def environment(tmp_path_factory):
    """The essential containers with a remapped pcap; yields (pcap directory, pcap name)."""
    running = set(docker("ps", "--format", "{{.Names}}", check=True).stdout.split())
    if running & set(main.MONITORED_CONTAINERS):
        pytest.fail(f"TunFrame containers are running: {sorted(running & set(main.MONITORED_CONTAINERS))}")
    pcaps = tmp_path_factory.mktemp("pcaps").resolve()
    write_pcap(pcaps / "benign.pcap", stub_traffic([f"192.168.1.{n}" for n in range(10, 20)], minutes=2))
    rewritten, _ = remap_run(Replay("benign.pcap"), [], pcaps, pcaps / "work", NetworkModel())
    main.write_docker_env(pcaps)
    generate_all_configs(["tunnel.com"], main.DNSEXFIL_SERVER_IP, "1.1.1.1", main.CONFIG_TEMPLATE_DIR, main.DOCKER_PATH,
                         log_root_queries=True)
    main.LOGFILE.parent.mkdir(parents=True, exist_ok=True)
    main.LOGFILE.touch()
    try:
        main.compose_up("essential")
        time.sleep(5)
        yield pcaps, rewritten[("benign", "benign.pcap")]
    finally:
        main.compose_down()


def logged(offset, quiet=3.0, timeout=30.0):
    """The lines logged since ``offset``, once none has come for ``quiet`` seconds."""
    end, size, changed = time.monotonic() + timeout, -1, time.monotonic()
    while time.monotonic() < end and time.monotonic() - changed < quiet:
        if log_end_offset(main.LOGFILE) != size:
            size, changed = log_end_offset(main.LOGFILE), time.monotonic()
        time.sleep(0.2)
    with open(main.LOGFILE, "rb") as f:
        f.seek(offset)
        return [json.loads(row.strip(b"\x00 \n")) for row in f.read().splitlines() if row.strip(b"\x00 \n")]


def test_a_replayed_packet_is_logged_once(environment):
    _, name = environment
    packets = 2 * 10 * 3 * 2   # minutes, clients, lookups per minute, query and answer
    offset = log_end_offset(main.LOGFILE)
    replay = docker("exec", "pcap-replayer", "tcpreplay", "--pps=200", "-i", "replay0", f"/app/{name}")
    assert f"Actual: {packets} packets" in replay.stdout, replay.stdout + replay.stderr
    keys = Counter((m.id, m.qr, m.questions[0].labels) for m in map(wire_of, logged(offset)))
    assert len(keys) == packets and set(keys.values()) == {1}


def test_tunnel_queries_stay_inside_when_the_forwarder_is_down(environment):
    docker("stop", "root-simulator", check=True)
    try:
        answer = subprocess.run(["dig", "@127.0.0.1", "-p", "9999", "offline-test.tunnel.com", "+tries=1", "+timeout=15"],
                                capture_output=True, text=True)
    finally:
        docker("start", "root-simulator", check=True)
    # "forward first" would resolve the real tunnel.com on the internet.
    assert "status: SERVFAIL" in answer.stdout, answer.stdout
