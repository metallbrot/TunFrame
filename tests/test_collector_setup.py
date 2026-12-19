"""Which interfaces the collector sniffs: no replayed packet may be logged twice."""
import os
import subprocess

import pytest
import yaml

import main

ENTRYPOINT = main.DOCKER_PATH / "pcap-replayer" / "entrypoint.sh"
IP_ADDR = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever
2: {internet}    inet 10.1.1.1/8 brd 10.255.255.255 scope global {internet}\\       valid_lft forever
3: {client}    inet 172.16.0.2/16 brd 172.16.255.255 scope global {client}\\       valid_lft forever
4: other    inet 172.16.0.22/16 scope global other\\       valid_lft forever
"""


def run_entrypoint(tmp_path, addresses):
    """Run the replayer's entrypoint with a fake ``ip``; returns (process, rendered collector config or None)."""
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "addr").write_text(addresses)
    (fake / "ip").write_text(f'#!/bin/sh\ncase "$*" in *addr*) cat {fake}/addr;; esac\n')
    (fake / "ip").chmod(0o755)
    rendered, ready = tmp_path / "config.generated.yml", tmp_path / "ready"
    ready.touch()   # left by an earlier start of the container
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "TEMPLATE": str(main.COLLECTOR_CONFIG),
           "RENDERED": str(rendered), "READY": str(ready)}
    proc = subprocess.run(["sh", str(ENTRYPOINT), "true"], env=env, capture_output=True, text=True)
    assert ready.exists() == (proc.returncode == 0)
    return proc, yaml.safe_load(rendered.read_text()) if rendered.exists() else None


def sniffers(config):
    return {p["name"]: p["afpacket-sniffer"]["device"] for p in config["pipelines"] if "afpacket-sniffer" in p}


@pytest.mark.parametrize("client, internet", [("eth0", "eth1"), ("eth1", "eth0")])
def test_live_sniffer_gets_the_client_interface_and_replay0_one_sniffer(tmp_path, client, internet):
    proc, config = run_entrypoint(tmp_path, IP_ADDR.format(client=client, internet=internet))
    assert proc.returncode == 0, proc.stderr
    assert sniffers(config) == {"sniffer": client, "sniffer_replay": "replay0"}


def test_entrypoint_fails_without_the_client_network(tmp_path):
    proc, config = run_entrypoint(tmp_path, "1: lo    inet 127.0.0.1/8 scope host lo\n")
    assert proc.returncode != 0 and config is None


def test_collector_starts_after_the_replayer_wrote_its_configuration():
    services = yaml.safe_load(main.DOCKER_COMPOSE_FILE.read_text())["services"]
    collector, replayer = services["dnscollector"], services["tcpreplay"]
    assert collector["depends_on"]["tcpreplay"]["condition"] == "service_healthy"
    assert collector["command"][-1].endswith(main.COLLECTOR_CONFIG_USED.name)
    assert replayer["healthcheck"]["test"][-1] == "/tmp/tunframe-ready"
