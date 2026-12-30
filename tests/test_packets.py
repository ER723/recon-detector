"""
Tests that feed real scapy packets through Detector.handle_packet(), plus
the config loader, logger and main() loop. Nothing here touches the network:
packets are built in memory and sniff() is replaced with a stub.
"""

import json
import logging
import os
import sys

import pytest
from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from test_detector import make_detector

import recon_detector
from recon_detector import DEFAULTS, build_logger, load_config


def capture(d):
    alerts = []
    d._alert = lambda alert_type, src, detail: alerts.append((alert_type, src, detail))
    return alerts


def test_tcp_syn_to_many_ports_raises_vertical_scan():
    d = make_detector()
    alerts = capture(d)
    for port in range(1, 25):
        d.handle_packet(IP(src="10.0.0.9", dst="10.0.0.1") / TCP(dport=port, flags="S"))
    kinds = [a[0] for a in alerts]
    assert "TCP_VERTICAL_SCAN" in kinds
    detail = next(a[2] for a in alerts if a[0] == "TCP_VERTICAL_SCAN")
    assert detail["destination_ip"] == "10.0.0.1" and detail["protocol"] == "TCP"


def test_udp_to_many_ports_raises_udp_vertical_scan():
    d = make_detector()
    alerts = capture(d)
    for port in range(1, 25):
        d.handle_packet(IP(src="10.0.0.9", dst="10.0.0.1") / UDP(dport=port))
    assert "UDP_VERTICAL_SCAN" in [a[0] for a in alerts]


@pytest.mark.parametrize("layer", [TCP, UDP])
def test_one_port_across_many_hosts_raises_horizontal_scan(layer):
    d = make_detector()
    alerts = capture(d)
    for host in range(1, 25):
        d.handle_packet(IP(src="10.0.0.9", dst=f"10.0.1.{host}") / layer(dport=80))
    kinds = [a[0] for a in alerts]
    assert "HORIZONTAL_SCAN" in kinds
    assert "TCP_VERTICAL_SCAN" not in kinds and "UDP_VERTICAL_SCAN" not in kinds


def test_icmp_echo_requests_to_many_hosts_raise_ping_sweep():
    d = make_detector()
    alerts = capture(d)
    for host in range(1, 25):
        d.handle_packet(IP(src="10.0.0.9", dst=f"10.0.1.{host}") / ICMP(type=8))
    assert "PING_SWEEP" in [a[0] for a in alerts]


def test_icmp_echo_replies_are_ignored():
    d = make_detector()
    alerts = capture(d)
    for host in range(1, 25):
        d.handle_packet(IP(src="10.0.0.9", dst=f"10.0.1.{host}") / ICMP(type=0))
    assert alerts == []


def test_arp_who_has_for_many_targets_raises_arp_scan():
    d = make_detector()
    alerts = capture(d)
    for host in range(1, 40):
        d.handle_packet(ARP(op=1, psrc="10.0.0.9", pdst=f"10.0.0.{host}"))
    assert "ARP_SCAN" in [a[0] for a in alerts]


def test_arp_replies_are_ignored():
    d = make_detector()
    alerts = capture(d)
    for host in range(1, 40):
        d.handle_packet(ARP(op=2, psrc=f"10.0.0.{host}", pdst="10.0.0.9"))
    assert alerts == []


def test_non_ip_packets_are_ignored():
    d = make_detector()
    alerts = capture(d)
    d.handle_packet(Ether())
    assert alerts == []


def test_light_traffic_does_not_alert():
    d = make_detector()
    alerts = capture(d)
    for port in (80, 443, 22):
        d.handle_packet(IP(src="10.0.0.9", dst="10.0.0.1") / TCP(dport=port, flags="S"))
    assert alerts == []


def test_load_config_without_a_path_returns_defaults():
    cfg = load_config(None)
    assert cfg["tcp_vertical_scan"] == DEFAULTS["tcp_vertical_scan"]
    assert cfg is not DEFAULTS


def test_load_config_merges_sections_and_adds_unknown_keys(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("tcp_vertical_scan:\n  distinct_threshold: 3\nsome_extra_key: 5\n")
    cfg = load_config(str(f))
    assert cfg["tcp_vertical_scan"]["distinct_threshold"] == 3
    assert cfg["tcp_vertical_scan"]["window_seconds"] == DEFAULTS["tcp_vertical_scan"]["window_seconds"]
    assert cfg["some_extra_key"] == 5


def test_load_config_without_pyyaml_exits_cleanly(tmp_path, monkeypatch):
    f = tmp_path / "c.yaml"
    f.write_text("a: 1\n")
    monkeypatch.setattr(recon_detector, "HAVE_YAML", False)
    with pytest.raises(SystemExit):
        load_config(str(f))


def test_load_config_rejects_invalid_utf8(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(SystemExit):
        load_config(str(f))


def test_build_logger_writes_json_lines_to_the_log_file(tmp_path):
    logger = logging.getLogger("recon-detector")
    logger.handlers = []
    path = tmp_path / "alerts.log"
    lg = build_logger(str(path), quiet=True)
    lg.info(json.dumps({"hello": "world"}))
    for h in lg.handlers:
        h.flush()
    assert json.loads(path.read_text().splitlines()[0]) == {"hello": "world"}
    assert len(lg.handlers) == 1  # quiet: file only, no stdout handler
    logger.handlers = []


def test_cleanup_logs_what_it_pruned_and_forgets_old_cooldowns():
    d = make_detector({"stale_after_seconds": 100, "alert_cooldown_seconds": 10})
    lines = []
    d.log.info = lambda msg: lines.append(msg)
    d.tcp_vertical[("1.1.1.1", "2.2.2.2")].add(80, 1_000.0, 300)
    d.last_alert[("1.1.1.1", "TCP_VERTICAL_SCAN")] = 1_000.0
    import time as _time
    real = _time.time
    _time.time = lambda: 5_000.0
    try:
        d.cleanup()
    finally:
        _time.time = real
    assert any("[cleanup]" in line for line in lines)
    assert d.last_alert == {}


def _run_main(monkeypatch, tmp_path, sniff_stub, extra_args=()):
    monkeypatch.setattr(sys, "argv", ["recon_detector.py", "--quiet",
                                      "--log-file", str(tmp_path / "out.log"), *extra_args])
    monkeypatch.setattr(recon_detector, "sniff", sniff_stub)
    logging.getLogger("recon-detector").handlers = []
    try:
        return recon_detector.main()
    finally:
        for h in logging.getLogger("recon-detector").handlers:
            h.flush()
        logging.getLogger("recon-detector").handlers = []


def test_main_runs_a_heartbeat_then_stops_cleanly_on_ctrl_c(monkeypatch, tmp_path):
    calls = []

    def fake_sniff(**kwargs):
        calls.append(kwargs)
        if len(calls) == 2:
            raise KeyboardInterrupt

    _run_main(monkeypatch, tmp_path, fake_sniff)
    text = (tmp_path / "out.log").read_text()
    assert "recon-detector starting" in text
    assert "[HEARTBEAT]" in text
    assert "recon-detector stopped." in text
    assert calls[0]["store"] is False and calls[0]["filter"] == "tcp or udp or icmp or arp"


def test_main_explains_missing_root_privileges(monkeypatch, tmp_path):
    def fake_sniff(**kwargs):
        raise PermissionError

    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, tmp_path, fake_sniff)
    assert "sudo" in str(exc.value)
