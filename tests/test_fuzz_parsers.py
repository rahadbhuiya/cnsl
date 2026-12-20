"""Property and fuzz tests for cnsl external-input parsers."""

from __future__ import annotations

import random

from cnsl.geoip import _is_private, _is_valid_ip, _merge_vpndetection
from cnsl.jepa_telemetry import JEPATelemetryClient
from cnsl.syslog_receiver import parse_syslog_message
from cnsl.wazuh import parse_wazuh_alert
from cnsl.zeek_parser import (
    parse_zeek_conn,
    parse_zeek_dns,
    parse_zeek_http,
    parse_zeek_notice,
    parse_zeek_ssh,
    parse_zeek_weird,
)


def _rand_str(rng: random.Random, max_len: int = 160) -> str:
    n = rng.randint(0, max_len)
    return bytes(rng.randint(0, 255) for _ in range(n)).decode("utf-8", errors="replace")


def test_fuzz_syslog_and_wazuh_parsers():
    rng = random.Random(2026)
    for _ in range(250):
        s = _rand_str(rng)
        res = parse_syslog_message(s)
        assert isinstance(res, dict)
        w = parse_wazuh_alert(s)
        assert w is None or hasattr(w, "src_ip")


def test_fuzz_zeek_parsers():
    rng = random.Random(99)
    parsers = (
        parse_zeek_conn,
        parse_zeek_ssh,
        parse_zeek_http,
        parse_zeek_dns,
        parse_zeek_notice,
        parse_zeek_weird,
    )
    keys = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "msg", "query"]
    for _ in range(150):
        row = {k: _rand_str(rng, 40) for k in keys if rng.random() < 0.7}
        for fn in parsers:
            out = fn(row)
            assert out is None or hasattr(out, "kind")


def test_fuzz_geoip_and_jepa_inputs():
    rng = random.Random(77)
    for _ in range(200):
        ip = _rand_str(rng, 64)
        assert isinstance(_is_valid_ip(ip), bool)
        assert isinstance(_is_private(ip), bool)
        r = {"countryCode": "US", "proxy": False, "hosting": False}
        _merge_vpndetection(r, None if rng.random() < 0.3 else {_rand_str(rng, 16): rng.choice([True, False, None, "bad"])})
        assert isinstance(r["proxy"], bool) and isinstance(r["hosting"], bool)

    client = JEPATelemetryClient({"jepa": {"enabled": True, "seq_len": 4}})
    client.push_tick([0.1, 0.2, 0.3, 0.4, 0.5, 0.6])
    assert client.status()["buffered_ticks"] == 1
