"""Tests for cnsl.jepa_telemetry integration."""

from __future__ import annotations

import asyncio

import pytest
from aiohttp import web

from cnsl.config import DEFAULT_CONFIG
from cnsl.jepa_telemetry import JEPATelemetryClient, sample_host_tick


def test_default_config_has_jepa_disabled():
    assert "jepa" in DEFAULT_CONFIG
    assert DEFAULT_CONFIG["jepa"]["enabled"] is False


def test_sample_host_tick_and_window_buffering():
    tick = sample_host_tick(event_rate=0.2, error_rate=0.01)
    assert len(tick) == 6
    assert all(0.0 <= v <= 1.0 for v in tick)

    client = JEPATelemetryClient({"jepa": {"enabled": True, "seq_len": 4}})
    assert not client.window_ready()
    for _ in range(4):
        client.push_tick(tick)
    assert client.window_ready()

    with pytest.raises(ValueError):
        client.push_tick([0.1, 0.2])


def test_jepa_client_scores_against_http_endpoint():
    async def _run():
        received = []

        async def handle_score(req: web.Request) -> web.Response:
            body = await req.json()
            received.append(body)
            return web.json_response(
                {"score": 0.25, "threshold": 0.05, "anomaly": True, "latency_us": 1150.0}
            )

        app = web.Application()
        app.router.add_post("/score", handle_score)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]

        try:
            client = JEPATelemetryClient(
                {"jepa": {"enabled": True, "endpoint": f"http://127.0.0.1:{port}/score", "seq_len": 4}}
            )
            for _ in range(4):
                client.push_tick(sample_host_tick())
            res = await client.score_window()
            assert res is not None
            assert res["anomaly"] is True
            assert len(received) == 1
            assert len(received[0]["window"]) == 4
            assert len(received[0]["window"][0]) == 6
        finally:
            await runner.cleanup()

    asyncio.run(_run())
