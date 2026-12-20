"""
cnsl/jepa_telemetry.py -- Optional JEPA telemetry anomaly client.

Maintains a rolling 128-tick multivariate telemetry window (cpu_util, mem_util,
disk_iops, net_rx_mbps, p99_latency_ms, error_rate) and queries a running
jepa-telemetry C11 daemon (`POST /score`) when enabled.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Coroutine, Deque, Dict, List, Optional


def sample_host_tick(event_rate: float = 0.0, error_rate: float = 0.0) -> List[float]:
    """Sample normalized [0..1] host metrics without hard external dependencies."""
    cpu_util = 0.15
    mem_util = 0.40
    if os.name == "posix" and Path("/proc/meminfo").exists():
        try:
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
            total_kb, avail_kb = 1.0, 0.5
            for line in meminfo.splitlines():
                if line.startswith("MemTotal:"):
                    total_kb = float(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = float(line.split()[1])
            mem_util = max(0.0, min(1.0, 1.0 - avail_kb / max(total_kb, 1.0)))
            cpu_util = max(0.0, min(1.0, os.getloadavg()[0] / max(os.cpu_count() or 1, 1)))
        except Exception:
            pass
    elif os.name == "nt":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            ms = MEMORYSTATUSEX()
            ms.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
            mem_util = ms.dwMemoryLoad / 100.0
        except Exception:
            pass

    net_rx = max(0.0, min(1.0, event_rate))
    err = max(0.0, min(1.0, error_rate))
    p99_lat = max(0.0, min(1.0, 0.05 + 0.25 * (cpu_util ** 2)))
    return [
        round(cpu_util, 4),
        round(mem_util, 4),
        0.10,
        round(net_rx, 4),
        round(p99_lat, 4),
        round(err, 4),
    ]


class JEPATelemetryClient:
    """Rolling-window client for the jepa-telemetry C11 daemon."""

    def __init__(self, cfg: Dict[str, Any], logger: Any = None) -> None:
        jcfg = (cfg or {}).get("jepa", {})
        self.enabled: bool = bool(jcfg.get("enabled", False))
        self.endpoint: str = str(jcfg.get("endpoint") or "http://127.0.0.1:8080/score").strip()
        self.seq_len: int = int(jcfg.get("seq_len", 128))
        self.interval_sec: float = float(jcfg.get("interval_sec", 2.0))
        self.timeout_sec: float = float(jcfg.get("timeout_sec", 2.0))
        self.logger = logger
        self._window: Deque[List[float]] = deque(maxlen=self.seq_len)
        self._last_result: Optional[Dict[str, Any]] = None
        self.on_anomaly: Optional[Callable[[Dict[str, Any]], Coroutine[Any, Any, None]]] = None
        self._stop = False

    def push_tick(self, tick: List[float]) -> None:
        if len(tick) != 6:
            raise ValueError(f"Expected 6 telemetry channels, got {len(tick)}")
        self._window.append([float(v) for v in tick])

    def window_ready(self) -> bool:
        return len(self._window) == self.seq_len

    async def score_window(self) -> Optional[Dict[str, Any]]:
        if not self.enabled or not self.window_ready():
            return None
        try:
            import aiohttp

            payload = {"window": list(self._window)}
            timeout = aiohttp.ClientTimeout(total=self.timeout_sec)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(self.endpoint, json=payload) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
            if isinstance(data, dict):
                data["ts"] = time.time()
                self._last_result = data
                return data
        except Exception:
            return None
        return None

    async def run_loop(self) -> None:
        while not self._stop and self.enabled:
            self.push_tick(sample_host_tick())
            res = await self.score_window()
            if res and res.get("anomaly") and self.on_anomaly:
                await self.on_anomaly(res)
            await asyncio.sleep(max(self.interval_sec, 0.1))

    def stop(self) -> None:
        self._stop = True

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "endpoint": self.endpoint,
            "buffered_ticks": len(self._window),
            "seq_len": self.seq_len,
            "last_result": self._last_result,
        }
