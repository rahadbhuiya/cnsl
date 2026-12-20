"""
cnsl/geoip.py -- GeoIP enrichment (offline MaxMind + online fallback).

Priority:
  1. MaxMind GeoLite2-City.mmdb  (offline, fast, accurate)
  2. Online provider             (ip-api.com default, or ip2location.io via "provider": "ip2location")

MaxMind setup (free):
  1. Register at https://www.maxmind.com/en/geolite2/signup
  2. Download GeoLite2-City.mmdb
  3. Set in config: "geoip": { "mmdb_path": "/etc/cnsl/GeoLite2-City.mmdb" }

Optional VPN/proxy check, beside either backend (MaxMind answers no proxy flag):
  "geoip": { "vpn_check": "vpndetection", "vpndetection_api_key": "" }
  A free key from https://vpndetection.io keeps the VPN flag answered on every lookup.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any, Dict, Optional

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("169.254.0.0/16"),
]

_API_URL          = "https://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,as,proxy,hosting"
_IP2LOCATION_URL  = "https://api.ip2location.io/"
_CACHE_TTL   = 3600 * 6   # 6h -- geo data rarely changes; keeps repeat lookups off the free API
_REQUEST_GAP = 1.4        # ip-api.com's free tier is ~45 req/min; 1.4s spacing stays under that

_VPND_URL = "https://api.vpndetection.io/{ip}"
# Any of these marks the address [PROXY/VPN]; is_hosting marks it [DATACENTER].
_VPND_PROXY_FLAGS = (
    "is_vpn", "is_tor", "is_relay", "is_resproxy", "is_dcproxy",
    "is_mobproxy", "is_pubproxy", "is_ispproxy",
)


def _is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip.split("%")[0])
        return True
    except ValueError:
        return False


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
        return any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return False


def _flag(code: str) -> str:
    if len(code) != 2:
        return "[??]"
    return f"[{code.upper()}]"


class GeoIP:
    def __init__(self, cfg: Dict[str, Any] = None):
        cfg = cfg or {}
        geo_cfg = cfg.get("geoip", {})
        self._mmdb_path: Optional[str] = geo_cfg.get("mmdb_path")
        self._reader    = None
        self._cache: Dict[str, Dict] = {}
        self._lock      = asyncio.Lock()
        self._last_req  = 0.0
        self._provider  = str(geo_cfg.get("provider") or "ip-api").strip().lower()
        self._ip2l_key  = str(geo_cfg.get("ip2location_api_key") or "").strip()
        self._vpn_check = str(geo_cfg.get("vpn_check") or "").strip().lower()
        self._vpnd_key  = str(geo_cfg.get("vpndetection_api_key") or "").strip()

        if self._mmdb_path:
            self._reader = self._load_mmdb(self._mmdb_path)

    def _load_mmdb(self, path: str):
        try:
            import geoip2.database
            return geoip2.database.Reader(path)
        except ImportError:
            print("[CNSL] geoip2 not installed. Run: pip install geoip2")
            return None
        except Exception as e:
            print(f"[CNSL] Could not load MaxMind DB at {path}: {e}")
            return None

    @property
    def backend(self) -> str:
        if self._reader:
            return "maxmind"
        if self._provider == "ip2location":
            return "ip2location"
        return "ip-api"

    async def lookup(self, ip: str) -> Dict[str, Any]:
        if not _is_valid_ip(ip):
            return self._unknown()
        if _is_private(ip):
            # RFC1918/loopback/link-local -- never worth a DB lookup or an
            # outbound API call, and would just report "Unknown" anyway.
            return {
                "country": "Local/Private", "countryCode": "LO",
                "city": "", "isp": "Local network",
                "flag": "[LOCAL]", "proxy": False, "hosting": False,
                "backend": "local",
            }

        async with self._lock:  # cache is shared across concurrent event handlers
            cached = self._cache.get(ip)
            if cached and (time.time() - cached.get("_ts", 0)) < _CACHE_TTL:
                return cached

        # MaxMind is a local file read (no rate limit); online providers run async.
        if self._reader:
            result = self._lookup_maxmind(ip)
        elif self._provider == "ip2location":
            result = await self._lookup_ip2location(ip)
        else:
            result = await self._lookup_ipapi(ip)
        if self._vpn_check == "vpndetection":
            _merge_vpndetection(result, await self._lookup_vpndetection(ip))
        result["_ts"] = time.time()

        async with self._lock:
            self._cache[ip] = result

        return result

    def _lookup_maxmind(self, ip: str) -> Dict[str, Any]:
        try:
            resp = self._reader.city(ip)
            code = resp.country.iso_code or "??"
            return {
                "country":     resp.country.name or "Unknown",
                "countryCode": code,
                "city":        resp.city.name or "",
                "isp":         "",
                "org":         resp.traits.organization or "",
                "as":          str(resp.traits.autonomous_system_number or ""),
                "proxy":       False,
                "hosting":     False,
                "flag":        _flag(code),
                "backend":     "maxmind",
            }
        except Exception:
            return self._unknown()

    async def _lookup_ipapi(self, ip: str) -> Dict[str, Any]:
        wait = _REQUEST_GAP - (time.time() - self._last_req)
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_req = time.time()
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    _API_URL.format(ip=ip),
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as r:
                    data = await r.json(content_type=None)
            if data.get("status") == "success":
                code = data.get("countryCode", "??")
                return {
                    "country":     data.get("country", "Unknown"),
                    "countryCode": code,
                    "city":        data.get("city", ""),
                    "isp":         data.get("isp", ""),
                    "org":         data.get("org", ""),
                    "as":          data.get("as", ""),
                    "proxy":       bool(data.get("proxy")),
                    "hosting":     bool(data.get("hosting")),
                    "flag":        _flag(code),
                    "backend":     "ip-api",
                }
        except Exception:
            pass
        return self._unknown()

    async def _lookup_ip2location(self, ip: str) -> Dict[str, Any]:
        params = {"ip": ip}
        if self._ip2l_key:
            params["key"] = self._ip2l_key
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    _IP2LOCATION_URL,
                    params=params,
                    headers={"Accept": "application/json", "User-Agent": "cnsl"},
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as r:
                    if r.status != 200:
                        return self._unknown()
                    data = await r.json(content_type=None)
            return _parse_ip2location(data)
        except Exception:
            return self._unknown()

    async def _lookup_vpndetection(self, ip: str) -> Optional[Dict[str, Any]]:
        headers = {"Accept": "application/json", "User-Agent": "cnsl"}
        if self._vpnd_key:
            headers["Authorization"] = f"Bearer {self._vpnd_key}"
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    _VPND_URL.format(ip=ip),
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as r:
                    if r.status != 200:
                        return None
                    data = await r.json(content_type=None)
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    def _unknown(self) -> Dict[str, Any]:
        return {
            "country": "Unknown", "countryCode": "??", "city": "",
            "isp": "", "org": "", "as": "", "proxy": False,
            "hosting": False, "flag": "[??]", "backend": "unknown",
        }

    def get_cached(self, ip: str) -> Optional[Dict]:
        return self._cache.get(ip)

    def cache_size(self) -> int:
        return len(self._cache)

    def close(self) -> None:
        if self._reader:
            try:
                self._reader.close()
            except Exception:
                pass


def _merge_vpndetection(result: Dict[str, Any], data: Optional[Dict[str, Any]]) -> None:
    """Set proxy/hosting from a VPNDetection answer. A flag the answer leaves
    out (the VPN flag without a key past the first lookups, hosting without
    a paid key) is unknown, so it keeps what the geo backend said."""
    if not data:
        return
    if any(data.get(f) is True for f in _VPND_PROXY_FLAGS):
        result["proxy"] = True
    if data.get("is_hosting") is True:
        result["hosting"] = True


def _parse_ip2location(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict) or data.get("error"):
        return {
            "country": "Unknown", "countryCode": "??", "city": "",
            "isp": "", "org": "", "as": "", "proxy": False,
            "hosting": False, "flag": "[??]", "backend": "unknown",
        }
    code = str(data.get("country_code") or "").strip().upper()
    country = str(data.get("country_name") or "").strip()
    if not code or code == "-":
        code = "??"
    if not country or country == "-":
        country = "Unknown"
    if code == "??" and country == "Unknown":
        return {
            "country": "Unknown", "countryCode": "??", "city": "",
            "isp": "", "org": "", "as": "", "proxy": False,
            "hosting": False, "flag": "[??]", "backend": "unknown",
        }
    city = str(data.get("city_name") or "").strip()
    if city == "-":
        city = ""
    asn = str(data.get("asn") or "").strip()
    as_name = str(data.get("as") or "").strip()
    if asn == "-":
        asn = ""
    if as_name == "-":
        as_name = ""
    as_full = f"AS{asn} {as_name}".strip() if asn else as_name
    return {
        "country":     country,
        "countryCode": code,
        "city":        city,
        "isp":         "",
        "org":         as_name,
        "as":          as_full,
        "proxy":       bool(data.get("is_proxy")),
        "hosting":     False,
        "flag":        _flag(code),
        "backend":     "ip2location",
    }
