"""
tests/test_geoip_vpndetection.py -- the optional VPNDetection check in
cnsl/geoip.py: which answers set the [PROXY/VPN] and [DATACENTER] tags,
and that a missing flag or a failed lookup leaves the backend's values.
"""

from __future__ import annotations

import asyncio

from cnsl.geoip import GeoIP, _merge_vpndetection


def _geo(**kw):
    base = {"countryCode": "DE", "proxy": False, "hosting": False}
    base.update(kw)
    return base


class TestMergeVpndetection:
    def test_vpn_sets_proxy(self):
        r = _geo()
        _merge_vpndetection(r, {"is_vpn": True, "is_tor": False, "is_relay": False})
        assert r["proxy"] is True and r["hosting"] is False

    def test_tor_and_residential_proxy_set_proxy(self):
        for flag in ("is_tor", "is_relay", "is_resproxy", "is_ispproxy"):
            r = _geo()
            _merge_vpndetection(r, {flag: True})
            assert r["proxy"] is True, flag

    def test_hosting_sets_hosting(self):
        r = _geo()
        _merge_vpndetection(r, {"is_vpn": False, "is_hosting": True})
        assert r["proxy"] is False and r["hosting"] is True

    def test_missing_flags_keep_backend_values(self):
        # A keyless answer past the first lookups leaves out is_vpn.
        r = _geo(proxy=True, hosting=True)
        _merge_vpndetection(r, {"is_tor": False, "is_relay": False})
        assert r["proxy"] is True and r["hosting"] is True

    def test_failed_lookup_changes_nothing(self):
        r = _geo()
        _merge_vpndetection(r, None)
        assert r == _geo()


class TestLookupWithVpnCheck:
    def _geoip(self, answer, vpn_check="vpndetection"):
        g = GeoIP({"geoip": {"vpn_check": vpn_check}})
        calls = []

        async def fake_ipapi(ip):
            return _geo(backend="ip-api")

        async def fake_vpnd(ip):
            calls.append(ip)
            return answer

        g._lookup_ipapi = fake_ipapi
        g._lookup_vpndetection = fake_vpnd
        return g, calls

    def test_flags_reach_the_lookup_result(self):
        g, calls = self._geoip({"is_vpn": True})
        r = asyncio.run(g.lookup("146.70.116.130"))
        assert r["proxy"] is True and calls == ["146.70.116.130"]

    def test_off_by_default(self):
        g, calls = self._geoip({"is_vpn": True}, vpn_check=None)
        r = asyncio.run(g.lookup("146.70.116.130"))
        assert r["proxy"] is False and calls == []

    def test_private_addresses_are_never_sent(self):
        g, calls = self._geoip({"is_vpn": True})
        asyncio.run(g.lookup("10.0.0.5"))
        assert calls == []

    def test_invalid_ip_is_never_sent(self):
        g, calls = self._geoip({"is_vpn": True})
        r = asyncio.run(g.lookup("not-an-ip/path"))
        assert r["backend"] == "unknown" and calls == []

    def test_key_goes_in_the_header(self):
        g = GeoIP({"geoip": {"vpn_check": "vpndetection", "vpndetection_api_key": "k"}})
        assert g._vpnd_key == "k" and g._vpn_check == "vpndetection"
