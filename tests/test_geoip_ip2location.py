"""
tests/test_geoip_ip2location.py -- the optional IP2Location.io online GeoIP
provider in cnsl/geoip.py.
"""

from __future__ import annotations

import asyncio

from cnsl.geoip import GeoIP, _parse_ip2location


SAMPLE_RESPONSE = {
    "ip": "8.8.8.8",
    "country_code": "US",
    "country_name": "United States of America",
    "region_name": "California",
    "city_name": "Mountain View",
    "latitude": 37.38605,
    "longitude": -122.08385,
    "zip_code": "94043",
    "time_zone": "-08:00",
    "asn": "15169",
    "as": "Google LLC",
    "is_proxy": False,
}


class TestParseIp2Location:
    def test_maps_standard_response(self):
        r = _parse_ip2location(SAMPLE_RESPONSE)
        assert r["country"] == "United States of America"
        assert r["countryCode"] == "US"
        assert r["city"] == "Mountain View"
        assert r["org"] == "Google LLC"
        assert r["as"] == "AS15169 Google LLC"
        assert r["proxy"] is False
        assert r["hosting"] is False
        assert r["flag"] == "[US]"
        assert r["backend"] == "ip2location"

    def test_maps_proxy_flag(self):
        data = dict(SAMPLE_RESPONSE, is_proxy=True)
        r = _parse_ip2location(data)
        assert r["proxy"] is True

    def test_handles_dash_placeholders(self):
        data = {
            "country_code": "SG",
            "country_name": "Singapore",
            "city_name": "-",
            "asn": "-",
            "as": "-",
            "is_proxy": False,
        }
        r = _parse_ip2location(data)
        assert r["countryCode"] == "SG"
        assert r["city"] == ""
        assert r["org"] == ""
        assert r["as"] == ""

    def test_error_payload_returns_unknown(self):
        r = _parse_ip2location({"error": {"error_code": 10000, "error_message": "Invalid API key."}})
        assert r["backend"] == "unknown"
        assert r["countryCode"] == "??"


class TestGeoIPIp2LocationBackend:
    def test_backend_property(self):
        g = GeoIP({"geoip": {"provider": "ip2location", "ip2location_api_key": "k"}})
        assert g.backend == "ip2location"
        assert g._ip2l_key == "k"

    def test_lookup_dispatches_to_ip2location(self):
        g = GeoIP({"geoip": {"provider": "ip2location"}})
        calls = []

        async def fake_ip2l(ip):
            calls.append(ip)
            return _parse_ip2location(SAMPLE_RESPONSE)

        g._lookup_ip2location = fake_ip2l
        r = asyncio.run(g.lookup("8.8.8.8"))
        assert calls == ["8.8.8.8"]
        assert r["backend"] == "ip2location"
        assert r["countryCode"] == "US"

    def test_private_and_invalid_ips_skip_lookup(self):
        g = GeoIP({"geoip": {"provider": "ip2location"}})
        calls = []

        async def fake_ip2l(ip):
            calls.append(ip)
            return _parse_ip2location(SAMPLE_RESPONSE)

        g._lookup_ip2location = fake_ip2l
        assert asyncio.run(g.lookup("192.168.1.1"))["backend"] == "local"
        assert asyncio.run(g.lookup("not-an-ip"))["backend"] == "unknown"
        assert calls == []
