"""Mocked unit and integration tests for passive OSINT enrichment engine."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from app.main import app, reset_rate_limiter
from app.schemas.osint import OsintEnrichmentSummary, OsintObservation
from app.schemas.threat import EvidenceItem
from app.services.osint_enrichment import (
    OsintConfig,
    enrich_target_osint,
    lookup_crtsh,
    lookup_dns,
    lookup_rdap,
    lookup_urlhaus,
    reset_osint_cache,
    reset_osint_rate_limiter,
)


def _setup_clean() -> None:
    reset_osint_cache()
    reset_osint_rate_limiter()
    reset_rate_limiter()


def test_rdap_successful_newly_registered_and_aged_domain() -> None:
    _setup_clean()
    recent_iso = (datetime.now(UTC) - timedelta(days=5)).isoformat()
    old_iso = (datetime.now(UTC) - timedelta(days=1200)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/new-phish.xyz"):
            return httpx.Response(
                200,
                json={
                    "events": [
                        {"eventAction": "registration", "eventDate": recent_iso},
                        {"eventAction": "last changed", "eventDate": recent_iso},
                    ],
                    "status": ["client transfer prohibited"],
                    "nameservers": [{"ldhName": "NS1.NEW-PHISH.XYZ"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar LLC"]]],
                        }
                    ],
                },
            )
        return httpx.Response(
            200,
            json={
                "events": [{"eventAction": "registration", "eventDate": old_iso}],
                "status": ["active"],
                "nameservers": [{"ldhName": "ns1.aged.org"}],
            },
        )

    async def _run() -> tuple[OsintObservation, OsintObservation]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            obs_new = await lookup_rdap("new-phish.xyz", client=client)
            obs_old = await lookup_rdap("aged.org", client=client)
            return obs_new, obs_old

    obs_new, obs_old = asyncio.run(_run())
    assert obs_new.provider == "rdap"
    assert obs_new.status == "matched"
    assert obs_new.value["registrar"] == "Example Registrar LLC"
    assert obs_new.value["nameservers"] == ["ns1.new-phish.xyz"]
    assert obs_new.value["newly_registered"] is True
    assert any("never automatic proof" in lim for lim in obs_new.limitations)

    assert obs_old.status == "no_match"
    assert obs_old.value["newly_registered"] is False


def test_dns_intelligence_collects_all_record_types() -> None:
    _setup_clean()

    def handler(request: httpx.Request) -> httpx.Response:
        rtype = request.url.params.get("type")
        mapping = {
            "A": [{"data": "93.184.216.34"}],
            "AAAA": [{"data": "2606:2800:220:1:248:1893:25c8:1946"}],
            "MX": [{"data": "10 mail.example.org."}],
            "NS": [{"data": "ns1.example.org."}],
            "TXT": [{"data": '"v=spf1 -all"'}],
        }
        return httpx.Response(200, json={"Status": 0, "Answer": mapping.get(rtype or "", [])})

    async def _run() -> OsintObservation:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await lookup_dns("example.org", client=client)

    obs = asyncio.run(_run())
    assert obs.provider == "dns"
    assert obs.status == "matched"
    assert obs.value["A"] == ["93.184.216.34"]
    assert obs.value["AAAA"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert obs.value["MX"] == ["10 mail.example.org."]
    assert obs.value["NS"] == ["ns1.example.org."]
    assert obs.value["TXT"] == ['"v=spf1 -all"']


def test_crtsh_shared_cert_limitation_and_no_match() -> None:
    _setup_clean()

    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q")
        if q == "shared-cdn.example":
            return httpx.Response(
                200,
                json=[
                    {
                        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                        "name_value": "shared-cdn.example\nother-tenant.example",
                        "not_before": "2026-10-01T00:00:00",
                    }
                ],
            )
        return httpx.Response(200, json=[])

    async def _run() -> tuple[OsintObservation, OsintObservation]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            obs_hit = await lookup_crtsh("shared-cdn.example", client=client)
            obs_empty = await lookup_crtsh("none.example", client=client)
            return obs_hit, obs_empty

    obs_hit, obs_empty = asyncio.run(_run())
    assert obs_hit.status == "matched"
    assert "other-tenant.example" in obs_hit.value["related_domains"]
    assert any("do not prove common ownership" in lim for lim in obs_hit.limitations)
    assert obs_empty.status == "no_match"


def test_urlhaus_known_malicious_and_no_match() -> None:
    _setup_clean()

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        if "evil-drop" in body:
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "threat": "malware_download",
                    "url_status": "online",
                    "tags": ["phishing"],
                    "date_added": "2026-11-01 12:00:00 UTC",
                },
            )
        return httpx.Response(200, json={"query_status": "no_results"})

    async def _run() -> tuple[OsintObservation, OsintObservation]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            hit = await lookup_urlhaus("http://evil-drop.xyz/payload", client=client)
            miss = await lookup_urlhaus("https://clean.example/home", client=client)
            return hit, miss

    hit, miss = asyncio.run(_run())
    assert hit.status == "matched"
    assert hit.value["threat"] == "malware_download"
    assert miss.status == "no_match"


def test_timeout_unavailable_and_multiple_provider_failure() -> None:
    _setup_clean()

    def failing_handler(request: httpx.Request) -> httpx.Response:
        if "rdap" in str(request.url):
            raise httpx.ReadTimeout("rdap timed out", request=request)
        if "dns.google" in str(request.url):
            return httpx.Response(503, text="Service Unavailable")
        if "crt.sh" in str(request.url):
            raise httpx.ConnectError("crtsh unreachable", request=request)
        return httpx.Response(502, text="Bad Gateway")

    cfg = OsintConfig(
        enabled=True,
        rdap_enabled=True,
        dns_enabled=True,
        crtsh_enabled=True,
        urlhaus_enabled=True,
        virustotal_enabled=True,
        openphish_enabled=False,
    )

    async def _run() -> OsintEnrichmentSummary:
        async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as client:
            return await enrich_target_osint(
                "https://unresponsive-target.xyz/login",
                config=cfg,
                client=client,
            )

    summary = asyncio.run(_run())
    statuses = {obs.provider: obs.status for obs in summary.observations}
    assert statuses["rdap"] == "unavailable"
    assert statuses["dns"] == "error"
    assert statuses["crtsh"] == "error"
    assert statuses["urlhaus"] == "unavailable"
    assert statuses["virustotal"] == "unavailable"
    assert summary.evidence == []
    assert len(summary.limitations) >= 4


def test_cache_behavior_and_rate_limiting() -> None:
    _setup_clean()
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200, json={"query_status": "no_results"})

    cfg = OsintConfig(
        enabled=True,
        rdap_enabled=False,
        dns_enabled=False,
        crtsh_enabled=False,
        urlhaus_enabled=True,
        virustotal_enabled=False,
        openphish_enabled=False,
        cache_ttl_seconds=300,
        rate_limit_per_minute=1,
    )

    async def _run() -> tuple[OsintEnrichmentSummary, OsintEnrichmentSummary, OsintEnrichmentSummary]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            first = await enrich_target_osint("https://cache-a.example/1", config=cfg, client=client)
            second = await enrich_target_osint("https://cache-a.example/1", config=cfg, client=client)
            third_rate_limited = await enrich_target_osint(
                "https://cache-b.example/2", config=cfg, client=client
            )
            return first, second, third_rate_limited

    first, second, third = asyncio.run(_run())
    assert call_count == 1
    assert first.cache_hits == 0
    assert second.cache_hits == 1
    assert third.observations[0].status == "unavailable"
    assert any("rate limit" in lim.lower() for lim in third.limitations)


def test_investigate_attaches_osint_attack_graph_only_when_evidenced() -> None:
    _setup_clean()
    client = TestClient(app)

    mock_summary = OsintEnrichmentSummary(
        url="https://fake-paypal-login.xyz/auth",
        domain="fake-paypal-login.xyz",
        observations=[
            OsintObservation(
                provider="urlhaus",
                indicator="https://fake-paypal-login.xyz/auth",
                value={"threat": "phishing"},
                source="osint_urlhaus",
                observation_timestamp=datetime.now(UTC).isoformat(),
                status="matched",
                confidence=0.92,
                limitations=[],
            )
        ],
        evidence=[
            EvidenceItem(
                id="ev_osint_urlhaus_1",
                source="osint",
                category="urlhaus_threat_match",
                detail="URLhaus passive feed matched URL (threat: phishing).",
                weight=0.72,
                indicator_only=True,
            )
        ],
        limitations=[],
        enabled_providers=["urlhaus"],
        overall_reputation_status="available",
    )

    with patch(
        "app.api.routes.enrich_target_osint",
        new=AsyncMock(return_value=mock_summary),
    ):
        resp = client.post(
            "/api/investigate",
            json={"url": "https://fake-paypal-login.xyz/auth"},
        )
    assert resp.status_code == 200
    body = resp.json()
    node_ids = {n["id"] for n in body["attack_graph"]["nodes"]}
    assert "node_osint_intelligence" in node_ids
    assert any(
        e["target"] == "node_osint_intelligence" and "ev_osint_urlhaus_1" in e["evidence_ids"]
        for e in body["attack_graph"]["edges"]
    )
