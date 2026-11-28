import socket
import urllib.request

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.url_analyzer import (
    UrlAnalyzerConfig,
    analyze_url,
    calculate_shannon_entropy,
    load_url_analyzer_config,
)

client = TestClient(app)


def test_analyze_valid_https_url():
    response = client.post(
        "/api/analyze/url",
        json={"url": "https://Login.Portal.Example.co.uk:443/auth?next=home"},
    )

    assert response.status_code == 200
    body = response.json()

    assert body["scan_id"].startswith("scan_")
    assert body["scan_type"] == "url"
    assert body["normalized_url"] == "https://login.portal.example.co.uk/auth?next=home"
    assert body["hostname"] == "login.portal.example.co.uk"
    assert body["risk_score"] is not None
    assert body["risk_level"] in {"low", "medium", "high", "critical"}
    assert body["classification"] in {"safe", "suspicious", "malicious"}
    assert body["confidence_score"] is not None

    features = body["features"]
    assert features["scheme"] == "https"
    assert features["explicit_scheme"] is True
    assert features["port"] is None
    assert features["registered_domain"] == "example.co.uk"
    assert features["domain_label"] == "example"
    assert features["tld"] == "uk"
    assert features["effective_tld"] == "co.uk"
    assert features["subdomains"] == ["login", "portal"]
    assert features["subdomain_count"] == 2
    assert features["is_ip"] is False
    assert features["is_idn"] is False
    assert features["has_punycode"] is False
    assert features["has_suspicious_tld"] is False
    assert isinstance(body["recommendations"], list) and len(body["recommendations"]) > 0
    assert isinstance(body["limitations"], list) and len(body["limitations"]) > 0


def test_analyze_url_without_explicit_scheme():
    response = client.post("/api/analyze/url", json={"url": "example.com/login"})

    assert response.status_code == 200
    body = response.json()
    assert body["normalized_url"] == "https://example.com/login"
    assert body["hostname"] == "example.com"
    assert body["features"]["scheme"] == "https"
    assert body["features"]["explicit_scheme"] is False
    assert body["risk_score"] is not None
    assert body["classification"] in {"safe", "suspicious", "malicious"}


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "mailto:user@example.com",
        "http:example.com",
        "//example.com/path",
    ],
)
def test_reject_invalid_scheme(bad_url: str):
    response = client.post("/api/analyze/url", json={"url": bad_url})

    assert response.status_code == 422
    assert "detail" in response.json()


@pytest.mark.parametrize("empty_url", ["", "   ", "\t\n"])
def test_reject_empty_url(empty_url: str):
    response = client.post("/api/analyze/url", json={"url": empty_url})

    assert response.status_code == 422
    assert "detail" in response.json()


@pytest.mark.parametrize(
    "malformed_url",
    [
        "https://",
        "https:///login",
        "https://bad..example.com",
        "https://.example.com",
        "https://-bad.example.com",
        "https://bad-.example.com",
        "https://invalid_host.example.com",
        "https://192.168.1.999/login",
        "https://example.com:99999",
        "https://example.com:/login",
        "https://singlelabel",
        "not-a-valid-url",
        "https://bad host.com",
    ],
)
def test_reject_malformed_hostname(malformed_url: str):
    response = client.post("/api/analyze/url", json={"url": malformed_url})

    assert response.status_code == 422
    assert "detail" in response.json()


def test_ip_host_detection_ipv4_and_ipv6():
    ipv4_resp = client.post(
        "/api/analyze/url", json={"url": "http://192.168.1.10:8080/admin"}
    )
    assert ipv4_resp.status_code == 200
    ipv4_body = ipv4_resp.json()
    assert ipv4_body["hostname"] == "192.168.1.10"
    assert ipv4_body["features"]["is_ip"] is True
    assert ipv4_body["features"]["ip_version"] == 4
    assert ipv4_body["features"]["port"] == 8080
    assert ipv4_body["risk_score"] is not None and ipv4_body["risk_score"] >= 30
    assert ipv4_body["classification"] in {"suspicious", "malicious"}
    assert any(item["type"] == "ip_hostname" for item in ipv4_body["evidence"])

    ipv6_resp = client.post(
        "/api/analyze/url", json={"url": "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/panel"}
    )
    assert ipv6_resp.status_code == 200
    ipv6_body = ipv6_resp.json()
    assert ipv6_body["hostname"] == "2001:db8::1"
    assert ipv6_body["normalized_url"] == "https://[2001:db8::1]/panel"
    assert ipv6_body["features"]["is_ip"] is True
    assert ipv6_body["features"]["ip_version"] == 6
    assert any(item["type"] == "ip_hostname" for item in ipv6_body["evidence"])


@pytest.mark.parametrize(
    "zone_url",
    [
        "https://[fe80::1%25eth0]/",
        "https://[fe80::1%eth0]/",
    ],
)
def test_reject_ipv6_zone_identifier(zone_url: str):
    response = client.post("/api/analyze/url", json={"url": zone_url})

    assert response.status_code == 422
    assert "detail" in response.json()


def test_punycode_and_idn_detection():
    puny_resp = client.post(
        "/api/analyze/url", json={"url": "https://xn--80ak6aa92e.com/login"}
    )
    assert puny_resp.status_code == 200
    puny_body = puny_resp.json()
    assert puny_body["hostname"] == "xn--80ak6aa92e.com"
    assert puny_body["features"]["is_idn"] is True
    assert puny_body["features"]["has_punycode"] is True
    assert puny_body["features"]["unicode_hostname"] == "аррӏе.com"
    assert any(item["type"] == "idn_punycode" for item in puny_body["evidence"])

    idn_resp = client.post(
        "/api/analyze/url", json={"url": "https://аррӏе.com/login"}
    )
    assert idn_resp.status_code == 200
    idn_body = idn_resp.json()
    assert idn_body["hostname"] == "xn--80ak6aa92e.com"
    assert idn_body["features"]["is_idn"] is True
    assert idn_body["features"]["has_punycode"] is True
    assert any(item["type"] == "idn_punycode" for item in idn_body["evidence"])

    bad_puny = client.post("/api/analyze/url", json={"url": "https://xn--.com"})
    assert bad_puny.status_code == 422


def test_suspicious_tld_indicator_and_configurability(monkeypatch: pytest.MonkeyPatch):
    response = client.post(
        "/api/analyze/url", json={"url": "https://verify-account.xyz/login"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["features"]["tld"] == "xyz"
    assert body["features"]["has_suspicious_tld"] is True
    assert body["risk_score"] is not None
    assert body["classification"] in {"suspicious", "malicious", "safe"}
    assert any(item["type"] == "suspicious_tld" for item in body["evidence"])

    custom_result = analyze_url(
        "https://portal.customtld/login",
        config=UrlAnalyzerConfig(suspicious_tlds=frozenset({"customtld"})),
    )
    assert custom_result.features.has_suspicious_tld is True
    assert any(item.type == "suspicious_tld" for item in custom_result.evidence)

    monkeypatch.setenv("PHISHGUARD_SUSPICIOUS_TLDS", "example, testtld")
    env_config = load_url_analyzer_config()
    assert env_config.suspicious_tlds == frozenset({"example", "testtld"})
    env_result = analyze_url("https://sub.example/", config=env_config)
    assert env_result.features.has_suspicious_tld is True


def test_shannon_entropy_calculation_and_signal():
    assert calculate_shannon_entropy("") == 0.0
    assert calculate_shannon_entropy("aaaa") == 0.0
    assert calculate_shannon_entropy("ab") == pytest.approx(1.0, abs=1e-4)

    response = client.post(
        "/api/analyze/url",
        json={"url": "https://x9k4m2p7q8z1v6b3n5w0.com/a1B2c3D4e5F6g7H8i9J0"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["features"]["hostname_entropy"] > 3.8
    assert body["features"]["url_entropy"] > 4.3
    assert body["risk_score"] is not None
    assert body["classification"] in {"suspicious", "malicious"}
    assert any(item["type"] == "high_entropy" for item in body["evidence"])


@pytest.mark.parametrize(
    "cred_url",
    [
        "https://user:password@example.com/login",
        "https://trusted.com@evil.example/login",
        "https://@example.com",
        "user:pass@example.com/login",
    ],
)
def test_reject_embedded_credentials(cred_url: str):
    response = client.post("/api/analyze/url", json={"url": cred_url})

    assert response.status_code == 422
    assert "detail" in response.json()


def test_reject_oversized_input():
    oversized_url = "https://example.com/" + ("a" * 2100)
    response = client.post("/api/analyze/url", json={"url": oversized_url})

    assert response.status_code == 422
    assert "detail" in response.json()


def test_evidence_items_have_required_fields_and_unique_ids():
    response = client.post(
        "/api/analyze/url",
        json={
            "url": "http://a.b.c.xn--80ak6aa92e.xyz/x9k4m2p7q8z1v6b3n5w0r2t8y4u6"
        },
    )
    assert response.status_code == 200
    evidence = response.json()["evidence"]
    assert len(evidence) >= 4

    ids = [item["id"] for item in evidence]
    assert len(ids) == len(set(ids))
    for item in evidence:
        assert set(item.keys()) == {
            "id",
            "type",
            "title",
            "description",
            "severity",
            "source",
        }
        assert item["source"] in {"url_static_analyzer", "brand_analyzer", "url_ml_scorer"}


def test_no_outbound_network_requests_during_analysis(monkeypatch: pytest.MonkeyPatch):
    def fail_network(*args, **kwargs):
        raise AssertionError("Outbound network or DNS call attempted during static analysis")

    monkeypatch.setattr(socket, "socket", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)
    monkeypatch.setattr(socket, "getaddrinfo", fail_network)
    monkeypatch.setattr(urllib.request, "urlopen", fail_network)
    monkeypatch.setattr(httpx.Client, "request", fail_network)
    monkeypatch.setattr(httpx.AsyncClient, "request", fail_network)

    result = analyze_url("https://xn--80ak6aa92e.xyz/login?token=123")
    assert result.hostname == "xn--80ak6aa92e.xyz"
    assert result.risk_score is not None and result.risk_score >= 65
    assert result.classification == "malicious"


def test_swagger_and_openapi_registration():
    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    paths = openapi_resp.json()["paths"]
    assert "/api/health" in paths and "get" in paths["/api/health"]
    assert "/api/analyze/url" in paths and "post" in paths["/api/analyze/url"]


def test_analyze_legitimate_youtube_url() -> None:
    response = client.post("/api/analyze/url", json={"url": "https://www.youtube.com/"})
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] is not None and body["risk_score"] < 20
    assert body["risk_level"] == "low"
    assert body["classification"] == "safe"
    assert body["confidence_score"] is not None
    assert body["model_probability"] is not None


def test_analyze_suspicious_lookalike_url() -> None:
    response = client.post(
        "/api/analyze/url", json={"url": "https://sbi-yono-kyc-update.xyz/login"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] is not None and body["risk_score"] >= 65
    assert body["risk_level"] in {"high", "critical"}
    assert body["classification"] == "malicious"
    assert body["confidence_score"] is not None
    assert body["model_probability"] is not None


def test_analyze_url_missing_ml_model_returns_inconclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.url_ml_scorer import UrlMlPrediction

    monkeypatch.setattr(
        "app.services.url_ml_scorer.score_url_ml",
        lambda url, **kw: UrlMlPrediction(
            available=False,
            model_name=None,
            model_version=None,
            selected_algorithm=None,
            prediction=None,
            phishing_probability=None,
            error="URL model artifact not found",
        ),
    )
    response = client.post("/api/analyze/url", json={"url": "https://www.youtube.com/"})
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] is None
    assert body["risk_level"] == "inconclusive"
    assert body["classification"] == "inconclusive"
    assert any("unavailable" in lim.lower() for lim in body["limitations"])


def test_no_static_indicators_with_ambiguous_ml_never_classified_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services.url_ml_scorer import UrlMlPrediction

    monkeypatch.setattr(
        "app.services.url_ml_scorer.score_url_ml",
        lambda url, **kw: UrlMlPrediction(
            available=True,
            model_name="url_static_classifier",
            model_version="url-classifier-v2",
            selected_algorithm="random_forest",
            prediction="phishing",
            phishing_probability=0.50,
            error=None,
        ),
    )
    response = client.post("/api/analyze/url", json={"url": "https://www.youtube.com/"})
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] is None
    assert body["risk_level"] == "inconclusive"
    assert body["classification"] == "inconclusive"

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
