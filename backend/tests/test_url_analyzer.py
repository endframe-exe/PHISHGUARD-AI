"""Unit tests for static URL/domain inspection in app/services/url_analyzer.py."""

from __future__ import annotations

import socket
import urllib.request

import httpx
import pytest
import requests

from app.services.url_analyzer import UrlValidationError, analyze_url


def test_safe_urls_produce_no_suspicious_evidence() -> None:
    safe_google = analyze_url("https://www.google.com/search?q=fastapi")
    assert safe_google.features.registered_domain == "google.com"
    assert safe_google.features.subdomains == ["www"]
    assert safe_google.evidence == []

    safe_uk = analyze_url("https://portal.example.co.uk/auth?next=home", include_risk_scoring=False)
    assert safe_uk.features.registered_domain == "example.co.uk"
    assert safe_uk.features.effective_tld == "co.uk"
    assert safe_uk.features.subdomains == ["portal"]
    assert safe_uk.evidence == []


def test_punycode_and_homograph_detection() -> None:
    result = analyze_url("https://xn--80ak6aa92e.com/login")
    types = {ev.type for ev in result.evidence}
    assert "idn_punycode" in types
    assert "homograph_characters" in types
    homograph_ev = next(ev for ev in result.evidence if ev.type == "homograph_characters")
    assert homograph_ev.severity == "high"


def test_raw_ip_host_and_suspicious_tld() -> None:
    ip_res = analyze_url("http://198.51.100.42:8080/signin")
    assert ip_res.features.is_ip is True
    assert "ip_hostname" in {ev.type for ev in ip_res.evidence}
    assert "unencrypted_scheme" in {ev.type for ev in ip_res.evidence}

    tld_res = analyze_url("https://secure-account-update.xyz/verify")
    assert tld_res.features.has_suspicious_tld is True
    assert "suspicious_tld" in {ev.type for ev in tld_res.evidence}


def test_excessive_subdomains_and_length() -> None:
    long_url = (
        "https://login.secure.paypal.verify.account-check.example.com/"
        "auth/session/verify/step1/confirm-details-now"
    )
    result = analyze_url(long_url)
    types = {ev.type for ev in result.evidence}
    assert "excessive_subdomains" in types
    assert "excessive_length" in types


def test_high_host_and_path_entropy() -> None:
    result = analyze_url("https://example.com/a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ")
    assert result.features.path_entropy >= 4.0
    assert "high_entropy" in {ev.type for ev in result.evidence}


def test_excessive_query_and_redirect_parameters() -> None:
    url = (
        "https://example.com/oauth?client_id=123&scope=read&state=xyz"
        "&nonce=abc&redirect=https%3A%2F%2Fevil.xyz%2Fsteal"
    )
    result = analyze_url(url)
    types = {ev.type for ev in result.evidence}
    assert "excessive_query_params" in types
    assert "redirect_query_param" in types


def test_rejects_non_http_and_embedded_credentials() -> None:
    with pytest.raises(UrlValidationError):
        analyze_url("javascript:alert(1)")
    with pytest.raises(UrlValidationError):
        analyze_url("https://paypal.com@evil.xyz/login")


def test_zero_outbound_network_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("Static URL analyzer must never make network or DNS calls.")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)
    monkeypatch.setattr(httpx.Client, "request", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "request", _forbid)
    monkeypatch.setattr(requests, "get", _forbid)
    monkeypatch.setattr(requests.Session, "request", _forbid)

    result = analyze_url("https://sub.example.co.jp/login?next=https://other.xyz")
    assert result.features.registered_domain == "example.co.jp"
    assert "redirect_query_param" in {ev.type for ev in result.evidence}
