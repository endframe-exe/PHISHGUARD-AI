"""Shared static URL feature extraction for ML training and inference.

Reuses `app.services.url_analyzer` and `app.services.brand_analyzer` so that
training and production inference compute identical, strictly offline features
without ever fetching target URLs.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, urlparse

from app.services.brand_analyzer import analyze_brand
from app.services.url_analyzer import (
    DEFAULT_SUSPICIOUS_TLDS,
    UrlValidationError,
    analyze_url,
    calculate_shannon_entropy,
)

PHISH_HINT_TOKENS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "verify",
        "account",
        "update",
        "secure",
        "banking",
        "confirm",
        "password",
        "otp",
        "kyc",
        "webscr",
        "cmd",
        "auth",
        "unlock",
        "wallet",
        "billing",
        "suspend",
    }
)

EXECUTABLE_OR_SCRIPT_EXTS: frozenset[str] = frozenset(
    {".php", ".asp", ".aspx", ".jsp", ".cgi", ".exe", ".apk", ".bat", ".sh"}
)

URL_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "has_query",
    "has_fragment",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "slash_count",
    "underscore_count",
    "at_count",
    "qm_count",
    "eq_count",
    "amp_count",
    "percent_count",
    "digit_ratio_url",
    "digit_ratio_host",
    "label_count",
    "subdomain_count",
    "is_ip",
    "is_idn",
    "has_punycode",
    "has_suspicious_tld",
    "url_entropy",
    "hostname_entropy",
    "path_entropy",
    "is_http",
    "path_depth",
    "has_script_or_exec_ext",
    "phish_hint_count",
    "query_param_count",
    "has_embedded_url_param",
    "has_brand_impersonation",
    "brand_signal_count",
)


def _fallback_parse_features(raw_url: str) -> dict[str, float]:
    """Safe static fallback when a dataset URL fails strict UrlValidationError."""
    text = str(raw_url).strip()
    if "://" not in text:
        text = f"http://{text}"
    parsed = urlparse(text)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    try:
        ipaddress.ip_address(host)
        is_ip = 1.0
    except ValueError:
        is_ip = 0.0
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels else ""
    return {
        "url_length": float(len(text)),
        "hostname_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "has_query": float(bool(query)),
        "has_fragment": float(bool(parsed.fragment)),
        "dot_count": float(host.count(".")),
        "hyphen_count": float(host.count("-")),
        "digit_count": float(sum(ch.isdigit() for ch in text)),
        "label_count": float(len(labels)),
        "subdomain_count": float(max(0, len(labels) - 2)),
        "is_ip": is_ip,
        "is_idn": float("xn--" in host or any(ord(c) > 127 for c in host)),
        "has_punycode": float("xn--" in host),
        "has_suspicious_tld": float(tld in DEFAULT_SUSPICIOUS_TLDS),
        "url_entropy": float(calculate_shannon_entropy(text)),
        "hostname_entropy": float(calculate_shannon_entropy(host)),
        "path_entropy": float(calculate_shannon_entropy(path)),
        "is_http": float(parsed.scheme.lower() == "http"),
        "normalized_url": text,
        "hostname": host,
        "path": path,
        "query": query,
    }


def extract_url_feature_vector(url: str) -> list[float]:
    """Extract fixed-order static feature vector for a URL string."""
    try:
        analysis = analyze_url(url, include_risk_scoring=False)
        feats = analysis.features
        norm_url = analysis.normalized_url
        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        base: dict[str, float] = {
            "url_length": float(feats.url_length),
            "hostname_length": float(feats.hostname_length),
            "path_length": float(feats.path_length),
            "query_length": float(feats.query_length),
            "has_query": float(feats.has_query),
            "has_fragment": float(feats.has_fragment),
            "dot_count": float(feats.dot_count),
            "hyphen_count": float(feats.hyphen_count),
            "digit_count": float(feats.digit_count),
            "label_count": float(feats.label_count),
            "subdomain_count": float(feats.subdomain_count),
            "is_ip": float(feats.is_ip),
            "is_idn": float(feats.is_idn),
            "has_punycode": float(feats.has_punycode),
            "has_suspicious_tld": float(feats.has_suspicious_tld),
            "url_entropy": float(feats.url_entropy),
            "hostname_entropy": float(feats.hostname_entropy),
            "path_entropy": float(feats.path_entropy),
            "is_http": float(parsed.scheme.lower() == "http"),
        }
    except UrlValidationError:
        fb = _fallback_parse_features(url)
        norm_url = str(fb.pop("normalized_url"))
        host = str(fb.pop("hostname"))
        path = str(fb.pop("path"))
        query = str(fb.pop("query"))
        base = {k: float(v) for k, v in fb.items()}

    url_len = max(len(norm_url), 1)
    host_len = max(len(host), 1)
    host_digits = sum(ch.isdigit() for ch in host)
    lower_path_query = f"{path}?{query}".lower()
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", lower_path_query) if tok]
    phish_hint_count = sum(1 for tok in tokens if tok in PHISH_HINT_TOKENS)

    path_segments = [seg for seg in path.split("/") if seg]
    last_seg = path_segments[-1].lower() if path_segments else ""
    has_exec_ext = any(last_seg.endswith(ext) for ext in EXECUTABLE_OR_SCRIPT_EXTS)

    query_params = parse_qs(query, keep_blank_values=True)
    has_embedded_url = (
        "http://" in query.lower()
        or "https://" in query.lower()
        or "www." in query.lower()
    )

    brand_hits = 0
    if host:
        try:
            brand_evidence = analyze_brand(norm_url)
            brand_hits = len(brand_evidence)
        except ValueError:
            brand_hits = 0

    extra: dict[str, float] = {
        "slash_count": float(norm_url.count("/")),
        "underscore_count": float(norm_url.count("_")),
        "at_count": float(norm_url.count("@")),
        "qm_count": float(norm_url.count("?")),
        "eq_count": float(norm_url.count("=")),
        "amp_count": float(norm_url.count("&")),
        "percent_count": float(norm_url.count("%")),
        "digit_ratio_url": float(base["digit_count"] / url_len),
        "digit_ratio_host": float(host_digits / host_len),
        "path_depth": float(len(path_segments)),
        "has_script_or_exec_ext": float(has_exec_ext),
        "phish_hint_count": float(phish_hint_count),
        "query_param_count": float(len(query_params)),
        "has_embedded_url_param": float(has_embedded_url),
        "has_brand_impersonation": float(brand_hits > 0),
        "brand_signal_count": float(brand_hits),
    }

    combined = {**base, **extra}
    return [combined[name] for name in URL_FEATURE_NAMES]
