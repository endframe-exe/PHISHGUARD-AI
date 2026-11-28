"""Modular passive OSINT enrichment engine for PhishGuard AI.

Provides async, cached, rate-limited, timeout-bounded passive lookups for:
1. RDAP domain registration metadata (creation/updated dates, registrar, status, nameservers)
2. DNS intelligence (A, AAAA, MX, NS, TXT via DNS-over-HTTPS JSON API)
3. Certificate Transparency (crt.sh) observations & related SANs
4. Threat reputation (URLhaus passive lookup, VirusTotal v3, optional OpenPhish feed)

Hard safety invariants:
- Strictly passive: never visits target URLs and never submits target URLs to
  services that crawl/fetch them.
- Failed/unavailable lookups NEVER count as a safe verdict and always record
  explicit `limitations`.
- Backend-only API keys are never logged or returned in API responses.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from app.schemas.osint import OsintEnrichmentSummary, OsintObservation, OsintStatus
from app.schemas.threat import EvidenceItem
from app.services.url_analyzer import extract_domain_structure
from app.services.virustotal import check_url_reputation

logger = logging.getLogger(__name__)

DEFAULT_RDAP_BASE_URL = "https://rdap.org"
DEFAULT_DOH_BASE_URL = "https://dns.google/resolve"
DEFAULT_CRTSH_BASE_URL = "https://crt.sh"
DEFAULT_URLHAUS_BASE_URL = "https://urlhaus-api.abuse.ch/v1"
DEFAULT_OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
NEW_DOMAIN_THRESHOLD_DAYS = 30


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class OsintConfig:
    """Configurable activation, timeouts, caching, and rate limits for OSINT providers."""

    enabled: bool = True
    rdap_enabled: bool = True
    dns_enabled: bool = True
    crtsh_enabled: bool = True
    urlhaus_enabled: bool = True
    virustotal_enabled: bool = True
    openphish_enabled: bool = False
    timeout_seconds: float = 3.0
    cache_ttl_seconds: int = 300
    rate_limit_per_minute: int = 30
    rdap_base_url: str = DEFAULT_RDAP_BASE_URL
    doh_base_url: str = DEFAULT_DOH_BASE_URL
    crtsh_base_url: str = DEFAULT_CRTSH_BASE_URL
    urlhaus_base_url: str = DEFAULT_URLHAUS_BASE_URL
    openphish_feed_url: str = DEFAULT_OPENPHISH_FEED_URL

    @classmethod
    def from_env(cls) -> OsintConfig:
        """Load OSINT configuration from environment variables."""
        return cls(
            enabled=_env_bool("PHISHGUARD_OSINT_ENABLED", True),
            rdap_enabled=_env_bool("PHISHGUARD_OSINT_RDAP_ENABLED", True),
            dns_enabled=_env_bool("PHISHGUARD_OSINT_DNS_ENABLED", True),
            crtsh_enabled=_env_bool("PHISHGUARD_OSINT_CRTSH_ENABLED", True),
            urlhaus_enabled=_env_bool("PHISHGUARD_OSINT_URLHAUS_ENABLED", True),
            virustotal_enabled=_env_bool("PHISHGUARD_OSINT_VIRUSTOTAL_ENABLED", True),
            openphish_enabled=_env_bool("PHISHGUARD_OSINT_OPENPHISH_ENABLED", False),
            timeout_seconds=float(os.getenv("PHISHGUARD_OSINT_TIMEOUT_SECONDS", "3.0")),
            cache_ttl_seconds=int(os.getenv("PHISHGUARD_OSINT_CACHE_TTL_SECONDS", "300")),
            rate_limit_per_minute=int(os.getenv("PHISHGUARD_OSINT_RATE_LIMIT_PER_MINUTE", "30")),
            rdap_base_url=os.getenv("PHISHGUARD_RDAP_BASE_URL", DEFAULT_RDAP_BASE_URL).rstrip("/"),
            doh_base_url=os.getenv("PHISHGUARD_DOH_BASE_URL", DEFAULT_DOH_BASE_URL).rstrip("/"),
            crtsh_base_url=os.getenv("PHISHGUARD_CRTSH_BASE_URL", DEFAULT_CRTSH_BASE_URL).rstrip("/"),
            urlhaus_base_url=os.getenv("PHISHGUARD_URLHAUS_BASE_URL", DEFAULT_URLHAUS_BASE_URL).rstrip("/"),
            openphish_feed_url=os.getenv("PHISHGUARD_OPENPHISH_FEED_URL", DEFAULT_OPENPHISH_FEED_URL),
        )


class OsintTTLCache:
    """Thread-safe in-memory TTL cache for OSINT observations."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[tuple[str, str], tuple[float, OsintObservation]] = {}

    def get(self, provider: str, indicator: str, ttl_seconds: int) -> OsintObservation | None:
        if ttl_seconds <= 0:
            return None
        key = (provider, indicator.lower())
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, obs = entry
            if now >= expires_at:
                del self._store[key]
                return None
            return obs

    def set(self, provider: str, indicator: str, obs: OsintObservation, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        key = (provider, indicator.lower())
        with self._lock:
            self._store[key] = (time.monotonic() + ttl_seconds, obs)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class ProviderRateLimiter:
    """Thread-safe sliding-window per-provider rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, provider: str, max_per_minute: int) -> bool:
        if max_per_minute <= 0:
            return False
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._buckets.setdefault(provider, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= max_per_minute:
                return False
            bucket.append(now)
            return True

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


_OSINT_CACHE = OsintTTLCache()
_OSINT_RATE_LIMITER = ProviderRateLimiter()


def reset_osint_cache() -> None:
    """Clear the OSINT observation cache (used in tests)."""
    _OSINT_CACHE.clear()


def reset_osint_rate_limiter() -> None:
    """Clear the OSINT provider rate limiter (used in tests)."""
    _OSINT_RATE_LIMITER.clear()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    normalized = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _extract_domain_for_osint(url: str) -> tuple[str | None, bool]:
    """Extract registered domain (or hostname) and whether host is an IP."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = (parsed.hostname or "").strip(".").lower()
    if not hostname:
        return None, False
    try:
        ipaddress.ip_address(hostname)
        return hostname, True
    except ValueError:
        pass
    try:
        struct = extract_domain_structure(hostname, is_ip=False)
        return (struct.registered_domain or hostname).lower(), False
    except ValueError:
        return hostname, False


def _make_observation(
    *,
    provider: str,
    indicator: str,
    source: str,
    status: OsintStatus,
    value: Any = None,
    confidence: float = 0.0,
    limitations: list[str] | None = None,
) -> OsintObservation:
    return OsintObservation(
        provider=provider,
        indicator=indicator,
        value=value,
        source=source,
        observation_timestamp=_utc_now_iso(),
        status=status,
        confidence=max(0.0, min(1.0, float(confidence))),
        limitations=list(limitations or []),
    )


async def _get_with_client(
    url: str,
    *,
    timeout_seconds: float,
    client: httpx.AsyncClient | None,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    follow_redirects: bool = True,
) -> httpx.Response:
    if client is not None:
        return await client.get(
            url,
            headers=headers,
            params=params,
            timeout=timeout_seconds,
            follow_redirects=follow_redirects,
        )
    async with httpx.AsyncClient(
        timeout=timeout_seconds, follow_redirects=follow_redirects
    ) as async_client:
        return await async_client.get(url, headers=headers, params=params)


async def _post_with_client(
    url: str,
    *,
    timeout_seconds: float,
    client: httpx.AsyncClient | None,
    headers: dict[str, str] | None = None,
    data: dict[str, Any] | None = None,
) -> httpx.Response:
    if client is not None:
        return await client.post(url, headers=headers, data=data, timeout=timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout_seconds) as async_client:
        return await async_client.post(url, headers=headers, data=data)


def _extract_registrar_name(rdap_payload: dict[str, Any]) -> str | None:
    for entity in rdap_payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3])
        handle = entity.get("handle")
        if handle:
            return str(handle)
    return None


async def lookup_rdap(
    domain: str,
    *,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> OsintObservation:
    """Perform passive RDAP domain registration lookup."""
    cfg = config or OsintConfig.from_env()
    endpoint = f"{cfg.rdap_base_url}/domain/{domain}"
    try:
        resp = await _get_with_client(
            endpoint,
            timeout_seconds=cfg.timeout_seconds,
            client=client,
            headers={"Accept": "application/rdap+json, application/json"},
        )
    except httpx.TimeoutException:
        return _make_observation(
            provider="rdap",
            indicator=domain,
            source="osint_rdap",
            status="unavailable",
            limitations=["RDAP lookup timed out; domain age and registrar remain unverified."],
        )
    except httpx.HTTPError as exc:
        return _make_observation(
            provider="rdap",
            indicator=domain,
            source="osint_rdap",
            status="error",
            limitations=[f"RDAP lookup failed ({type(exc).__name__}); registration metadata unavailable."],
        )

    if resp.status_code == 404:
        return _make_observation(
            provider="rdap",
            indicator=domain,
            source="osint_rdap",
            status="no_match",
            limitations=["RDAP returned 404 (no registration record found)."],
        )
    if resp.status_code == 429 or resp.status_code >= 500:
        return _make_observation(
            provider="rdap",
            indicator=domain,
            source="osint_rdap",
            status="unavailable",
            limitations=[f"RDAP service returned HTTP {resp.status_code}."],
        )
    if resp.status_code != 200:
        return _make_observation(
            provider="rdap",
            indicator=domain,
            source="osint_rdap",
            status="error",
            limitations=[f"RDAP returned unexpected HTTP {resp.status_code}."],
        )

    try:
        payload = resp.json()
    except ValueError:
        return _make_observation(
            provider="rdap",
            indicator=domain,
            source="osint_rdap",
            status="error",
            limitations=["RDAP returned invalid JSON payload."],
        )

    events = payload.get("events") or []
    creation_date: str | None = None
    updated_date: str | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        date_val = ev.get("eventDate")
        if action == "registration" and date_val:
            creation_date = str(date_val)
        elif action in {"last changed", "last update of rdap database"} and not updated_date and date_val:
            updated_date = str(date_val)

    nameservers = [
        str(ns.get("ldhName")).lower()
        for ns in (payload.get("nameservers") or [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    statuses = [str(s) for s in (payload.get("status") or []) if s]
    registrar = _extract_registrar_name(payload)

    created_dt = _parse_iso_dt(creation_date)
    domain_age_days: int | None = None
    is_newly_registered = False
    if created_dt is not None:
        domain_age_days = max(0, (datetime.now(UTC) - created_dt).days)
        is_newly_registered = domain_age_days <= NEW_DOMAIN_THRESHOLD_DAYS

    value = {
        "creation_date": creation_date,
        "updated_date": updated_date,
        "registrar": registrar,
        "status": statuses,
        "nameservers": nameservers,
        "domain_age_days": domain_age_days,
        "newly_registered": is_newly_registered,
    }
    limitations: list[str] = []
    if is_newly_registered:
        limitations.append(
            f"Domain was registered {domain_age_days} day(s) ago; recent registration is a risk indicator, never automatic proof of phishing."
        )
    elif creation_date is None:
        limitations.append("RDAP response did not include a registration creation date.")

    return _make_observation(
        provider="rdap",
        indicator=domain,
        source="osint_rdap",
        status="matched" if is_newly_registered else "no_match",
        value=value,
        confidence=0.85 if creation_date else 0.55,
        limitations=limitations,
    )


async def lookup_dns(
    domain: str,
    *,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> OsintObservation:
    """Collect A, AAAA, MX, NS, and TXT records via async DNS-over-HTTPS JSON API."""
    cfg = config or OsintConfig.from_env()
    record_types = ("A", "AAAA", "MX", "NS", "TXT")

    async def _query_one(rtype: str) -> tuple[str, list[str], str | None]:
        try:
            resp = await _get_with_client(
                cfg.doh_base_url,
                timeout_seconds=cfg.timeout_seconds,
                client=client,
                headers={"Accept": "application/dns-json"},
                params={"name": domain, "type": rtype},
                follow_redirects=False,
            )
        except httpx.TimeoutException:
            return rtype, [], "timeout"
        except httpx.HTTPError as exc:
            return rtype, [], type(exc).__name__

        if resp.status_code != 200:
            return rtype, [], f"http_{resp.status_code}"
        try:
            data = resp.json()
        except ValueError:
            return rtype, [], "invalid_json"

        answers = data.get("Answer") or []
        vals = [
            str(ans.get("data")).strip()
            for ans in answers
            if isinstance(ans, dict) and ans.get("data") is not None
        ]
        return rtype, vals, None

    results = await asyncio.gather(*(_query_one(rt) for rt in record_types))
    records: dict[str, list[str]] = {}
    errors: list[str] = []
    for rtype, vals, err in results:
        records[rtype] = vals
        if err is not None:
            errors.append(f"{rtype}:{err}")

    total_records = sum(len(v) for v in records.values())
    if errors and total_records == 0:
        is_timeout = all("timeout" in e for e in errors)
        return _make_observation(
            provider="dns",
            indicator=domain,
            source="osint_dns",
            status="unavailable" if is_timeout else "error",
            value=records,
            limitations=[
                f"DNS resolution failed across queried record types ({', '.join(errors)})."
            ],
        )

    limitations: list[str] = []
    if errors:
        limitations.append(f"Partial DNS lookup errors: {', '.join(errors)}.")

    return _make_observation(
        provider="dns",
        indicator=domain,
        source="osint_dns",
        status="matched" if total_records > 0 else "no_match",
        value=records,
        confidence=0.9 if not errors else 0.65,
        limitations=limitations,
    )


async def lookup_crtsh(
    domain: str,
    *,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> OsintObservation:
    """Query crt.sh Certificate Transparency logs passively for certificate observations."""
    cfg = config or OsintConfig.from_env()
    try:
        resp = await _get_with_client(
            f"{cfg.crtsh_base_url}/",
            timeout_seconds=cfg.timeout_seconds,
            client=client,
            headers={"Accept": "application/json"},
            params={"q": domain, "output": "json"},
        )
    except httpx.TimeoutException:
        return _make_observation(
            provider="crtsh",
            indicator=domain,
            source="osint_crtsh",
            status="unavailable",
            limitations=["crt.sh Certificate Transparency lookup timed out."],
        )
    except httpx.HTTPError as exc:
        return _make_observation(
            provider="crtsh",
            indicator=domain,
            source="osint_crtsh",
            status="error",
            limitations=[f"crt.sh lookup failed ({type(exc).__name__})."],
        )

    if resp.status_code == 429 or resp.status_code >= 500:
        return _make_observation(
            provider="crtsh",
            indicator=domain,
            source="osint_crtsh",
            status="unavailable",
            limitations=[f"crt.sh returned HTTP {resp.status_code}."],
        )
    if resp.status_code != 200:
        return _make_observation(
            provider="crtsh",
            indicator=domain,
            source="osint_crtsh",
            status="error",
            limitations=[f"crt.sh returned unexpected HTTP {resp.status_code}."],
        )

    try:
        entries = resp.json()
    except ValueError:
        return _make_observation(
            provider="crtsh",
            indicator=domain,
            source="osint_crtsh",
            status="error",
            limitations=["crt.sh returned non-JSON response."],
        )

    if not isinstance(entries, list) or not entries:
        return _make_observation(
            provider="crtsh",
            indicator=domain,
            source="osint_crtsh",
            status="no_match",
            value={"certificate_count": 0, "related_domains": [], "issuers": []},
            confidence=0.6,
            limitations=["No Certificate Transparency entries returned by crt.sh."],
        )

    issuers: set[str] = set()
    related_domains: set[str] = set()
    latest_not_before: str | None = None
    for row in entries[:25]:
        if not isinstance(row, dict):
            continue
        issuer = str(row.get("issuer_name") or "").strip()
        if issuer:
            issuers.add(issuer[:120])
        name_val = str(row.get("name_value") or "")
        for candidate in name_val.splitlines():
            clean = candidate.strip().lower().lstrip("*.")
            if clean and clean != domain:
                related_domains.add(clean)
        nb = row.get("not_before")
        if nb and (latest_not_before is None or str(nb) > latest_not_before):
            latest_not_before = str(nb)

    return _make_observation(
        provider="crtsh",
        indicator=domain,
        source="osint_crtsh",
        status="matched",
        value={
            "certificate_count": len(entries),
            "issuers": sorted(issuers)[:5],
            "related_domains": sorted(related_domains)[:15],
            "latest_not_before": latest_not_before,
        },
        confidence=0.75,
        limitations=[
            "Shared hosting or shared TLS certificates (e.g., CDN/multi-tenant SANs) do not prove common ownership."
        ],
    )


async def lookup_urlhaus(
    url: str,
    *,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> OsintObservation:
    """Query URLhaus passive database for known malicious URL matches."""
    cfg = config or OsintConfig.from_env()
    headers = {"Accept": "application/json"}
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if auth_key:
        headers["Auth-Key"] = auth_key

    try:
        resp = await _post_with_client(
            f"{cfg.urlhaus_base_url}/url/",
            timeout_seconds=cfg.timeout_seconds,
            client=client,
            headers=headers,
            data={"url": url},
        )
    except httpx.TimeoutException:
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="unavailable",
            limitations=["URLhaus passive lookup timed out."],
        )
    except httpx.HTTPError as exc:
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="error",
            limitations=[f"URLhaus lookup failed ({type(exc).__name__})."],
        )

    if resp.status_code in {401, 403, 429} or resp.status_code >= 500:
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="unavailable",
            limitations=[f"URLhaus service unavailable (HTTP {resp.status_code})."],
        )
    if resp.status_code != 200:
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="error",
            limitations=[f"URLhaus returned unexpected HTTP {resp.status_code}."],
        )

    try:
        data = resp.json()
    except ValueError:
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="error",
            limitations=["URLhaus returned invalid JSON payload."],
        )

    qstatus = str(data.get("query_status") or "").lower()
    if qstatus == "ok":
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="matched",
            value={
                "threat": data.get("threat"),
                "url_status": data.get("url_status"),
                "tags": data.get("tags") or [],
                "date_added": data.get("date_added"),
            },
            confidence=0.92,
        )
    if qstatus == "no_results":
        return _make_observation(
            provider="urlhaus",
            indicator=url,
            source="osint_urlhaus",
            status="no_match",
            value={"query_status": "no_results"},
            confidence=0.8,
        )
    return _make_observation(
        provider="urlhaus",
        indicator=url,
        source="osint_urlhaus",
        status="unknown",
        limitations=[f"URLhaus returned unrecognized query_status '{qstatus or 'empty'}'."],
    )


async def lookup_openphish(
    url: str,
    *,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> OsintObservation:
    """Passively check the public OpenPhish text feed (never submits URLs)."""
    cfg = config or OsintConfig.from_env()
    try:
        resp = await _get_with_client(
            cfg.openphish_feed_url,
            timeout_seconds=cfg.timeout_seconds,
            client=client,
        )
    except httpx.TimeoutException:
        return _make_observation(
            provider="openphish",
            indicator=url,
            source="osint_openphish",
            status="unavailable",
            limitations=["OpenPhish public feed fetch timed out."],
        )
    except httpx.HTTPError as exc:
        return _make_observation(
            provider="openphish",
            indicator=url,
            source="osint_openphish",
            status="error",
            limitations=[f"OpenPhish feed fetch failed ({type(exc).__name__})."],
        )

    if resp.status_code != 200:
        return _make_observation(
            provider="openphish",
            indicator=url,
            source="osint_openphish",
            status="unavailable",
            limitations=[f"OpenPhish feed returned HTTP {resp.status_code}."],
        )

    feed_urls = {line.strip().lower() for line in resp.text.splitlines() if line.strip()}
    matched = url.strip().lower() in feed_urls
    return _make_observation(
        provider="openphish",
        indicator=url,
        source="osint_openphish",
        status="matched" if matched else "no_match",
        value={"feed_entries": len(feed_urls), "exact_url_match": matched},
        confidence=0.88 if matched else 0.7,
    )


async def lookup_virustotal_osint(
    url: str,
    *,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> tuple[OsintObservation, list[EvidenceItem], str]:
    """Wrap VirusTotal v3 passive lookup into an OsintObservation."""
    cfg = config or OsintConfig.from_env()
    vt_res = await check_url_reputation(
        url, timeout_seconds=cfg.timeout_seconds, client=client
    )
    malicious = int(vt_res.stats.get("malicious", 0))
    suspicious = int(vt_res.stats.get("suspicious", 0))

    if vt_res.status == "available":
        obs_status: OsintStatus = "matched" if (malicious > 0 or suspicious > 0) else "no_match"
        conf = 0.9 if malicious > 0 else 0.75
    elif vt_res.status == "rate_limited":
        obs_status = "unavailable"
        conf = 0.0
    else:
        obs_status = "unavailable"
        conf = 0.0

    obs = _make_observation(
        provider="virustotal",
        indicator=url,
        source="osint_virustotal",
        status=obs_status,
        value=vt_res.stats or None,
        confidence=conf,
        limitations=vt_res.limitations,
    )
    return obs, vt_res.evidence, vt_res.status


def _observations_to_evidence(observations: list[OsintObservation]) -> list[EvidenceItem]:
    """Convert matched OSINT observations into bounded EvidenceItem signals."""
    items: list[EvidenceItem] = []
    for obs in observations:
        if obs.status != "matched":
            continue
        if obs.provider == "rdap" and isinstance(obs.value, dict) and obs.value.get("newly_registered"):
            age = obs.value.get("domain_age_days")
            items.append(
                EvidenceItem(
                    id=f"ev_{uuid.uuid4().hex[:12]}",
                    source="osint",
                    category="rdap_newly_registered_domain",
                    detail=(
                        f"RDAP indicates domain '{obs.indicator}' was registered {age} day(s) ago; "
                        "recent registration is a risk indicator, never standalone proof of phishing."
                    ),
                    weight=0.28,
                    indicator_only=True,
                )
            )
        elif obs.provider == "urlhaus" and isinstance(obs.value, dict):
            threat = obs.value.get("threat") or "malware/phishing"
            items.append(
                EvidenceItem(
                    id=f"ev_{uuid.uuid4().hex[:12]}",
                    source="osint",
                    category="urlhaus_threat_match",
                    detail=f"URLhaus passive feed matched URL (threat: {threat}).",
                    weight=0.72,
                    indicator_only=True,
                )
            )
        elif obs.provider == "openphish":
            items.append(
                EvidenceItem(
                    id=f"ev_{uuid.uuid4().hex[:12]}",
                    source="osint",
                    category="openphish_feed_match",
                    detail="OpenPhish public feed listed this exact URL.",
                    weight=0.72,
                    indicator_only=True,
                )
            )
    return items


def _is_non_public_host(hostname: str) -> bool:
    """Return True for private, loopback, link-local, reserved IPs or local hostnames."""
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(
        (".local", ".internal", ".localhost")
    ):
        return True
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


async def enrich_target_osint(
    url: str,
    *,
    domain: str | None = None,
    config: OsintConfig | None = None,
    client: httpx.AsyncClient | None = None,
) -> OsintEnrichmentSummary:
    """Run enabled passive OSINT providers concurrently with caching and rate limiting."""
    cfg = config or OsintConfig.from_env()
    target_domain, is_ip = _extract_domain_for_osint(url)
    effective_domain = (domain or target_domain or "").strip().lower() or None

    if effective_domain and _is_non_public_host(effective_domain):
        return OsintEnrichmentSummary(
            url=url,
            domain=effective_domain,
            limitations=[
                "External OSINT lookups skipped for private, loopback, link-local, or internal target."
            ],
            overall_reputation_status="not_checked",
        )

    if not cfg.enabled:
        return OsintEnrichmentSummary(
            url=url,
            domain=effective_domain,
            limitations=["Passive OSINT enrichment is disabled by configuration."],
            overall_reputation_status="not_checked",
        )

    observations: list[OsintObservation] = []
    evidence: list[EvidenceItem] = []
    limitations: list[str] = []
    enabled_providers: list[str] = []
    cache_hits = 0
    vt_status = "not_checked"

    async def _run_cached(
        provider: str,
        indicator: str,
        coro_factory: Any,
    ) -> OsintObservation:
        nonlocal cache_hits
        cached = _OSINT_CACHE.get(provider, indicator, cfg.cache_ttl_seconds)
        if cached is not None:
            cache_hits += 1
            return cached
        if not _OSINT_RATE_LIMITER.allow(provider, cfg.rate_limit_per_minute):
            return _make_observation(
                provider=provider,
                indicator=indicator,
                source=f"osint_{provider}",
                status="unavailable",
                limitations=[f"{provider} rate limit exceeded; lookup skipped."],
            )
        obs = await coro_factory()
        if obs.status in {"matched", "no_match"}:
            _OSINT_CACHE.set(provider, indicator, obs, cfg.cache_ttl_seconds)
        return obs

    tasks: list[Any] = []
    if cfg.rdap_enabled and effective_domain and not is_ip:
        enabled_providers.append("rdap")
        tasks.append(
            _run_cached("rdap", effective_domain, lambda: lookup_rdap(effective_domain, config=cfg, client=client))
        )
    if cfg.dns_enabled and effective_domain and not is_ip:
        enabled_providers.append("dns")
        tasks.append(
            _run_cached("dns", effective_domain, lambda: lookup_dns(effective_domain, config=cfg, client=client))
        )
    if cfg.crtsh_enabled and effective_domain and not is_ip:
        enabled_providers.append("crtsh")
        tasks.append(
            _run_cached("crtsh", effective_domain, lambda: lookup_crtsh(effective_domain, config=cfg, client=client))
        )
    if cfg.urlhaus_enabled:
        enabled_providers.append("urlhaus")
        tasks.append(
            _run_cached("urlhaus", url, lambda: lookup_urlhaus(url, config=cfg, client=client))
        )
    if cfg.openphish_enabled:
        enabled_providers.append("openphish")
        tasks.append(
            _run_cached("openphish", url, lambda: lookup_openphish(url, config=cfg, client=client))
        )

    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for item in results:
            if isinstance(item, BaseException):
                limitations.append(f"OSINT provider raised {type(item).__name__}; treated as unavailable.")
            else:
                observations.append(item)

    if cfg.virustotal_enabled:
        enabled_providers.append("virustotal")
        vt_cached = _OSINT_CACHE.get("virustotal", url, cfg.cache_ttl_seconds)
        if vt_cached is not None:
            cache_hits += 1
            observations.append(vt_cached)
            vt_status = "available" if vt_cached.status in {"matched", "no_match"} else "unavailable"
            if vt_cached.status == "matched" and isinstance(vt_cached.value, dict):
                mal = int(vt_cached.value.get("malicious", 0))
                susp = int(vt_cached.value.get("suspicious", 0))
                if mal > 0:
                    evidence.append(
                        EvidenceItem(
                            id=f"ev_{uuid.uuid4().hex[:12]}",
                            source="virustotal",
                            category="virustotal_malicious_consensus",
                            detail=f"VirusTotal cached lookup reported {mal} malicious detection(s).",
                            weight=0.78 if mal >= 3 else 0.55,
                            indicator_only=True,
                        )
                    )
                elif susp > 0:
                    evidence.append(
                        EvidenceItem(
                            id=f"ev_{uuid.uuid4().hex[:12]}",
                            source="virustotal",
                            category="virustotal_suspicious_hits",
                            detail=f"VirusTotal cached lookup reported {susp} suspicious detection(s).",
                            weight=0.4,
                            indicator_only=True,
                        )
                    )
        elif not _OSINT_RATE_LIMITER.allow("virustotal", cfg.rate_limit_per_minute):
            vt_status = "rate_limited"
            observations.append(
                _make_observation(
                    provider="virustotal",
                    indicator=url,
                    source="osint_virustotal",
                    status="unavailable",
                    limitations=["VirusTotal OSINT rate limit exceeded; lookup skipped."],
                )
            )
        else:
            vt_obs, vt_ev, vt_status = await lookup_virustotal_osint(url, config=cfg, client=client)
            observations.append(vt_obs)
            evidence.extend(vt_ev)
            if vt_obs.status in {"matched", "no_match"}:
                _OSINT_CACHE.set("virustotal", url, vt_obs, cfg.cache_ttl_seconds)

    evidence.extend(_observations_to_evidence(observations))
    for obs in observations:
        limitations.extend(obs.limitations)
        if obs.status in {"unavailable", "error", "unknown"} and not obs.limitations:
            limitations.append(
                f"OSINT provider '{obs.provider}' returned '{obs.status}'; failed lookups are never treated as safe."
            )

    # Deduplicate limitations preserving order
    deduped_limitations = list(dict.fromkeys(limitations))

    return OsintEnrichmentSummary(
        url=url,
        domain=effective_domain,
        observations=observations,
        evidence=evidence,
        limitations=deduped_limitations,
        enabled_providers=enabled_providers,
        cache_hits=cache_hits,
        overall_reputation_status=vt_status,
    )
