"""Static lexical and structural URL analyzer for PhishGuard AI.

This module performs purely offline, deterministic static inspection of HTTP/HTTPS
URLs. It never resolves DNS, opens sockets, fetches remote resources, or executes
submitted content, and it intentionally leaves risk scoring and final classification
inconclusive for this milestone.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import unicodedata
import urllib.parse
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Literal

import idna
import tldextract

from app.schemas.analysis import (
    MAX_URL_LENGTH,
    EvidenceItem,
    UrlAnalysisResponse,
    UrlFeatures,
)

ANALYZER_SOURCE = "url_static_analyzer"

DEFAULT_SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "buzz",
        "cam",
        "cf",
        "cfd",
        "click",
        "ga",
        "gq",
        "icu",
        "link",
        "ml",
        "mov",
        "quest",
        "rest",
        "sbs",
        "support",
        "tk",
        "top",
        "work",
        "xyz",
        "zip",
    }
)

COMMON_MULTI_LEVEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "ac.uk",
        "co.in",
        "co.jp",
        "co.kr",
        "co.nz",
        "co.uk",
        "co.za",
        "com.au",
        "com.br",
        "com.hk",
        "com.mx",
        "com.sg",
        "gov.uk",
        "ne.jp",
        "net.au",
        "net.in",
        "or.jp",
        "org.au",
        "org.in",
        "org.uk",
    }
)

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")
_PORT_SUFFIX_RE = re.compile(r"^(\d{1,5})(?:[/?#].*)?$")
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Offline-only tldextract instance: never fetches remote Public Suffix List updates.
_OFFLINE_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

REDIRECT_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "continue",
        "dest",
        "destination",
        "forward",
        "goto",
        "next",
        "redir",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "return_to",
        "returnto",
        "target",
        "url",
    }
)

_CONFUSABLE_HOMOGRAPH_CHARS: frozenset[str] = frozenset(
    "аеорсхіӏукмтнвԁɡո"  # Cyrillic / Armenian lookalikes for Latin characters
)


class UrlValidationError(ValueError):
    """Raised when a submitted URL fails static validation rules."""


@dataclass(frozen=True)
class UrlAnalyzerConfig:
    """Configuration options for the static URL analyzer."""

    max_url_length: int = MAX_URL_LENGTH
    default_scheme: Literal["http", "https"] = "https"
    suspicious_tlds: frozenset[str] = field(default_factory=lambda: DEFAULT_SUSPICIOUS_TLDS)
    high_hostname_entropy_threshold: float = 3.8
    min_entropy_hostname_length: int = 12
    high_url_entropy_threshold: float = 4.3
    min_entropy_url_length: int = 25
    high_path_entropy_threshold: float = 4.0
    min_entropy_path_length: int = 18
    high_subdomain_count_threshold: int = 3
    excessive_url_length_threshold: int = 100
    excessive_hostname_length_threshold: int = 50
    excessive_query_param_threshold: int = 5
    excessive_query_length_threshold: int = 120


def load_url_analyzer_config() -> UrlAnalyzerConfig:
    """Build UrlAnalyzerConfig, optionally overriding suspicious TLDs from env."""
    env_tlds = os.getenv("PHISHGUARD_SUSPICIOUS_TLDS", "").strip()
    if not env_tlds:
        return UrlAnalyzerConfig()

    parsed_tlds = frozenset(
        token.strip().lstrip(".").lower()
        for token in env_tlds.split(",")
        if token.strip().lstrip(".")
    )
    return UrlAnalyzerConfig(
        suspicious_tlds=parsed_tlds if parsed_tlds else DEFAULT_SUSPICIOUS_TLDS
    )


@dataclass(frozen=True)
class _ParsedUrlContext:
    """Internal validated and normalized URL components."""

    normalized_url: str
    scheme: Literal["http", "https"]
    explicit_scheme: bool
    port: int | None
    ascii_hostname: str
    unicode_hostname: str
    is_ip: bool
    ip_version: Literal[4, 6] | None
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    is_idn: bool
    has_punycode: bool
    path: str
    query: str
    fragment: str


@dataclass(frozen=True)
class DomainStructure:
    """Extracted domain and subdomain hierarchy for a hostname."""

    labels: list[str]
    subdomains: list[str]
    domain_label: str | None
    registered_domain: str | None
    tld: str | None
    effective_tld: str | None


def calculate_shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits per character) for a string."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )
    return round(entropy, 4)


def _new_evidence_id() -> str:
    """Generate a unique identifier for an evidence item."""
    return f"ev_{uuid.uuid4().hex[:12]}"


def _prepare_candidate_url(
    raw_url: str, config: UrlAnalyzerConfig
) -> tuple[str, bool]:
    """Validate basic input shape and resolve explicit or default HTTP/HTTPS scheme."""
    if not isinstance(raw_url, str):
        raise UrlValidationError("URL must be a string.")
    if len(raw_url) > config.max_url_length:
        raise UrlValidationError(
            f"URL exceeds maximum allowed length of {config.max_url_length} characters."
        )

    trimmed = raw_url.strip()
    if not trimmed:
        raise UrlValidationError("URL must not be empty.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
        raise UrlValidationError("URL contains invalid whitespace or control characters.")
    if trimmed.startswith("//"):
        raise UrlValidationError("Protocol-relative URLs without a scheme are not supported.")

    if "://" in trimmed:
        scheme_part, rest = trimmed.split("://", 1)
        scheme_lower = scheme_part.lower()
        if scheme_lower not in ("http", "https"):
            raise UrlValidationError(
                f"Unsupported URL scheme '{scheme_lower or '(empty)'}'. Only http and https are supported."
            )
        return f"{scheme_lower}://{rest}", True

    scheme_match = _SCHEME_PREFIX_RE.match(trimmed)
    if scheme_match:
        prefix, remainder = scheme_match.group(1), scheme_match.group(2)
        if prefix.lower() in ("http", "https"):
            raise UrlValidationError("Malformed URL: missing '//' after scheme.")
        if not _PORT_SUFFIX_RE.match(remainder):
            raise UrlValidationError(
                f"Unsupported URL scheme '{prefix.lower()}'. Only http and https are supported."
            )

    authority = re.split(r"[/?#]", trimmed, maxsplit=1)[0]
    if "@" in authority:
        raise UrlValidationError("URLs with embedded credentials are not allowed.")

    host_without_port = authority
    if not authority.startswith("[") and ":" in authority:
        host_without_port = authority.rsplit(":", 1)[0]

    if (
        not authority.startswith("[")
        and "." not in host_without_port
        and host_without_port.lower() != "localhost"
    ):
        raise UrlValidationError(
            "Invalid URL: missing explicit scheme and valid domain or IP host."
        )

    return f"{config.default_scheme}://{trimmed}", False


def _validate_and_normalize_hostname(
    raw_hostname: str, netloc: str
) -> tuple[
    str,
    str,
    bool,
    Literal[4, 6] | None,
    ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    bool,
    bool,
]:
    """Validate IP or domain hostname and return normalized ASCII/Unicode variants."""
    if "%" in raw_hostname:
        raise UrlValidationError(
            "Malformed hostname: IPv6 zone identifiers and '%' characters are not allowed."
        )

    is_bracketed = netloc.startswith("[")
    try:
        ip_obj = ipaddress.ip_address(raw_hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if is_bracketed and ip_obj.version != 6:
            raise UrlValidationError("Malformed hostname: brackets may only wrap IPv6 addresses.")
        canonical_ip = str(ip_obj)
        ip_version: Literal[4, 6] = 4 if ip_obj.version == 4 else 6
        return canonical_ip, canonical_ip, True, ip_version, ip_obj, False, False

    if is_bracketed:
        raise UrlValidationError("Malformed IPv6 hostname.")

    candidate = raw_hostname.strip()
    if candidate.startswith(".") or ".." in candidate:
        raise UrlValidationError("Malformed hostname: empty domain label.")
    candidate = candidate.removesuffix(".")
    if not candidate:
        raise UrlValidationError("Malformed hostname: hostname cannot be empty.")

    if candidate.isascii():
        ascii_hostname = candidate.lower()
        labels = ascii_hostname.split(".")
        has_punycode = any(label.startswith("xn--") for label in labels)
        if has_punycode:
            try:
                unicode_hostname = idna.decode(ascii_hostname)
            except (idna.IDNAError, UnicodeError) as exc:
                raise UrlValidationError("Malformed punycode hostname.") from exc
            is_idn = True
        else:
            unicode_hostname = ascii_hostname
            is_idn = False
    else:
        try:
            ascii_hostname = idna.encode(candidate, uts46=True).decode("ascii").lower()
            unicode_hostname = idna.decode(ascii_hostname)
        except (idna.IDNAError, UnicodeError) as exc:
            raise UrlValidationError("Malformed internationalized domain name.") from exc
        labels = ascii_hostname.split(".")
        is_idn = True
        has_punycode = any(label.startswith("xn--") for label in labels)

    if len(ascii_hostname) > 253:
        raise UrlValidationError("Malformed hostname: exceeds maximum domain length of 253.")

    for label in labels:
        if not _ASCII_LABEL_RE.match(label):
            raise UrlValidationError("Malformed hostname: invalid domain label syntax.")

    if len(labels) == 1:
        if ascii_hostname != "localhost":
            raise UrlValidationError(
                "Malformed hostname: single-label hostnames other than 'localhost' are not supported."
            )
    else:
        tld = labels[-1]
        if len(tld) < 2 or (not tld.startswith("xn--") and not tld.isalpha()):
            raise UrlValidationError("Malformed hostname: invalid top-level domain.")

    return ascii_hostname, unicode_hostname, False, None, None, is_idn, has_punycode


def validate_and_normalize_url(
    raw_url: str, config: UrlAnalyzerConfig | None = None
) -> _ParsedUrlContext:
    """Validate a raw URL string and return normalized structural components."""
    active_config = config or UrlAnalyzerConfig()
    candidate_url, explicit_scheme = _prepare_candidate_url(raw_url, active_config)

    try:
        parsed = urllib.parse.urlsplit(candidate_url)
    except ValueError as exc:
        raise UrlValidationError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlValidationError(
            f"Unsupported URL scheme '{scheme}'. Only http and https are supported."
        )
    typed_scheme: Literal["http", "https"] = "https" if scheme == "https" else "http"

    if not parsed.netloc:
        raise UrlValidationError("Malformed URL: missing hostname.")
    if "\\" in parsed.netloc:
        raise UrlValidationError("Malformed URL: invalid backslash in authority.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise UrlValidationError("URLs with embedded credentials are not allowed.")

    if parsed.netloc.endswith(":") or parsed.netloc.endswith("]:"):
        raise UrlValidationError("Malformed URL: empty port number.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise UrlValidationError("Malformed URL: invalid port number.") from exc

    if port is not None and (port < 1 or port > 65535):
        raise UrlValidationError("Malformed URL: port must be between 1 and 65535.")

    raw_hostname = parsed.hostname
    if not raw_hostname:
        raise UrlValidationError("Malformed URL: missing hostname.")

    (
        ascii_hostname,
        unicode_hostname,
        is_ip,
        ip_version,
        ip_obj,
        is_idn,
        has_punycode,
    ) = _validate_and_normalize_hostname(raw_hostname, parsed.netloc)

    normalized_host_for_netloc = (
        f"[{ascii_hostname}]" if is_ip and ip_version == 6 else ascii_hostname
    )
    is_default_port = (typed_scheme == "http" and port == 80) or (
        typed_scheme == "https" and port == 443
    )
    effective_port = None if is_default_port else port
    normalized_netloc = (
        f"{normalized_host_for_netloc}:{effective_port}"
        if effective_port is not None
        else normalized_host_for_netloc
    )
    normalized_path = parsed.path if parsed.path else "/"
    normalized_url = urllib.parse.urlunsplit(
        (typed_scheme, normalized_netloc, normalized_path, parsed.query, parsed.fragment)
    )

    if len(normalized_url) > active_config.max_url_length:
        raise UrlValidationError(
            f"Normalized URL exceeds maximum allowed length of {active_config.max_url_length} characters."
        )

    return _ParsedUrlContext(
        normalized_url=normalized_url,
        scheme=typed_scheme,
        explicit_scheme=explicit_scheme,
        port=effective_port,
        ascii_hostname=ascii_hostname,
        unicode_hostname=unicode_hostname,
        is_ip=is_ip,
        ip_version=ip_version,
        ip_obj=ip_obj,
        is_idn=is_idn,
        has_punycode=has_punycode,
        path=normalized_path,
        query=parsed.query,
        fragment=parsed.fragment,
    )


def extract_domain_structure(hostname: str, is_ip: bool) -> DomainStructure:
    """Extract TLD, registered domain, and subdomain structure offline via tldextract."""
    if is_ip:
        return DomainStructure(
            labels=[],
            subdomains=[],
            domain_label=None,
            registered_domain=None,
            tld=None,
            effective_tld=None,
        )

    labels = hostname.split(".")
    if len(labels) == 1:
        return DomainStructure(
            labels=labels,
            subdomains=[],
            domain_label=labels[0],
            registered_domain=labels[0],
            tld=None,
            effective_tld=None,
        )

    ext = _OFFLINE_TLD_EXTRACT(hostname)
    if ext.domain and ext.suffix:
        effective_tld = ext.suffix
        tld = ext.suffix.split(".")[-1]
        domain_label = ext.domain
        registered_domain = f"{ext.domain}.{ext.suffix}"
        subdomains = ext.subdomain.split(".") if ext.subdomain else []
    else:
        # Fallback for custom/unlisted TLDs not in the bundled Public Suffix List.
        tld = labels[-1]
        two_label_suffix = ".".join(labels[-2:])
        if len(labels) >= 3 and two_label_suffix in COMMON_MULTI_LEVEL_SUFFIXES:
            effective_tld = two_label_suffix
            domain_label = labels[-3]
            registered_domain = ".".join(labels[-3:])
            subdomains = labels[:-3]
        else:
            effective_tld = tld
            domain_label = labels[-2]
            registered_domain = two_label_suffix
            subdomains = labels[:-2]

    return DomainStructure(
        labels=labels,
        subdomains=subdomains,
        domain_label=domain_label,
        registered_domain=registered_domain,
        tld=tld,
        effective_tld=effective_tld,
    )


def _detect_homograph_indicators(unicode_hostname: str) -> tuple[bool, list[str]]:
    """Check for confusable homograph characters or mixed Unicode scripts in hostname."""
    if not unicode_hostname or unicode_hostname.isascii():
        return False, []

    scripts: set[str] = set()
    has_confusable = False
    for ch in unicode_hostname:
        if ch in (".", "-") or ch.isdigit():
            continue
        if ch in _CONFUSABLE_HOMOGRAPH_CHARS:
            has_confusable = True
        name = unicodedata.name(ch, "")
        if name:
            scripts.add(name.split(" ", 1)[0])

    mixed_scripts = len(scripts) > 1
    non_latin_confusable = has_confusable or ("CYRILLIC" in scripts) or ("GREEK" in scripts)
    return (mixed_scripts or non_latin_confusable), sorted(scripts)


class URLAnalyzer:
    """Static URL analyzer extracting lexical, structural, and heuristic signals."""

    def __init__(self, config: UrlAnalyzerConfig | None = None) -> None:
        self.config = config or load_url_analyzer_config()

    def analyze(self, raw_url: str, *, include_risk_scoring: bool = True) -> UrlAnalysisResponse:
        """Analyze a URL statically without making any outbound network requests."""
        ctx = validate_and_normalize_url(raw_url, self.config)
        structure = extract_domain_structure(ctx.ascii_hostname, ctx.is_ip)

        url_entropy = calculate_shannon_entropy(ctx.normalized_url)
        hostname_entropy = calculate_shannon_entropy(ctx.ascii_hostname)
        path_and_query = (
            f"{ctx.path}?{ctx.query}" if ctx.query else ctx.path
        )
        path_entropy = (
            calculate_shannon_entropy(path_and_query)
            if path_and_query not in ("", "/")
            else 0.0
        )

        has_suspicious_tld = bool(
            structure.tld and structure.tld.lower() in self.config.suspicious_tlds
        )

        features = UrlFeatures(
            scheme=ctx.scheme,
            explicit_scheme=ctx.explicit_scheme,
            port=ctx.port,
            url_length=len(ctx.normalized_url),
            hostname_length=len(ctx.ascii_hostname),
            path_length=len(ctx.path),
            query_length=len(ctx.query),
            has_query=bool(ctx.query),
            has_fragment=bool(ctx.fragment),
            dot_count=ctx.ascii_hostname.count("."),
            hyphen_count=ctx.ascii_hostname.count("-"),
            digit_count=sum(1 for ch in ctx.ascii_hostname if ch.isdigit()),
            label_count=len(structure.labels),
            subdomain_count=len(structure.subdomains),
            subdomains=structure.subdomains,
            domain_label=structure.domain_label,
            registered_domain=structure.registered_domain,
            tld=structure.tld,
            effective_tld=structure.effective_tld,
            is_ip=ctx.is_ip,
            ip_version=ctx.ip_version,
            is_idn=ctx.is_idn,
            has_punycode=ctx.has_punycode,
            ascii_hostname=ctx.ascii_hostname,
            unicode_hostname=ctx.unicode_hostname,
            has_suspicious_tld=has_suspicious_tld,
            url_entropy=url_entropy,
            hostname_entropy=hostname_entropy,
            path_entropy=path_entropy,
        )

        evidence = self._build_evidence(ctx, structure, features)
        recommendations = self._build_recommendations(ctx, structure, features)
        limitations = self._build_limitations(ctx)

        return UrlAnalysisResponse(
            scan_id=f"scan_{uuid.uuid4().hex[:16]}",
            scan_type="url",
            normalized_url=ctx.normalized_url,
            hostname=ctx.ascii_hostname,
            features=features,
            risk_score=None,
            risk_level="inconclusive",
            classification="inconclusive",
            evidence=evidence,
            recommendations=recommendations,
            limitations=limitations,
        )

    def _build_evidence(
        self,
        ctx: _ParsedUrlContext,
        structure: DomainStructure,
        features: UrlFeatures,
    ) -> list[EvidenceItem]:
        """Generate non-conclusive, explainable evidence items from static signals."""
        items: list[EvidenceItem] = []

        if ctx.is_ip and ctx.ip_obj is not None:
            scope_notes: list[str] = []
            if ctx.ip_obj.is_private:
                scope_notes.append("private-range")
            if ctx.ip_obj.is_loopback:
                scope_notes.append("loopback")
            if ctx.ip_obj.is_reserved:
                scope_notes.append("reserved")
            scope_label = f" ({', '.join(scope_notes)})" if scope_notes else ""
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="ip_hostname",
                    title="Literal IP Address Hostname",
                    description=(
                        f"The URL uses a literal IPv{ctx.ip_version} address "
                        f"'{ctx.ascii_hostname}'{scope_label} instead of a domain name. "
                        "Literal IP hosts are occasionally used to evade domain-based "
                        "reputation checks, though they also occur in local development "
                        "and administrative tools; an IP hostname alone does not prove phishing."
                    ),
                    severity="medium",
                    source=ANALYZER_SOURCE,
                )
            )

        if ctx.is_idn or ctx.has_punycode:
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="idn_punycode",
                    title="Internationalized Domain Name / Punycode Detected",
                    description=(
                        f"The hostname resolves to ASCII punycode '{ctx.ascii_hostname}' "
                        f"(Unicode rendering: '{ctx.unicode_hostname}'). IDN/punycode "
                        "domains can legitimately serve non-ASCII scripts, but can also "
                        "be used in homograph lookalike attacks and should be inspected carefully."
                    ),
                    severity="medium",
                    source=ANALYZER_SOURCE,
                )
            )
            has_homograph, scripts = _detect_homograph_indicators(ctx.unicode_hostname)
            if has_homograph:
                items.append(
                    EvidenceItem(
                        id=_new_evidence_id(),
                        type="homograph_characters",
                        title="Confusable Homograph / Mixed-Script Characters",
                        description=(
                            f"The decoded Unicode hostname '{ctx.unicode_hostname}' contains "
                            f"confusable or mixed-script characters ({', '.join(scripts) or 'non-Latin'}), "
                            "which are commonly used to visually impersonate Latin brand domains."
                        ),
                        severity="high",
                        source=ANALYZER_SOURCE,
                    )
                )

        if features.has_suspicious_tld and structure.tld:
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="suspicious_tld",
                    title="Configurable Watchlist TLD Observed",
                    description=(
                        f"The top-level domain '.{structure.tld}' is in the configured "
                        "suspicious-TLD heuristic list because it is frequently abused in "
                        "phishing and spam campaigns. A TLD alone does not determine "
                        "whether a URL is malicious."
                    ),
                    severity="low",
                    source=ANALYZER_SOURCE,
                )
            )

        high_host_entropy = (
            features.hostname_length >= self.config.min_entropy_hostname_length
            and features.hostname_entropy >= self.config.high_hostname_entropy_threshold
        )
        high_url_entropy = (
            features.url_length >= self.config.min_entropy_url_length
            and features.url_entropy >= self.config.high_url_entropy_threshold
        )
        high_path_entropy = (
            features.path_length >= self.config.min_entropy_path_length
            and features.path_entropy >= self.config.high_path_entropy_threshold
        )
        if high_host_entropy or high_url_entropy or high_path_entropy:
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="high_entropy",
                    title="Elevated Character Entropy",
                    description=(
                        f"Observed Shannon entropy of {features.hostname_entropy} bits/char "
                        f"for the hostname, {features.path_entropy} bits/char for the path, "
                        f"and {features.url_entropy} bits/char for the full URL. "
                        "High randomness can appear in algorithmically generated domains or "
                        "obfuscated links, but is also common in CDNs, APIs, and tracking IDs; "
                        "entropy alone is not proof of phishing."
                    ),
                    severity="low",
                    source=ANALYZER_SOURCE,
                )
            )

        if features.subdomain_count >= self.config.high_subdomain_count_threshold:
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="excessive_subdomains",
                    title="Deep Subdomain Nesting",
                    description=(
                        f"The hostname contains {features.subdomain_count} subdomain levels "
                        f"under '{structure.registered_domain}'. Attackers sometimes place "
                        "trusted brand names in leftmost subdomains to disguise the true "
                        "registered domain."
                    ),
                    severity="low",
                    source=ANALYZER_SOURCE,
                )
            )

        if (
            features.url_length >= self.config.excessive_url_length_threshold
            or features.hostname_length >= self.config.excessive_hostname_length_threshold
        ):
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="excessive_length",
                    title="Excessive URL or Hostname Length",
                    description=(
                        f"The normalized URL length ({features.url_length} chars) or hostname "
                        f"length ({features.hostname_length} chars) is unusually long, which "
                        "is sometimes used to obscure the true destination domain in address bars."
                    ),
                    severity="low",
                    source=ANALYZER_SOURCE,
                )
            )

        if ctx.query:
            query_pairs = urllib.parse.parse_qsl(ctx.query, keep_blank_values=True)
            if (
                len(query_pairs) >= self.config.excessive_query_param_threshold
                or features.query_length >= self.config.excessive_query_length_threshold
            ):
                items.append(
                    EvidenceItem(
                        id=_new_evidence_id(),
                        type="excessive_query_params",
                        title="Excessive Query Parameters",
                        description=(
                            f"The URL carries {len(query_pairs)} query parameter(s) spanning "
                            f"{features.query_length} characters, which can indicate tracking, "
                            "obfuscation, or embedded redirect payloads."
                        ),
                        severity="low",
                        source=ANALYZER_SOURCE,
                    )
                )

            redirect_keys: list[str] = []
            for key, val in query_pairs:
                decoded_val = urllib.parse.unquote(val).strip().lower()
                if key.lower() in REDIRECT_PARAM_NAMES and (
                    decoded_val.startswith(("http://", "https://", "//"))
                    or "://" in decoded_val
                ):
                    redirect_keys.append(key)
            if redirect_keys:
                items.append(
                    EvidenceItem(
                        id=_new_evidence_id(),
                        type="redirect_query_param",
                        title="Embedded Redirect URL Parameter",
                        description=(
                            f"Query parameter(s) ({', '.join(dict.fromkeys(redirect_keys))}) "
                            "contain an embedded URL or protocol-relative redirect target, "
                            "which can be abused in open-redirect phishing chains."
                        ),
                        severity="medium",
                        source=ANALYZER_SOURCE,
                    )
                )

        if ctx.explicit_scheme and ctx.scheme == "http":
            items.append(
                EvidenceItem(
                    id=_new_evidence_id(),
                    type="unencrypted_scheme",
                    title="Unencrypted HTTP Scheme",
                    description=(
                        "The submitted URL explicitly specifies unencrypted 'http://' rather "
                        "than 'https://'. Lack of transport encryption is a general security "
                        "concern, not standalone evidence of phishing."
                    ),
                    severity="info",
                    source=ANALYZER_SOURCE,
                )
            )

        return items

    def _build_recommendations(
        self,
        ctx: _ParsedUrlContext,
        structure: DomainStructure,
        features: UrlFeatures,
    ) -> list[str]:
        """Return safe, practical next-step recommendations for analysts and users."""
        recommendations = [
            "Do not treat individual static heuristics as proof of phishing or safety; await multi-signal scoring.",
            "Avoid opening untrusted links directly in a primary browser session.",
        ]
        if structure.registered_domain and not ctx.is_ip:
            recommendations.append(
                f"Verify that the registered domain '{structure.registered_domain}' belongs to the expected organization."
            )
        if ctx.is_idn or ctx.has_punycode:
            recommendations.append(
                f"Inspect both the punycode ('{ctx.ascii_hostname}') and Unicode ('{ctx.unicode_hostname}') forms for lookalike characters."
            )
        if ctx.is_ip:
            recommendations.append(
                "Confirm whether direct IP access is expected for an internal or administrative service before interacting."
            )
        if features.has_suspicious_tld:
            recommendations.append(
                "Corroborate the domain with threat intelligence and organizational allowlists before making a block or allow decision."
            )
        return recommendations

    def _build_limitations(self, ctx: _ParsedUrlContext) -> list[str]:
        """Return transparent scope and capability limitations for static URL analysis."""
        limitations = [
            "Analysis is purely static and lexical; no DNS resolution, TLS inspection, WHOIS lookup, or outbound HTTP requests are performed.",
            "Domain and subdomain extraction uses tldextract's offline Public Suffix List snapshot with zero network calls.",
        ]
        if not ctx.explicit_scheme:
            limitations.append(
                f"Input omitted an explicit URL scheme and was normalized using default '{ctx.scheme}://'."
            )
        return limitations


_URL_EVIDENCE_WEIGHTS: dict[str, float] = {
    "info": 0.12,
    "low": 0.28,
    "medium": 0.50,
    "high": 0.78,
}


def _apply_conservative_url_scoring(response: UrlAnalysisResponse) -> UrlAnalysisResponse:
    """Combine static URL evidence, offline brand signals, and ML scorer via risk_engine."""
    from app.schemas.threat import EvidenceItem as ThreatEvidenceItem
    from app.services.brand_analyzer import analyze_brand
    from app.services.risk_engine import compute_risk_assessment
    from app.services.url_ml_scorer import score_url_ml, to_url_ml_evidence

    static_evidence = list(response.evidence)
    brand_items = analyze_brand(response.normalized_url)
    ml_pred = score_url_ml(response.normalized_url)

    # Merge brand signals into UrlAnalysisResponse.evidence for transparency
    merged_url_evidence = list(static_evidence)
    for b_ev in brand_items:
        merged_url_evidence.append(
            EvidenceItem(
                id=b_ev.id,
                type=b_ev.category,
                title=b_ev.category.replace("_", " ").title(),
                description=b_ev.detail,
                severity="high" if b_ev.weight >= 0.7 else ("medium" if b_ev.weight >= 0.4 else "low"),
                source="brand_analyzer",
            )
        )

    extra_limitations: list[str] = []
    if not ml_pred.available:
        extra_limitations.append(
            f"Offline URL ML model is unavailable ({ml_pred.error or 'missing artifact'}); "
            "returning an inconclusive assessment."
        )
        return response.model_copy(
            update={
                "evidence": merged_url_evidence,
                "risk_score": None,
                "risk_level": "inconclusive",
                "classification": "inconclusive",
                "confidence_score": None,
                "confidence_level": None,
                "model_probability": None,
                "limitations": list(dict.fromkeys([*response.limitations, *extra_limitations])),
            }
        )

    ml_prob = float(ml_pred.phishing_probability or 0.0)
    has_deterministic = bool(static_evidence) or bool(brand_items)

    # Never classify as safe solely because no static indicators were found.
    # Require low ML phishing probability AND zero static/brand indicators, or inconclusive on ambiguous ML-only band.
    if not has_deterministic:
        if 0.35 <= ml_prob < 0.65:
            extra_limitations.append(
                f"No deterministic static/brand indicators were found and ML phishing probability "
                f"({ml_prob:.2f}) is in the ambiguous range; returning an inconclusive result."
            )
            return response.model_copy(
                update={
                    "evidence": merged_url_evidence,
                    "risk_score": None,
                    "risk_level": "inconclusive",
                    "classification": "inconclusive",
                    "confidence_score": 0.25,
                    "confidence_level": "low",
                    "model_probability": round(ml_prob, 4),
                    "limitations": list(dict.fromkeys([*response.limitations, *extra_limitations])),
                }
            )
        if ml_prob < 0.35:
            low_score = round(ml_prob * 25.0)
            extra_limitations.append(
                "No static or brand indicators were observed and the offline ML model scored low phishing probability; "
                "live DNS/OSINT and page content were not inspected."
            )
            return response.model_copy(
                update={
                    "evidence": merged_url_evidence,
                    "risk_score": float(low_score),
                    "risk_level": "low",
                    "classification": "safe",
                    "confidence_score": 0.38,
                    "confidence_level": "low",
                    "model_probability": round(ml_prob, 4),
                    "limitations": list(dict.fromkeys([*response.limitations, *extra_limitations])),
                }
            )

    # Convert deterministic + brand + ML signals into ThreatEvidenceItem for risk_engine
    threat_items: list[ThreatEvidenceItem] = [
        ThreatEvidenceItem(
            id=ev.id,
            source="url",
            category=ev.type,
            detail=ev.description,
            weight=_URL_EVIDENCE_WEIGHTS.get(ev.severity, 0.25),
            indicator_only=True,
        )
        for ev in static_evidence
    ]
    threat_items.extend(brand_items)

    ml_evidence = to_url_ml_evidence(ml_pred)
    threat_items.extend(ml_evidence)
    for m_ev in ml_evidence:
        merged_url_evidence.append(
            EvidenceItem(
                id=m_ev.id,
                type=m_ev.category,
                title="Offline URL ML Classifier Signal",
                description=m_ev.detail,
                severity="medium",
                source="url_ml_scorer",
            )
        )

    risk_res = compute_risk_assessment(
        threat_items,
        checked_channels=["url", "brand"] if brand_items else ["url"],
        skipped_channels=["message", "qr", "screenshot"],
        external_reputation_status="not_checked",
        extra_limitations=extra_limitations,
    )

    if not has_deterministic:
        # ML-only high probability with zero static/brand indicators: never classify as malicious, cap as suspicious
        classification = "suspicious"
    elif risk_res.risk_score >= 65:
        classification = "malicious"
    elif risk_res.risk_score >= 30:
        classification = "suspicious"
    else:
        classification = "safe"

    return response.model_copy(
        update={
            "evidence": merged_url_evidence,
            "risk_score": float(risk_res.risk_score),
            "risk_level": risk_res.severity,
            "classification": classification,
            "confidence_score": risk_res.confidence_score,
            "confidence_level": risk_res.confidence_level,
            "model_probability": round(ml_prob, 4),
            "limitations": list(dict.fromkeys([*response.limitations, *risk_res.limitations])),
        }
    )


def analyze_url(
    raw_url: str,
    config: UrlAnalyzerConfig | None = None,
    *,
    include_risk_scoring: bool = True,
) -> UrlAnalysisResponse:
    """Convenience function to run static analysis and conservative scoring on a single URL."""
    base = URLAnalyzer(config=config).analyze(raw_url, include_risk_scoring=include_risk_scoring)
    if not include_risk_scoring:
        return base
    return _apply_conservative_url_scoring(base)
