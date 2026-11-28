"""Static brand impersonation and domain-similarity analyzer.

Compares a normalized domain (and optional extracted text) against `brands` and
`brand_domains` database records (with fallback to `BRAND_SEEDS` when no DB
session is supplied) to detect:
  - Typosquatting via Levenshtein edit-distance similarity
  - Subdomain / label spoofing (e.g. `sbi-login.evil.com`, `paypal.verify.xyz`)
  - IDN homograph / punycode (`xn--`) lookalikes
  - Cross-channel text-to-domain brand mismatches

All returned `EvidenceItem` objects explicitly mark similarity as an analytical
indicator and never definitive proof of impersonation.
"""

from __future__ import annotations

import re
import urllib.parse
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

import idna
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Brand
from app.db.seed_brands import BRAND_SEEDS
from app.schemas.threat import EvidenceItem
from app.services.url_analyzer import extract_domain_structure

_CONFUSABLE_FOLD_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "ӏ": "l",
        "у": "y",
        "к": "k",
        "м": "m",
        "т": "t",
        "н": "h",
        "в": "b",
        "ԁ": "d",
        "ɡ": "g",
        "ո": "n",
    }
)


@dataclass(frozen=True)
class BrandRecord:
    """In-memory projection of `brands` + `brand_domains` for matching."""

    name: str
    domains: tuple[str, ...]
    keywords: tuple[str, ...]


def _new_ev_id() -> str:
    return f"ev_{uuid.uuid4().hex[:12]}"


def levenshtein_distance(a: str, b: str) -> int:
    """Compute classic Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    if len(a) < len(b):
        a, b = b, a

    previous_row = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        current_row = [i]
        for j, ch_b in enumerate(b, start=1):
            insertions = previous_row[j] + 1
            deletions = current_row[j - 1] + 1
            substitutions = previous_row[j - 1] + (0 if ch_a == ch_b else 1)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def damerau_levenshtein_distance(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein distance (adjacent transpositions cost 1)."""
    if a == b:
        return 0
    len_a, len_b = len(a), len(b)
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[len_a][len_b]


def _fold_confusables(value: str) -> str:
    folded = value.lower().translate(_CONFUSABLE_FOLD_MAP)
    return folded.replace("rn", "m").replace("vv", "w")


def load_brand_records(session: Session | None = None) -> list[BrandRecord]:
    """Load active brands and their official domains from DB or fallback seeds."""
    if session is not None:
        brands = session.scalars(select(Brand).where(Brand.is_active.is_(True))).all()
        if brands:
            records: list[BrandRecord] = []
            for brand in brands:
                domains = tuple(d.domain.strip().lower() for d in brand.domains if d.domain)
                keywords = tuple(
                    str(k).strip().lower() for k in (brand.keywords_json or []) if str(k).strip()
                )
                if domains or keywords:
                    records.append(
                        BrandRecord(
                            name=brand.name,
                            domains=domains,
                            keywords=keywords or (brand.name.lower(),),
                        )
                    )
            if records:
                return records

    return [
        BrandRecord(
            name=seed.name,
            domains=tuple(d.lower() for d in seed.domains),
            keywords=tuple(k.lower() for k in seed.keywords),
        )
        for seed in BRAND_SEEDS
    ]


def _normalize_domain_input(domain_or_url: str | None) -> tuple[str | None, str | None]:
    """Return (ascii_hostname, unicode_hostname) from a domain or URL without network I/O."""
    if not domain_or_url or not domain_or_url.strip():
        return None, None
    raw = domain_or_url.strip()
    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").strip().lower()
    else:
        candidate = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in candidate and not candidate.startswith("["):
            candidate = candidate.rsplit(":", 1)[0]
        host = candidate.strip("[]").lower()

    if not host:
        return None, None

    if host.isascii():
        ascii_host = host
        if "xn--" in ascii_host:
            try:
                unicode_host = idna.decode(ascii_host)
            except (idna.IDNAError, UnicodeError):
                unicode_host = ascii_host
        else:
            unicode_host = ascii_host
    else:
        unicode_host = host
        try:
            ascii_host = idna.encode(host, uts46=True).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError):
            ascii_host = host

    return ascii_host, unicode_host


def _is_official_domain(registered_domain: str | None, ascii_host: str, brand: BrandRecord) -> bool:
    reg = (registered_domain or "").lower()
    if reg and reg in brand.domains:
        return True
    return ascii_host in brand.domains


def analyze_brand(
    domain_or_url: str | None,
    *,
    extracted_text: str | None = None,
    session: Session | None = None,
    brand_records: Sequence[BrandRecord] | None = None,
) -> list[EvidenceItem]:
    """Compare a domain and optional text against brand records for impersonation indicators."""
    records = list(brand_records) if brand_records is not None else load_brand_records(session)
    ascii_host, unicode_host = _normalize_domain_input(domain_or_url)
    evidence: list[EvidenceItem] = []

    registered_domain: str | None = None
    domain_label: str | None = None
    subdomains: list[str] = []

    if ascii_host:
        is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ascii_host)) or ":" in ascii_host
        structure = extract_domain_structure(ascii_host, is_ip=is_ip)
        registered_domain = structure.registered_domain
        domain_label = structure.domain_label
        subdomains = structure.subdomains

    folded_host = _fold_confusables(unicode_host or ascii_host or "")
    folded_label = _fold_confusables(domain_label or "")
    is_idn_or_punycode = bool(
        ascii_host and ("xn--" in ascii_host or (unicode_host and unicode_host != ascii_host))
    )

    if ascii_host:
        subdomain_joined = ".".join(subdomains)
        subdomain_tokens = [tok for tok in re.split(r"[.-]+", subdomain_joined) if tok]

        for brand in records:
            if _is_official_domain(registered_domain, ascii_host, brand):
                continue

            official_labels = {
                extract_domain_structure(d, is_ip=False).domain_label
                for d in brand.domains
            }
            official_labels.discard(None)
            brand_tokens = {
                re.sub(r"[^a-z0-9]", "", kw) for kw in brand.keywords if len(kw) >= 3
            } | {lbl for lbl in official_labels if lbl and len(lbl) >= 3}

            # 1. IDN homograph lookalike check
            if is_idn_or_punycode and any(tok in folded_host for tok in brand_tokens):
                evidence.append(
                    EvidenceItem(
                        id=_new_ev_id(),
                        source="brand",
                        category="brand_homograph_lookalike",
                        detail=(
                            f"IDN/punycode hostname '{ascii_host}' (Unicode: '{unicode_host}') "
                            f"visually resembles '{brand.name}' after confusable folding. "
                            "This similarity is an indicator only and not definitive proof of impersonation."
                        ),
                        weight=0.85,
                        indicator_only=True,
                    )
                )
                continue

            # 2. Subdomain / hyphenated-label spoofing (e.g., sbi-login.evil.com, sbi.evil.com)
            spoof_hit = False
            for tok in brand_tokens:
                if tok in subdomain_tokens or (
                    domain_label and tok in domain_label.split("-") and domain_label != tok
                ):
                    spoof_hit = True
                    break
                if domain_label and len(tok) >= 4 and tok in domain_label and domain_label not in official_labels:
                    spoof_hit = True
                    break

            if spoof_hit:
                evidence.append(
                    EvidenceItem(
                        id=_new_ev_id(),
                        source="brand",
                        category="brand_subdomain_spoofing",
                        detail=(
                            f"Hostname '{ascii_host}' embeds a '{brand.name}' brand token "
                            f"outside official {brand.name} domains. Token presence is an indicator "
                            "only and not definitive proof of impersonation."
                        ),
                        weight=0.78,
                        indicator_only=True,
                    )
                )
                continue

            # 3. Typosquatting / Levenshtein edit-distance similarity on domain_label
            if domain_label:
                for target_label in official_labels:
                    if not target_label or len(target_label) < 4:
                        continue
                    max_dist = 1 if len(target_label) <= 6 else 2
                    dist = damerau_levenshtein_distance(domain_label, target_label)
                    folded_dist = damerau_levenshtein_distance(folded_label, target_label)
                    best_dist = min(dist, folded_dist)
                    if 0 < best_dist <= max_dist or (
                        folded_label == target_label and domain_label != target_label
                    ):
                        evidence.append(
                            EvidenceItem(
                                id=_new_ev_id(),
                                source="brand",
                                category="brand_typosquatting",
                                detail=(
                                    f"Domain label '{domain_label}' has edit distance {best_dist} "
                                    f"from official '{brand.name}' label '{target_label}' "
                                    f"(similarity indicator only; not definitive proof of impersonation)."
                                ),
                                weight=0.72 if best_dist <= 1 else 0.58,
                                indicator_only=True,
                            )
                        )
                        break

    # 4. Cross-channel text-to-domain brand mismatch
    if extracted_text and extracted_text.strip():
        lowered_text = extracted_text.lower()
        for brand in records:
            if ascii_host and _is_official_domain(registered_domain, ascii_host, brand):
                continue
            matched_kw = next(
                (
                    kw
                    for kw in brand.keywords
                    if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", lowered_text)
                ),
                None,
            )
            if matched_kw and ascii_host:
                evidence.append(
                    EvidenceItem(
                        id=_new_ev_id(),
                        source="brand",
                        category="brand_text_domain_mismatch",
                        detail=(
                            f"Extracted text references '{brand.name}' ('{matched_kw}') while "
                            f"hostname '{ascii_host}' is not an official {brand.name} domain. "
                            "This mismatch is an indicator only and not definitive proof of impersonation."
                        ),
                        weight=0.75,
                        indicator_only=True,
                    )
                )

    return evidence
