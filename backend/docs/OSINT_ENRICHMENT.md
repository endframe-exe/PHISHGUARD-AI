# PhishGuard AI — Passive OSINT Enrichment Engine

The OSINT enrichment engine ([`app/services/osint_enrichment.py`](../app/services/osint_enrichment.py)) extends `POST /api/investigate` with modular, strictly passive threat-intelligence lookups.

## Functioning Providers

| Provider | What It Collects | Default State | Notes & Safety Invariants |
| --- | --- | --- | --- |
| `rdap` | Creation date, updated date, registrar, registration status, nameservers, domain age | Enabled | New registration (`<= 30` days) is a supporting risk indicator (`rdap_newly_registered_domain`), never automatic proof of phishing. |
| `dns` | `A`, `AAAA`, `MX`, `NS`, `TXT` records via DNS-over-HTTPS JSON API | Enabled | Strict timeout and graceful partial/full failure handling. |
| `crtsh` | Certificate count, issuers, related SAN domains, latest `not_before` | Enabled | Explicitly notes that shared hosting or shared TLS certificates do not prove common ownership. |
| `urlhaus` | Passive URL threat database match (`ok` / `no_results`, threat type, tags) | Enabled | Queries URLhaus passive database; does not visit or submit target URLs to crawlers. |
| `virustotal` | VirusTotal v3 passive URL report (`GET /urls/{id}`) | Enabled (requires key) | Never submits target URLs for active scanning; skips gracefully if `VIRUSTOTAL_API_KEY` is unset. |
| `openphish` | Public OpenPhish text feed exact URL match | Disabled (`false`) | Opt-in via `PHISHGUARD_OSINT_OPENPHISH_ENABLED=true`. |

## Standardized Evidence Format

Every provider returns an `OsintObservation` ([`app/schemas/osint.py`](../app/schemas/osint.py)) containing:
- `provider`, `indicator`, `value`, `source`, `observation_timestamp`, `status` (`matched` | `no_match` | `unavailable` | `error` | `unknown`), `confidence`, `limitations`.
- A failed or unavailable lookup (`unavailable`, `error`, `unknown`) **never** becomes a safe verdict and always records an explicit entry in `limitations`.

## Configuration Instructions (`backend/.env`)

```env
# Master switch & per-provider toggles
PHISHGUARD_OSINT_ENABLED=true
PHISHGUARD_OSINT_RDAP_ENABLED=true
PHISHGUARD_OSINT_DNS_ENABLED=true
PHISHGUARD_OSINT_CRTSH_ENABLED=true
PHISHGUARD_OSINT_URLHAUS_ENABLED=true
PHISHGUARD_OSINT_VIRUSTOTAL_ENABLED=true
PHISHGUARD_OSINT_OPENPHISH_ENABLED=false

# Reliability controls
PHISHGUARD_OSINT_TIMEOUT_SECONDS=3.0
PHISHGUARD_OSINT_CACHE_TTL_SECONDS=300
PHISHGUARD_OSINT_RATE_LIMIT_PER_MINUTE=30

# Backend-only API keys (never exposed to frontend/extension or logs)
VIRUSTOTAL_API_KEY=your_virustotal_v3_key
URLHAUS_AUTH_KEY=optional_abuse_ch_auth_key
```
