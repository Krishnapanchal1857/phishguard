# Runbook: Provider / LLM outage, circuit breaker open, spend anomaly

**Alerts:** `PhishGuardProviderCircuitOpen`, `PhishGuardProviderErrorRateHigh`,
`PhishGuardLlmSpendAnomaly`

**Severity:** warning

## Context

External LLM and threat-intelligence providers are **optional** and disabled by
default (`*_ENABLED=false`). When enabled, each adapter must:

- honour circuit-breaker state and rate limits;
- return explicit `not_configured`, `disabled`, `rate_limited` or `error`
  outcomes rather than silently degrading;
- let deterministic analyzers (URL heuristics, header/SPF/DKIM/DMARC checks,
  attachment static inspection, QR decoding, reputation caches) continue to
  produce a verdict with clearly marked coverage gaps.

A provider problem must never be represented as "no threats found" or as a
connected provider.

## Triage

1. Identify the provider label on `phishguard_provider_requests_total` and
   `phishguard_provider_circuit_state` (0 closed, 1 half-open, 2 open).
2. Check the provider's public status page and your account quota/limits.
   - Rate limiting (429) → reduce concurrency for that adapter, confirm
     monthly quota, verify backoff honours `Retry-After`.
   - 401/403 → credential expired/revoked; rotate via secret manager per
     `key-rotation.md`, then confirm breaker closes.
   - 5xx/timeouts → provider incident; breaker should open and traffic should
     fall back to deterministic analysis only.
3. Confirm fallback behaviour in an investigation trace: the provider step is
   recorded as skipped/failed with a reason, and the report lists the missing
   signal as a coverage gap.
4. If credentials were never provisioned, the correct state is `not_configured`
   — verify the enable flag is `false` rather than "fixing" the error by
   pasting a key into a ConfigMap.

## Spend anomaly (`PhishGuardLlmSpendAnomaly`)

The alert threshold ($50/hour) is a placeholder — set it to your contracted
monthly budget divided appropriately.

1. Check `phishguard_llm_cost_usd_total` by provider/model/tool and the
   `phishguard_llm_tokens_total` counters.
2. Look for runaway loops (agent iterations hitting max steps), a single tenant
   consuming shared quota, or a misconfigured model.
3. Mitigation: lower per-org LLM budgets/quotas, disable LLM for the affected
   plan/tenant via configuration (do not edit code in prod), or set
   `LLM_ENABLED=false` as a kill switch — investigations continue with
   deterministic coverage gaps.
4. If abuse is suspected, review audit logs and rate limiting per organisation;
   never log prompt bodies that may contain sensitive user content.

## Security note

- Provider API keys live only in the Secret manager and are mounted only into
  the workloads that call the provider (`phishguard-worker-secrets` by default;
  the API only if synchronous calls exist). Never put provider keys in the
  ConfigMap, image, logs or tickets.
- If a key may have leaked, rotate immediately and follow
  `secret-exposure.md`.

## Close-out

- Error rate below 5% and breaker closed for 15 minutes, or a deliberate
  decision to keep the provider disabled documented in the incident record.
- If a provider remains disabled, confirm its coverage gap is expected and
  documented for users.
