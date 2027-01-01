"""Application settings (owned by backend-core).

All configuration is loaded from environment variables (and optional `.env` files at the
repository root / backend directory). Environment variables always take precedence.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent

LOCAL_OR_TEST_ENVS = frozenset({"local", "test", "testing", "development", "dev"})


class Settings(BaseSettings):
    """Validated runtime configuration.

    Fields mirror `.env.example` and `docs/10-implementation-contract.md` §2.1. Optional
    tri-state booleans (``None`` = derive from ``app_env``) keep local/test ergonomic
    without weakening production defaults.
    """

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Application ---------------------------------------------------------
    app_name: str = "PhishGuard AI"
    app_env: str = "local"
    api_base_url: str = "http://localhost:8000"
    frontend_base_url: str = "http://localhost:3000"
    cors_allowed_origins: str = "http://localhost:3000"
    log_level: str = "INFO"
    default_timezone: str = "UTC"
    trust_proxy_headers: bool = False

    # --- Database ------------------------------------------------------------
    database_url: str = ""
    database_migration_url: str = ""

    # --- Authentication and cryptography -------------------------------------
    auth_jwt_private_key_b64: str = ""
    auth_jwt_public_key_b64: str = ""
    auth_jwt_key_id: str = "local-dev-1"
    auth_jwt_algorithm: str = "EdDSA"
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_days: int = 14
    api_key_hash_pepper: str = ""
    password_pepper: str = ""
    mfa_encryption_key: str = ""
    internal_service_token: str = ""
    auth_dev_return_tokens: bool | None = None
    require_privileged_mfa: bool | None = None
    auth_cookie_secure: bool | None = None
    argon2_time_cost: int = 2
    argon2_memory_cost_kib: int = 19456
    argon2_parallelism: int = 1
    invitation_ttl_hours: int = 168
    verification_token_ttl_hours: int = 24
    password_reset_ttl_minutes: int = 30

    # --- Rate limits (requests per minute unless stated) ----------------------
    rate_limit_enabled: bool = True
    rate_limit_use_redis: bool = False
    redis_url: str = "redis://localhost:6379/0"
    rate_limit_register_per_minute: int = 20
    rate_limit_login_per_minute: int = 30
    rate_limit_verify_email_per_minute: int = 30
    rate_limit_resend_verification_per_minute: int = 10
    rate_limit_password_reset_per_minute: int = 10
    rate_limit_refresh_per_minute: int = 120
    rate_limit_step_up_per_minute: int = 20
    rate_limit_mfa_verify_per_minute: int = 20
    login_failed_account_limit: int = 10
    login_failed_account_window_seconds: int = 900

    # --- Budgets and limits ----------------------------------------------------
    investigation_max_plan_rounds: int = 3
    investigation_max_tasks: int = 24
    investigation_max_tool_calls: int = 60
    investigation_max_concurrency: int = 6
    investigation_quick_deadline_seconds: int = 300
    investigation_deep_deadline_seconds: int = 900
    investigation_llm_input_token_limit: int = 24000
    investigation_llm_output_token_limit: int = 4000
    investigation_llm_cost_limit_usd: float = 0.50
    investigation_execution_mode: str | None = None
    upload_max_file_mb: int = 25
    upload_max_email_mb: int = 10
    upload_max_qr_mb: int = 5
    max_json_body_bytes: int = 1_048_576

    # --- Monthly usage quotas (advisory counters; no billing in v1) -----------
    usage_monthly_investigation_limit: int = 1000
    usage_monthly_tool_call_limit: int = 50000
    usage_monthly_provider_lookup_limit: int = 10000
    usage_monthly_llm_tokens_limit: int = 1_000_000

    # --- Retention defaults (days) ---------------------------------------------
    retention_raw_artifact_days: int = 30
    retention_evidence_days: int = 180
    retention_agent_execution_days: int = 180
    retention_scan_history_days: int = 180
    retention_approval_action_days: int = 730
    retention_audit_log_days: int = 365
    retention_notification_days: int = 90
    retention_campaign_days: int = 365
    deletion_grace_days: int = 30

    # --- Sandbox services --------------------------------------------------------
    sandbox_fetch_url: str = "http://sandbox-fetch:8100"
    sandbox_file_url: str = "http://sandbox-file:8200"
    sandbox_qr_url: str = "http://sandbox-qr:8300"
    sandbox_egress_proxy_url: str = "http://egress-proxy:3128"
    sandbox_request_timeout_seconds: int = 30
    sandbox_max_response_bytes: int = 2097152

    # --- LLM provider (optional; disabled by default) ----------------------------
    llm_enabled: bool = False
    llm_provider: str = "openai"
    llm_model: str = ""
    llm_prompt_template_version: str = "unset"
    llm_content_policy: str = "redacted_metadata_only"
    llm_monthly_org_budget_usd: float = 25.0
    openai_api_key: str = ""

    # --- Threat intelligence and network data (all disabled by default) ----------
    ti_enabled: bool = False
    virustotal_enabled: bool = False
    virustotal_api_key: str = ""
    urlhaus_enabled: bool = False
    urlhaus_auth_key: str = ""
    phishtank_enabled: bool = False
    phishtank_app_key: str = ""
    google_web_risk_enabled: bool = False
    google_web_risk_project_id: str = ""
    google_application_credentials: str = ""
    abuseipdb_enabled: bool = False
    abuseipdb_api_key: str = ""
    openphish_enabled: bool = False
    openphish_api_key: str = ""
    rdap_enabled: bool = False
    rdap_bootstrap_url: str = "https://data.iana.org/rdap/dns.json"
    dns_enabled: bool = False
    dns_resolver_url: str = ""

    # --- Email delivery ------------------------------------------------------------
    email_provider: str = ""
    email_from: str = "no-reply@phishguard.local"
    smtp_host: str = ""
    smtp_port: int = 1025
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = False
    smtp_timeout_seconds: int = 10

    # --- Object storage ----------------------------------------------------------
    storage_backend: str = "local"
    artifact_local_dir: str = ""
    s3_endpoint_url: str = ""
    s3_region: str = "us-east-1"
    s3_bucket_artifacts: str = ""
    s3_force_path_style: bool = False
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_presign_ttl_seconds: int = 300

    # --- Queue -------------------------------------------------------------------
    celery_enabled: bool = False
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # --- Derived helpers ---------------------------------------------------------
    @property
    def normalized_env(self) -> str:
        return (self.app_env or "local").strip().lower()

    @property
    def is_local_or_test(self) -> bool:
        return self.normalized_env in LOCAL_OR_TEST_ENVS

    @property
    def is_production(self) -> bool:
        return not self.is_local_or_test

    @property
    def dev_return_tokens(self) -> bool:
        if self.auth_dev_return_tokens is not None:
            return bool(self.auth_dev_return_tokens) and self.is_local_or_test
        return self.is_local_or_test

    @property
    def privileged_mfa_required(self) -> bool:
        if self.require_privileged_mfa is not None:
            return bool(self.require_privileged_mfa)
        return not self.is_local_or_test

    @property
    def cookie_secure(self) -> bool:
        if self.auth_cookie_secure is not None:
            return bool(self.auth_cookie_secure)
        return not self.is_local_or_test

    @property
    def resolved_execution_mode(self) -> str:
        if self.investigation_execution_mode:
            return self.investigation_execution_mode.strip().lower()
        env = self.normalized_env
        if env in {"test", "testing"}:
            return "inline"
        if self.is_local_or_test:
            return "background"
        return "celery"

    @property
    def resolved_email_provider(self) -> str:
        provider = (self.email_provider or "").strip().lower()
        if provider:
            return provider
        return "outbox" if self.is_local_or_test else "smtp"

    @property
    def cors_origins(self) -> list[str]:
        raw = (self.cors_allowed_origins or "").replace("\n", ",")
        return [o.strip().rstrip("/") for o in raw.split(",") if o.strip() and o.strip() != "*"]

    @property
    def artifact_dir_path(self) -> Path:
        raw = (self.artifact_local_dir or "").strip()
        if not raw:
            return BACKEND_DIR / ".data" / "artifacts"
        path = Path(raw)
        if path.is_absolute():
            return path
        if raw.replace("\\", "/").startswith("backend/"):
            return REPO_ROOT / path
        return BACKEND_DIR / path

    @property
    def secure_cookies(self) -> bool:
        return self.cookie_secure

    def provider_enabled(self, provider_key: str) -> bool:
        """Whether the deployment has enabled a given integration provider platform-side."""
        mapping = {
            "virustotal": self.virustotal_enabled,
            "urlhaus": self.urlhaus_enabled,
            "phishtank": self.phishtank_enabled,
            "google_web_risk": self.google_web_risk_enabled,
            "abuseipdb": self.abuseipdb_enabled,
            "openphish": self.openphish_enabled,
            "rdap": self.rdap_enabled,
            "dns": self.dns_enabled,
        }
        return bool(mapping.get(provider_key, False))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()
