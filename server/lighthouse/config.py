from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LIGHTHOUSE_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./lighthouse.db"
    # Shared secret agents use once to register and obtain their per-host token (for automation,
    # e.g. Ansible). Empty = disabled; the web UI creates short-lived install tokens instead.
    enrollment_key: str = ""
    # Optional bearer token with admin rights for scripts (curl, CVE importer). Empty = disabled.
    admin_token: str = ""
    # Max. decompressed request body size for scan uploads.
    max_body_bytes: int = 50 * 1024 * 1024
    sql_echo: bool = False

    # --- Browser sessions
    # Logged out after this many minutes without a request ...
    session_idle_minutes: int = 8 * 60
    # ... and after this many hours in any case.
    session_max_hours: int = 7 * 24
    # Secure flag of the session cookie. None = only if the request came in via https
    # (behind a reverse proxy start uvicorn with --proxy-headers --forwarded-allow-ips=...).
    cookie_secure: bool | None = None
    # Allow login with local username/password. With SSO only, local users can still be
    # created but cannot log in.
    local_login: bool = True

    # --- Microsoft Entra ID (OIDC). SSO is enabled when tenant id, client id and secret are set.
    entra_tenant_id: str = ""
    entra_client_id: str = ""
    entra_client_secret: str = ""
    # Public base URL of Lighthouse, e.g. https://lighthouse.example.org. The redirect URI
    # registered in Entra is <public_url>/api/v1/auth/entra/callback. Empty = from the request.
    public_url: str = ""
    # Where roles of SSO users come from:
    #  claims: Entra app roles (roles claim). Users without one of the roles below are refused.
    #  local:  managed in Lighthouse; unknown users get entra_default_role or are refused.
    entra_role_source: Literal["claims", "local"] = "local"
    entra_admin_role: str = "Lighthouse.Admin"
    entra_viewer_role: str = "Lighthouse.Viewer"
    # Role for Entra users logging in for the first time (only with role source "local").
    # Empty = only users an admin created beforehand can log in.
    entra_default_role: Literal["", "admin", "viewer"] = ""

    # --- CVE tracker (runs in lighthouse-worker)
    # Hours between CVE data syncs (OSV.dev, CISA KEV). 0 = only manually.
    cve_sync_hours: int = 6
    # OSV bulk data; can point to an internal mirror with the same layout.
    osv_url: str = "https://osv-vulnerabilities.storage.googleapis.com"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    # Download/parse directory for the OSV zip files (default: system temp dir). Ubuntu needs ~1 GB.
    cve_tmp_dir: str | None = None
    # Also report CVEs the distribution rates as irrelevant (Debian "unimportant", Ubuntu
    # "negligible"). Off: these would add thousands of findings per host.
    cve_include_negligible: bool = False

    # --- Network scan (optional, per host in the web interface)
    # Devices not seen for this many days are hidden (map, lists).
    network_stale_days: int = 7

    @property
    def entra_enabled(self) -> bool:
        return bool(self.entra_tenant_id and self.entra_client_id and self.entra_client_secret)


@lru_cache
def get_settings() -> Settings:
    return Settings()
