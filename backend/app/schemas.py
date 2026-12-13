from datetime import datetime
import ipaddress
import re
from typing import Any, Literal, Optional
from urllib.parse import urlparse
from pydantic import BaseModel, Field, field_validator, model_validator

SafeIdentifier = str
OsFamilyLiteral = Literal["debian", "ubuntu", "rhel", "alpine", "windows", "macos"]
ActionTypeLiteral = Literal[
    "package_upgrade",
    "service_restart",
    "sysctl_param",
    "registry_hardening",
]
VexStatusLiteral = Literal["affected", "fixed", "not_affected", "under_investigation"]
RevisionStatusLiteral = Literal[
    "draft",
    "sandbox_passed",
    "sandbox_failed",
    "reviewed",
    "published",
    "deprecated",
]


class RemediationIntent(BaseModel):
    """Strict Stage 2 Pydantic schema preventing prompt-injected shell payloads."""

    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    os_family: OsFamilyLiteral
    action_type: ActionTypeLiteral
    package_name: str = Field(..., min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9._+-]+$")
    min_fixed_version: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9._+:~-]+$")
    service_name: Optional[str] = Field(
        default=None, max_length=128, pattern=r"^[a-zA-Z0-9._+-]+$"
    )
    sysctl_key: Optional[str] = Field(default=None, pattern=r"^[a-z0-9_.]+$")
    sysctl_value: Optional[str] = Field(default=None, pattern=r"^[0-9]+$")
    registry_path: Optional[str] = Field(
        default=None, max_length=256, pattern=r"^HKLM:\\[a-zA-Z0-9_\\-]+$"
    )
    registry_name: Optional[str] = Field(
        default=None, max_length=128, pattern=r"^[a-zA-Z0-9_]+$"
    )
    registry_value: Optional[str] = Field(default=None, pattern=r"^[0-9]+$")
    requires_reboot: bool = False

    @model_validator(mode="after")
    def validate_action_fields(self) -> "RemediationIntent":
        if self.action_type == "sysctl_param":
            if not self.sysctl_key or not self.sysctl_value:
                raise ValueError(
                    "sysctl_key and sysctl_value are required when action_type == 'sysctl_param'"
                )
        if self.action_type == "registry_hardening":
            if self.os_family != "windows":
                raise ValueError("registry_hardening is only permitted when os_family == 'windows'")
            if not self.registry_path or not self.registry_name or not self.registry_value:
                raise ValueError(
                    "registry_path, registry_name, and registry_value are required for registry_hardening"
                )
        return self


class PocReferenceOut(BaseModel):
    url: str
    repo: str
    stars: int
    verified: bool


class CveRecordOut(BaseModel):
    cve_id: str
    title: str
    description: str
    cvss_v3_score: float
    cvss_v3_vector: str
    cwe_ids: list[str]
    published_at: datetime
    modified_at: datetime


class ThreatSignalsOut(BaseModel):
    cve_id: str
    epss_score: float
    epss_percentile: float
    in_cisa_kev: bool
    kev_due_date: Optional[str]
    has_public_poc: bool
    poc_references: list[PocReferenceOut]
    composite_priority_score: float
    updated_at: datetime


class AffectedPackageOut(BaseModel):
    id: str
    cve_id: str
    ecosystem: str
    package_name: str
    vulnerable_range: str
    fixed_version: Optional[str]
    vendor_advisory_url: str
    vex_status: str


class SandboxExitCodesOut(BaseModel):
    detect_before: int
    fix: int
    detect_after: int
    idempotent: int


class ScriptArtifactOut(BaseModel):
    id: str
    revision_id: str
    script_role: str
    language: str
    content: str
    sha256_checksum: str
    cosign_signature: str
    sandbox_execution_log: str
    sandbox_exit_codes: SandboxExitCodesOut
    created_at: datetime


class RemediationRevisionOut(BaseModel):
    id: str
    cve_id: str
    parent_revision_id: Optional[str]
    revision_number: int
    os_family: str
    fix_type: str
    structured_intent: dict[str, Any]
    status: str
    reviewed_by: Optional[str]
    review_notes: Optional[str]
    created_at: datetime
    published_at: Optional[datetime]
    artifacts: list[ScriptArtifactOut]


class VendorAdvisorySourceOut(BaseModel):
    source: str
    advisory_id: str
    fetched_at: str
    raw_text: str
    structured_json: dict[str, Any]


class CveBundleOut(BaseModel):
    cve: CveRecordOut
    signals: ThreatSignalsOut
    affected_packages: list[AffectedPackageOut]
    advisories: list[VendorAdvisorySourceOut]
    revisions: list[RemediationRevisionOut]


class EcosystemOut(BaseModel):
    id: str
    label: str
    category: Literal["linux", "windows", "macos", "package_registry"]
    os_family: Optional[OsFamilyLiteral]
    package_manager: str
    cve_count: int


class AuditLogOut(BaseModel):
    id: int
    actor_id: str
    actor_label: str
    actor_ip: str
    action: str
    target_id: str
    cve_id: str
    diff_payload: dict[str, Any]
    created_at: datetime


class IntentUpdateRequest(BaseModel):
    structured_intent: RemediationIntent
    review_notes: str = ""


class ApproveRequest(BaseModel):
    actor_email: str = Field(..., min_length=3)
    yubikey_serial: str = Field(..., min_length=2)
    review_notes: str = ""


class RevokeRequest(BaseModel):
    reason: str = Field(..., min_length=3)


def _validate_safe_external_url(v: str) -> str:
    val = v.strip()
    if not val:
        return ""
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("vendor_advisory_url must use http:// or https://")
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "metadata.google.internal") or host.endswith(".local"):
        raise ValueError("Internal or metadata hostnames are not permitted (SSRF guard)")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("Private/loopback/link-local IPs are not permitted (SSRF guard)")
    except ValueError as exc:
        if "not permitted" in str(exc):
            raise
    return val


class IngestAdvisoryRequest(BaseModel):
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    title: str = Field(..., min_length=5)
    description: str = Field(..., min_length=10)
    cvss_v3_score: float = Field(..., ge=0.0, le=10.0)
    cvss_v3_vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    epss_score: float = Field(..., ge=0.0, le=1.0)
    in_cisa_kev: bool = False
    kev_due_date: Optional[str] = None
    ecosystem: str = Field(..., min_length=2)
    package_name: str = Field(..., pattern=r"^[a-zA-Z0-9._+-]+$")
    vulnerable_range: str
    fixed_version: str = Field(..., pattern=r"^[a-zA-Z0-9._+:~-]+$")
    os_family: OsFamilyLiteral
    service_name: Optional[str] = Field(default=None, pattern=r"^[a-zA-Z0-9._+-]+$")
    vendor_advisory_url: str = ""

    @field_validator("vendor_advisory_url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return _validate_safe_external_url(v)


class TrackUpstreamPackage(BaseModel):
    ecosystem: str = "NVD:Generic"
    package_name: str
    vulnerable_range: str = "Upstream record"
    fixed_version: Optional[str] = None
    vendor_advisory_url: str = ""

    @field_validator("vendor_advisory_url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return _validate_safe_external_url(v)


class TrackUpstreamRequest(BaseModel):
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    title: str
    description: str
    cvss_v3_score: float = 0.0
    cvss_v3_vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    cwe_ids: list[str] = Field(default_factory=list)
    epss_score: float = 0.0
    epss_percentile: float = 0.0
    in_cisa_kev: bool = False
    kev_due_date: Optional[str] = None
    affected_packages: list[TrackUpstreamPackage] = Field(default_factory=list)
    advisories: list[dict[str, Any]] = Field(default_factory=list)
    synthesize: bool = True

