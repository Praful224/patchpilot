from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Cve(Base):
    __tablename__ = "cves"

    cve_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    cvss_v3_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cvss_v3_vector: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    cwe_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    advisories: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    modified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    signals: Mapped["ThreatSignal"] = relationship(
        back_populates="cve", uselist=False, cascade="all, delete-orphan"
    )
    affected_packages: Mapped[list["AffectedPackage"]] = relationship(
        back_populates="cve", cascade="all, delete-orphan"
    )
    revisions: Mapped[list["RemediationRevision"]] = relationship(
        back_populates="cve",
        cascade="all, delete-orphan",
        order_by="RemediationRevision.revision_number",
    )


class ThreatSignal(Base):
    __tablename__ = "threat_signals"

    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cves.cve_id", ondelete="CASCADE"), primary_key=True
    )
    epss_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    epss_percentile: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    in_cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    has_public_poc: Mapped[bool] = mapped_column(Boolean, default=False)
    poc_references: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    composite_priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    cve: Mapped["Cve"] = relationship(back_populates="signals")


class AffectedPackage(Base):
    __tablename__ = "affected_packages"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cves.cve_id", ondelete="CASCADE"), nullable=False, index=True
    )
    ecosystem: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    vulnerable_range: Mapped[str] = mapped_column(Text, nullable=False)
    fixed_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vendor_advisory_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    vex_status: Mapped[str] = mapped_column(String(32), nullable=False, default="affected")

    cve: Mapped["Cve"] = relationship(back_populates="affected_packages")


class RemediationRevision(Base):
    __tablename__ = "remediation_revisions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cves.cve_id", ondelete="CASCADE"), nullable=False, index=True
    )
    parent_revision_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    os_family: Mapped[str] = mapped_column(String(32), nullable=False)
    fix_type: Mapped[str] = mapped_column(String(32), nullable=False)
    structured_intent: Mapped[dict] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    reviewed_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    cve: Mapped["Cve"] = relationship(back_populates="revisions")
    artifacts: Mapped[list["ScriptArtifact"]] = relationship(
        back_populates="revision", cascade="all, delete-orphan"
    )


class ScriptArtifact(Base):
    __tablename__ = "script_artifacts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    revision_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("remediation_revisions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    script_role: Mapped[str] = mapped_column(String(16), nullable=False)
    language: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    cosign_signature: Mapped[str] = mapped_column(Text, nullable=False)
    sandbox_execution_log: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sandbox_exit_codes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    revision: Mapped["RemediationRevision"] = relationship(back_populates="artifacts")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_label: Mapped[str] = mapped_column(Text, nullable=False)
    actor_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(20), nullable=False)
    diff_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
