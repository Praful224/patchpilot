"use client";

import { useState } from "react";
import {
  Cpu,
  Database,
  Globe,
  KeyRound,
  Lock,
  Network,
  Server,
  Shield,
  Terminal,
} from "lucide-react";

const PIPELINE_STAGES = [
  {
    stage: "Stage 1",
    title: "Trigger & Context Assembly",
    zone: "Zone 1: Core Plane",
    summary:
      "Triggers automatically when a CVE enters CISA KEV, EPSS > 0.50, or a verified PoC appears. Fetches raw vendor advisory text alongside structured JSON from Ubuntu UCT, Red Hat CSAF, and OSV.dev.",
    code: `Trigger: in_cisa_kev == True OR epss_score >= 0.50
Sources: NVD 2.0 + OSV.dev + Ubuntu UCT + Red Hat CSAF`,
  },
  {
    stage: "Stage 2",
    title: "Constrained LLM Extraction (Pydantic)",
    zone: "Zone 1: Synthesis Engine",
    summary:
      "To neutralize indirect prompt injection and LLM hallucinations, the LLM never generates Bash/PowerShell code. It extracts strictly typed parameters into RemediationIntent with regex-enforced SafeIdentifier & SafeVersion bounds.",
    code: `SafeIdentifier = constr(pattern=r"^[a-zA-Z0-9._+-]+$", max_length=128)
SafeVersion = constr(pattern=r"^[a-zA-Z0-9.+:~-]+$", max_length=64)`,
  },
  {
    stage: "Stage 3",
    title: "Deterministic Vendor Cross-Check Gate",
    zone: "Zone 1: Policy Engine",
    summary:
      "Cross-checks package_name against ground-truth affected_packages, confirms min_fixed_version >= official fixed_version, and validates sysctl_key against an explicit security allowlist. Halts to manual triage on mismatch.",
    code: `assert pkg in affected_packages[cve_id]
assert version_gte(intent.min_fixed_version, vendor.fixed_version)
assert sysctl_key in SYSCTL_ALLOWLIST if action == "sysctl_param"`,
  },
  {
    stage: "Stage 4",
    title: "Deterministic Jinja2 Template Rendering",
    zone: "Zone 1: Template Renderer",
    summary:
      "Renders hardened Bash (set -euo pipefail) or PowerShell artifacts using native distro comparators (dpkg --compare-versions, rpm.labelCompare, apk version) and config backups.",
    code: `dpkg --compare-versions "$CURRENT_VER" ge "$MIN_VER"
apt-get install -y --only-upgrade -o Dpkg::Options::="--force-confold" "$PKG"`,
  },
  {
    stage: "Stage 5",
    title: "4-Stage Firecracker MicroVM Verification",
    zone: "Zone 2: Isolated Sandbox",
    summary:
      "Boots an ephemeral Firecracker MicroVM over point-to-point WireGuard with zero default route. All egress passes through a Squid domain allowlist proxy (blocking RFC1918 & C2 hosts) across 4 sequential test stages.",
    code: `1. ./detect.sh (unpatched) -> exit 1 (Vulnerable)
2. ./fix.sh    (unpatched) -> exit 0 (Success)
3. ./detect.sh (patched)   -> exit 0 (Clean)
4. ./fix.sh    (re-run)    -> exit 0 (Idempotent)`,
  },
  {
    stage: "Stage 6",
    title: "WebAuthn MFA Review & Cosign Signing",
    zone: "Zone 3: Signing & Edge",
    summary:
      "Human reviewer inspects the 4-pane console (authenticated via OIDC + hardware FIDO2/WebAuthn). Approving generates SHA-256 + detached Ed25519/ECDSA-P256 signature via Vault Transit / AWS KMS and publishes to Cloudflare Edge.",
    code: `X-PatchPilot-Signature: MEUCIQ...==
POST /api/v1/revisions/{id}/approve -> audit_logs (immutable)`,
  },
];

const SCHEMA_TABLES = [
  {
    name: "cves",
    purpose: "Core vulnerability record with PG16 generated TSVECTOR full-text search index.",
    columns: ["cve_id (PK)", "description", "cvss_v3_score", "cvss_v3_vector", "cwe_ids[]", "search_vector (GIN)"],
  },
  {
    name: "threat_signals",
    purpose: "EPSS score/percentile, CISA KEV mandate, PoC URLs/metadata (never raw payloads), composite risk score.",
    columns: ["cve_id (PK/FK)", "epss_score", "in_cisa_kev", "kev_due_date", "poc_references (JSONB)", "composite_priority_score"],
  },
  {
    name: "affected_packages",
    purpose: "Package-first mapping replacing legacy CPE-only matching; tracks OSV ecosystems & VEX status.",
    columns: ["id (UUID)", "cve_id (FK)", "ecosystem", "package_name", "vulnerable_range", "fixed_version", "vex_status"],
  },
  {
    name: "remediation_revisions",
    purpose: "Append-only immutable remediation intent history with parent_revision_id lineage.",
    columns: ["id (UUID)", "cve_id (FK)", "parent_revision_id", "revision_number", "structured_intent (JSONB)", "status"],
  },
  {
    name: "script_artifacts",
    purpose: "Rendered detect/fix/verify/rollback artifacts with SHA-256, Cosign signature, and MicroVM logs.",
    columns: ["id (UUID)", "revision_id (FK)", "script_role", "sha256_checksum", "cosign_signature", "sandbox_exit_codes (JSONB)"],
  },
  {
    name: "audit_logs",
    purpose: "Tamper-evident ledger of approvals, intent JSON edits, artifact revocations, and sandbox halts.",
    columns: ["id (BIGSERIAL)", "actor_id", "actor_ip (INET)", "action", "target_id", "diff_payload (JSONB)"],
  },
];

export default function ArchitecturePage() {
  const [activeStage, setActiveStage] = useState(0);

  return (
    <div className="space-y-8">
      <div className="space-y-2 border-b border-[#d6d6d0] pb-6">
        <span className="text-xs font-mono text-[#f26430] uppercase tracking-wider font-semibold">
          Production Blueprint v1.0
        </span>
        <h1
          className="text-3xl sm:text-4xl font-bold text-[#141413] tracking-tight"
          style={{ fontFamily: "var(--font-display)" }}
        >
          Three-Zone Zero-Trust Architecture &amp; Pipeline
        </h1>
        <p className="text-sm text-[#575752] max-w-3xl">
          Strict blast-radius segmentation separating external feed ingestion &amp; state (Zone 1),
          ephemeral Firecracker MicroVM execution (Zone 2), and cryptographically signed Edge delivery (Zone 3).
        </p>
      </div>

      {/* 3 Trust Zones */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-[#18181b] bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-white px-2.5 py-0.5 rounded bg-[#3b82f6]">
              ZONE 1: CORE DATA PLANE
            </span>
            <Server className="w-5 h-5 text-[#3b82f6]" />
          </div>
          <h2
            className="text-lg font-bold text-[#141413]"
            style={{ fontFamily: "var(--font-display)" }}
          >
            Ingestion, Normalizer &amp; Synthesis
          </h2>
          <ul className="space-y-2 text-xs text-[#575752]">
            <li className="flex items-start gap-2">
              <Database className="w-4 h-4 text-[#3b82f6] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">PostgreSQL 16+</strong> primary source of truth with{" "}
                <code className="font-mono text-[#141413]">pg_trgm</code> FTS and{" "}
                <code className="font-mono text-[#141413]">JSONB</code> append-only revisions.
              </span>
            </li>
            <li className="flex items-start gap-2">
              <Network className="w-4 h-4 text-[#3b82f6] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Celery + Redis</strong> outbound-only TLS workers pulling NVD 2.0, CISA KEV, FIRST EPSS, OSV.dev, Ubuntu UCT, Red Hat CSAF.
              </span>
            </li>
            <li className="flex items-start gap-2">
              <Lock className="w-4 h-4 text-[#3b82f6] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Synthesis Engine</strong>: LLM → Pydantic{" "}
                <code className="font-mono text-[#141413]">RemediationIntent</code> → Vendor Cross-Check → Jinja2.
              </span>
            </li>
          </ul>
          <div className="pt-2 border-t border-[#e4e4de] text-[11px] font-mono text-[#575752]">
            Bridge to Zone 2: mTLS over WireGuard VPN
          </div>
        </div>

        <div className="rounded-xl border border-[#18181b] bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-[#141413] px-2.5 py-0.5 rounded bg-[#f4b728]">
              ZONE 2: ISOLATED SANDBOX HOST
            </span>
            <Cpu className="w-5 h-5 text-[#f26430]" />
          </div>
          <h2
            className="text-lg font-bold text-[#141413]"
            style={{ fontFamily: "var(--font-display)" }}
          >
            Firecracker MicroVMs &amp; Egress Guard
          </h2>
          <ul className="space-y-2 text-xs text-[#575752]">
            <li className="flex items-start gap-2">
              <Shield className="w-4 h-4 text-[#f26430] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Bare-Metal / Nested-Virt</strong> running Firecracker / Kata MicroVMs with dedicated ephemeral kernels.
              </span>
            </li>
            <li className="flex items-start gap-2">
              <Terminal className="w-4 h-4 text-[#f26430] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">4-Stage Test Harness</strong>: Pre-check (1) → Fix (0) → Post-check (0) → Idempotency (0).
              </span>
            </li>
            <li className="flex items-start gap-2">
              <Network className="w-4 h-4 text-[#f26430] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Squid Allowlist Proxy</strong>: Blocks RFC1918 &amp; C2 hosts; terminates VM on unauthorized egress.
              </span>
            </li>
          </ul>
          <div className="pt-2 border-t border-[#e4e4de] text-[11px] font-mono text-[#575752]">
            Zero Internet Default Route • Ephemeral Rootfs
          </div>
        </div>

        <div className="rounded-xl border border-[#18181b] bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-white px-2.5 py-0.5 rounded bg-[#22b565]">
              ZONE 3: EDGE &amp; DELIVERY
            </span>
            <Globe className="w-5 h-5 text-[#22b565]" />
          </div>
          <h2
            className="text-lg font-bold text-[#141413]"
            style={{ fontFamily: "var(--font-display)" }}
          >
            KMS Signing, Edge CDN &amp; VEX
          </h2>
          <ul className="space-y-2 text-xs text-[#575752]">
            <li className="flex items-start gap-2">
              <KeyRound className="w-4 h-4 text-[#22b565] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Cosign / Vault Transit</strong> Ed25519 &amp; ECDSA-P256 detached signatures (<code className="font-mono text-[#141413]">X-PatchPilot-Signature</code>).
              </span>
            </li>
            <li className="flex items-start gap-2">
              <Globe className="w-4 h-4 text-[#22b565] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Cloudflare WAF + CDN</strong> fronting public CVE APIs (<code className="font-mono text-[#141413]">/api/v1/cves</code>).
              </span>
            </li>
            <li className="flex items-start gap-2">
              <Network className="w-4 h-4 text-[#22b565] shrink-0 mt-0.5" />
              <span>
                <strong className="text-[#141413]">Enterprise Feeds</strong>: OpenVEX / CycloneDX VEX, Slack webhooks, Prometheus staleness alerts.
              </span>
            </li>
          </ul>
          <div className="pt-2 border-t border-[#e4e4de] text-[11px] font-mono text-[#575752]">
            CI/CD Verifiable Prior to Execution
          </div>
        </div>
      </section>

      {/* Interactive 6-Stage Remediation Pipeline */}
      <section className="rounded-xl border border-[#d6d6d0] bg-white p-5 space-y-4">
        <h2
          className="text-lg font-bold text-[#141413]"
          style={{ fontFamily: "var(--font-display)" }}
        >
          Zero-Trust Remediation Pipeline Walkthrough
        </h2>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
          {PIPELINE_STAGES.map((s, idx) => (
            <button
              key={s.stage}
              onClick={() => setActiveStage(idx)}
              className={`text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                activeStage === idx
                  ? "bg-[#141413] border-[#141413] text-white"
                  : "bg-[#f5f5f2] border-[#d6d6d0] text-[#575752] hover:border-[#141413] hover:text-[#141413]"
              }`}
            >
              <div className="text-[10px] font-mono uppercase opacity-75">{s.stage}</div>
              <div className="text-xs font-semibold mt-1 line-clamp-2">{s.title}</div>
            </button>
          ))}
        </div>

        <div className="rounded-lg border border-[#d6d6d0] bg-[#fafaf7] p-4 grid grid-cols-1 lg:grid-cols-2 gap-4 items-center">
          <div className="space-y-2">
            <div className="text-xs font-mono text-[#f26430] font-semibold">
              {PIPELINE_STAGES[activeStage].stage} — {PIPELINE_STAGES[activeStage].zone}
            </div>
            <h3 className="text-base font-bold text-[#141413]">
              {PIPELINE_STAGES[activeStage].title}
            </h3>
            <p className="text-sm text-[#575752] leading-relaxed">
              {PIPELINE_STAGES[activeStage].summary}
            </p>
          </div>
          <pre className="rounded-lg bg-[#141413] p-4 text-xs font-mono text-[#a7f3d0] overflow-x-auto">
            {PIPELINE_STAGES[activeStage].code}
          </pre>
        </div>
      </section>

      {/* PostgreSQL 16+ Schema */}
      <section className="space-y-3">
        <h2
          className="text-lg font-bold text-[#141413]"
          style={{ fontFamily: "var(--font-display)" }}
        >
          PostgreSQL 16+ Immutable Schema Blueprint
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {SCHEMA_TABLES.map((t) => (
            <div
              key={t.name}
              className="rounded-xl border border-[#d6d6d0] bg-white p-4 space-y-2.5"
            >
              <div className="font-mono text-sm font-bold text-[#141413] underline decoration-[#3b82f6] decoration-2 underline-offset-4">
                {t.name}
              </div>
              <p className="text-xs text-[#575752]">{t.purpose}</p>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {t.columns.map((c) => (
                  <span
                    key={c}
                    className="px-2 py-0.5 rounded bg-[#f5f5f2] border border-[#d6d6d0] text-[11px] font-mono text-[#141413]"
                  >
                    {c}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
