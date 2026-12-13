-- PatchPilot PostgreSQL 16+ Production Schema
-- Immutable auditability, append-only script revisions, and VEX compatibility.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 1. Core Vulnerability Record
CREATE TABLE IF NOT EXISTS cves (
    cve_id VARCHAR(20) PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    cvss_v3_score NUMERIC(3,1),
    cvss_v3_vector VARCHAR(128),
    cwe_ids TEXT[],
    published_at TIMESTAMPTZ NOT NULL,
    modified_at TIMESTAMPTZ NOT NULL,
    search_vector TSVECTOR GENERATED ALWAYS AS (
        to_tsvector('english', coalesce(cve_id, '') || ' ' || coalesce(title, '') || ' ' || coalesce(description, ''))
    ) STORED
);
CREATE INDEX IF NOT EXISTS idx_cves_search ON cves USING GIN (search_vector);

-- 2. Threat Intelligence & Prioritization Signals
CREATE TABLE IF NOT EXISTS threat_signals (
    cve_id VARCHAR(20) PRIMARY KEY REFERENCES cves(cve_id) ON DELETE CASCADE,
    epss_score NUMERIC(6,5),
    epss_percentile NUMERIC(6,5),
    in_cisa_kev BOOLEAN DEFAULT FALSE,
    kev_due_date DATE,
    has_public_poc BOOLEAN DEFAULT FALSE,
    poc_references JSONB DEFAULT '[]'::jsonb,
    composite_priority_score NUMERIC(5,2) NOT NULL,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Package-First Affected Software Mapping
CREATE TABLE IF NOT EXISTS affected_packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id VARCHAR(20) REFERENCES cves(cve_id) ON DELETE CASCADE,
    ecosystem VARCHAR(32) NOT NULL, -- 'Debian:12', 'Ubuntu:24.04', 'RedHat:9', 'Alpine:3.20', 'Windows:11', 'WindowsServer:2022', 'macOS:15', 'Homebrew', 'PyPI', 'npm', 'Go'
    package_name VARCHAR(255) NOT NULL,
    vulnerable_range TEXT NOT NULL,
    fixed_version VARCHAR(128),
    vendor_advisory_url TEXT,
    vex_status VARCHAR(32) DEFAULT 'affected'
);
CREATE INDEX IF NOT EXISTS idx_pkg_lookup ON affected_packages (ecosystem, package_name);

-- 4. Immutable Remediation Revisions (Append-Only)
CREATE TABLE IF NOT EXISTS remediation_revisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id VARCHAR(20) REFERENCES cves(cve_id),
    parent_revision_id UUID REFERENCES remediation_revisions(id),
    revision_number INT NOT NULL DEFAULT 1,
    os_family VARCHAR(32) NOT NULL, -- 'debian', 'ubuntu', 'rhel', 'alpine', 'windows', 'macos', 'generic_linux'
    fix_type VARCHAR(32) NOT NULL,  -- 'package_upgrade', 'config_hardening', 'virtual_patch_firewall'
    structured_intent JSONB NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'draft',
    reviewed_by TEXT,
    review_notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    published_at TIMESTAMPTZ
);

-- 5. Cryptographically Signed Script Artifacts
CREATE TABLE IF NOT EXISTS script_artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    revision_id UUID REFERENCES remediation_revisions(id) ON DELETE CASCADE,
    script_role VARCHAR(16) NOT NULL, -- 'detect', 'fix', 'verify', 'rollback'
    language VARCHAR(16) NOT NULL,    -- 'bash', 'powershell'
    content TEXT NOT NULL,
    sha256_checksum CHAR(64) NOT NULL,
    cosign_signature TEXT NOT NULL,
    sandbox_execution_log TEXT,
    sandbox_exit_codes JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. Tamper-Evident Audit Log
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_label TEXT NOT NULL,
    actor_ip INET NOT NULL,
    action VARCHAR(64) NOT NULL,
    target_id TEXT NOT NULL,
    cve_id VARCHAR(20) NOT NULL,
    diff_payload JSONB NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
