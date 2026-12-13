export type VexStatus =
  | "affected"
  | "fixed"
  | "not_affected"
  | "under_investigation";

export type RevisionStatus =
  | "draft"
  | "sandbox_passed"
  | "sandbox_failed"
  | "reviewed"
  | "published"
  | "deprecated";

export type OsFamily =
  | "debian"
  | "ubuntu"
  | "rhel"
  | "alpine"
  | "windows"
  | "macos";

export type ActionType =
  | "package_upgrade"
  | "service_restart"
  | "sysctl_param"
  | "registry_hardening";

export type ScriptRole = "detect" | "fix" | "verify" | "rollback";
export type ScriptLanguage = "bash" | "powershell";

export interface PocReference {
  url: string;
  repo: string;
  stars: number;
  verified: boolean;
}

export interface CveRecord {
  cve_id: string;
  title: string;
  description: string;
  cvss_v3_score: number;
  cvss_v3_vector: string;
  cwe_ids: string[];
  published_at: string;
  modified_at: string;
}

export interface ThreatSignals {
  cve_id: string;
  epss_score: number;
  epss_percentile: number;
  in_cisa_kev: boolean;
  kev_due_date: string | null;
  has_public_poc: boolean;
  poc_references: PocReference[];
  composite_priority_score: number;
  updated_at: string;
}

export interface AffectedPackage {
  id: string;
  cve_id: string;
  ecosystem: string;
  package_name: string;
  vulnerable_range: string;
  fixed_version: string | null;
  vendor_advisory_url: string;
  vex_status: VexStatus;
}

export interface RemediationIntent {
  cve_id: string;
  os_family: OsFamily;
  action_type: ActionType;
  package_name: string;
  min_fixed_version: string;
  service_name?: string | null;
  sysctl_key?: string | null;
  sysctl_value?: string | null;
  registry_path?: string | null;
  registry_name?: string | null;
  registry_value?: string | null;
  requires_reboot: boolean;
}

export interface SandboxExitCodes {
  detect_before: number;
  fix: number;
  detect_after: number;
  idempotent: number;
}

export interface ScriptArtifact {
  id: string;
  revision_id: string;
  script_role: ScriptRole;
  language: ScriptLanguage;
  content: string;
  sha256_checksum: string;
  cosign_signature: string;
  sandbox_execution_log: string;
  sandbox_exit_codes: SandboxExitCodes;
  created_at: string;
}

export interface RemediationRevision {
  id: string;
  cve_id: string;
  parent_revision_id: string | null;
  revision_number: number;
  os_family: OsFamily;
  fix_type: "package_upgrade" | "config_hardening" | "virtual_patch_firewall";
  structured_intent: RemediationIntent;
  status: RevisionStatus;
  reviewed_by: string | null;
  review_notes: string | null;
  created_at: string;
  published_at: string | null;
  artifacts: ScriptArtifact[];
}

export interface VendorAdvisorySource {
  source: string;
  advisory_id: string;
  fetched_at: string;
  raw_text: string;
  structured_json: Record<string, unknown>;
}

export interface CveBundle {
  in_local_db?: boolean;
  cve: CveRecord;
  signals: ThreatSignals;
  affected_packages: AffectedPackage[];
  advisories: VendorAdvisorySource[];
  revisions: RemediationRevision[];
}

export interface EcosystemMeta {
  id: string;
  label: string;
  category: "linux" | "windows" | "macos" | "package_registry";
  os_family: OsFamily | null;
  package_manager: string;
  cve_count: number;
}

export interface AuditLogEntry {
  id: number;
  actor_id: string;
  actor_label: string;
  actor_ip: string;
  action:
  | "APPROVE_REMEDIATION"
  | "EDIT_INTENT_JSON"
  | "REVOKE_ARTIFACT"
  | "SANDBOX_VIOLATION_HALT";
  target_id: string;
  cve_id: string;
  diff_payload: Record<string, unknown>;
  created_at: string;
}


export interface CorroboratedLink {
  source_id: string;
  source_name: string;
  category: string;
  url: string;
}

export interface AdvisorySourceStatus {
  name: string;
  category: string;
  status: string;
  count: number;
}

export interface WorldwideAdvisoryItem {
  id: string;
  source_id: string;
  source_name: string;
  category: string;
  source_ids?: string[];
  corroborated_links?: CorroboratedLink[];
  corroboration_count?: number;
  title: string;
  url: string;
  summary: string;
  published_at: string;
  cve_ids: string[];
  related_search_query?: string;
  in_cisa_kev: boolean;
  max_epss: number;
  urgency_score: number;
  urgency_tier: "PATCH IMMEDIATELY" | "HIGH PRIORITY" | "ELEVATED" | "MONITOR";
  patch_sla: string;
  reasons: string[];
  local_remediation_status: Record<string, string>;
}

export interface WorldwideAdvisoriesResponse {
  last_sync_at: string | null;
  sources: Record<string, AdvisorySourceStatus>;
  total: number;
  items: WorldwideAdvisoryItem[];
}
