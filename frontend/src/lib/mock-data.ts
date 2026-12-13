import {
  AuditLogEntry,
  CveBundle,
  EcosystemMeta,
  RemediationIntent,
  WorldwideAdvisoriesResponse,
} from "@/types/patchpilot";
import { buildArtifactsForIntent } from "@/lib/remediation-engine";
import liveSnapshot from "@/data/live-snapshot.json";

type SnapshotShape = {
  generated_at?: string;
  feed_status?: {
    status: string;
    last_sync_at: string | null;
    last_ingested_count: number;
    last_updated_count: number;
    last_error: string | null;
  };
  ecosystems?: EcosystemMeta[];
  bundles?: CveBundle[];
  audit_logs?: AuditLogEntry[];
  advisories?: WorldwideAdvisoriesResponse;
};

const snapshot = liveSnapshot as unknown as SnapshotShape;

const FALLBACK_ECOSYSTEMS: EcosystemMeta[] = [
  { id: "Ubuntu:24.04", label: "Ubuntu 24.04 LTS (Noble)", category: "linux", os_family: "ubuntu", package_manager: "apt / dpkg", cve_count: 2 },
  { id: "Ubuntu:22.04", label: "Ubuntu 22.04 LTS (Jammy)", category: "linux", os_family: "ubuntu", package_manager: "apt / dpkg", cve_count: 2 },
  { id: "Ubuntu:20.04", label: "Ubuntu 20.04 LTS (Focal)", category: "linux", os_family: "ubuntu", package_manager: "apt / dpkg", cve_count: 1 },
  { id: "Debian:12", label: "Debian 12 (Bookworm)", category: "linux", os_family: "debian", package_manager: "apt / dpkg", cve_count: 2 },
  { id: "Debian:11", label: "Debian 11 (Bullseye)", category: "linux", os_family: "debian", package_manager: "apt / dpkg", cve_count: 2 },
  { id: "RedHat:9", label: "Red Hat Enterprise Linux 9", category: "linux", os_family: "rhel", package_manager: "dnf / rpm", cve_count: 1 },
  { id: "RedHat:8", label: "Red Hat Enterprise Linux 8", category: "linux", os_family: "rhel", package_manager: "dnf / rpm", cve_count: 1 },
  { id: "Alpine:3.20", label: "Alpine Linux 3.20", category: "linux", os_family: "alpine", package_manager: "apk", cve_count: 1 },
  { id: "Alpine:3.19", label: "Alpine Linux 3.19", category: "linux", os_family: "alpine", package_manager: "apk", cve_count: 0 },
  { id: "Windows:11", label: "Windows 11 / MSRC", category: "windows", os_family: "windows", package_manager: "winget / PowerShell", cve_count: 1 },
  { id: "Windows:10", label: "Windows 10 Enterprise LTSC", category: "windows", os_family: "windows", package_manager: "winget / PowerShell", cve_count: 1 },
  { id: "WindowsServer:2022", label: "Windows Server 2022", category: "windows", os_family: "windows", package_manager: "winget / PowerShell", cve_count: 1 },
  { id: "WindowsServer:2019", label: "Windows Server 2019", category: "windows", os_family: "windows", package_manager: "winget / PowerShell", cve_count: 1 },
  { id: "WindowsServer:2016", label: "Windows Server 2016", category: "windows", os_family: "windows", package_manager: "winget / PowerShell", cve_count: 0 },
  { id: "macOS:15", label: "macOS 15 Sequoia", category: "macos", os_family: "macos", package_manager: "softwareupdate / brew", cve_count: 1 },
  { id: "macOS:14", label: "macOS 14 Sonoma", category: "macos", os_family: "macos", package_manager: "softwareupdate / brew", cve_count: 1 },
  { id: "macOS:13", label: "macOS 13 Ventura", category: "macos", os_family: "macos", package_manager: "softwareupdate / brew", cve_count: 0 },
  { id: "Homebrew", label: "Homebrew (macOS / Linux)", category: "macos", os_family: "macos", package_manager: "brew", cve_count: 1 },
  { id: "Network:Appliance", label: "Network / OT Appliances & Firmware", category: "package_registry", os_family: null, package_manager: "Vendor Advisory / Firmware", cve_count: 0 },
  { id: "Vendor:Application", label: "Third-Party Desktop & Enterprise Apps", category: "package_registry", os_family: null, package_manager: "Vendor Updater", cve_count: 0 },
  { id: "PyPI", label: "PyPI (Python)", category: "package_registry", os_family: null, package_manager: "pip / uv", cve_count: 0 },
  { id: "npm", label: "npm (Node.js)", category: "package_registry", os_family: null, package_manager: "npm / pnpm", cve_count: 0 },
  { id: "Go", label: "Go Modules", category: "package_registry", os_family: null, package_manager: "go", cve_count: 0 },
];

function makeBundle(
  bundle: Omit<CveBundle, "revisions"> & {
    revisions: Array<{
      id: string;
      parent_revision_id: string | null;
      revision_number: number;
      fix_type: "package_upgrade" | "config_hardening" | "virtual_patch_firewall";
      structured_intent: RemediationIntent;
      status: "draft" | "sandbox_passed" | "sandbox_failed" | "reviewed" | "published" | "deprecated";
      reviewed_by: string | null;
      review_notes: string | null;
      created_at: string;
      published_at: string | null;
      forceFailSandbox?: boolean;
    }>;
  }
): CveBundle {
  return {
    ...bundle,
    revisions: bundle.revisions.map((rev) => {
      const gatePassed = !rev.forceFailSandbox;
      return {
        id: rev.id,
        cve_id: bundle.cve.cve_id,
        parent_revision_id: rev.parent_revision_id,
        revision_number: rev.revision_number,
        os_family: rev.structured_intent.os_family,
        fix_type: rev.fix_type,
        structured_intent: rev.structured_intent,
        status: rev.status,
        reviewed_by: rev.reviewed_by,
        review_notes: rev.review_notes,
        created_at: rev.created_at,
        published_at: rev.published_at,
        artifacts: buildArtifactsForIntent(rev.id, rev.structured_intent, gatePassed),
      };
    }),
  };
}

const FALLBACK_CVE_BUNDLES: CveBundle[] = [
  makeBundle({
    cve: {
      cve_id: "CVE-2026-21480",
      title: "OpenSSH Pre-Auth Signal Handler Race Condition",
      description:
        "A signal handler race condition in OpenSSH's sshd daemon allows unauthenticated remote attackers to execute arbitrary code with root privileges on glibc-based Linux systems.",
      cvss_v3_score: 9.8,
      cvss_v3_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      cwe_ids: ["CWE-362", "CWE-416"],
      published_at: "2026-12-09T14:20:00Z",
      modified_at: "2026-12-12T18:45:00Z",
    },
    signals: {
      cve_id: "CVE-2026-21480",
      epss_score: 0.9412,
      epss_percentile: 0.9984,
      in_cisa_kev: true,
      kev_due_date: "2026-12-23",
      has_public_poc: true,
      poc_references: [
        {
          url: "https://github.com/sec-research-lab/cve-2026-21480-analysis",
          repo: "sec-research-lab/cve-2026-21480-analysis",
          stars: 418,
          verified: true,
        },
      ],
      composite_priority_score: 98.4,
      updated_at: "2026-12-13T04:10:00Z",
    },
    affected_packages: [
      {
        id: "pkg-21480-1",
        cve_id: "CVE-2026-21480",
        ecosystem: "Ubuntu:24.04",
        package_name: "openssh-server",
        vulnerable_range: "< 1:9.6p1-3ubuntu13.9",
        fixed_version: "1:9.6p1-3ubuntu13.9",
        vendor_advisory_url: "https://ubuntu.com/security/notices/USN-7412-1",
        vex_status: "affected",
      },
      {
        id: "pkg-21480-2",
        cve_id: "CVE-2026-21480",
        ecosystem: "Debian:12",
        package_name: "openssh-server",
        vulnerable_range: "< 1:9.2p1-2+deb12u5",
        fixed_version: "1:9.2p1-2+deb12u5",
        vendor_advisory_url: "https://www.debian.org/security/2026/dsa-5910",
        vex_status: "affected",
      },
    ],
    advisories: [
      {
        source: "Ubuntu Security Notice (USN-7412-1) / UCT",
        advisory_id: "USN-7412-1",
        fetched_at: "2026-12-12T18:45:12Z",
        raw_text:
          "Ubuntu Security Notice USN-7412-1\nCVE-2026-21480: Upgrade openssh-server on Ubuntu 24.04 LTS to 1:9.6p1-3ubuntu13.9.",
        structured_json: {
          schema: "ubuntu-cve-tracker/v2",
          candidate: "CVE-2026-21480",
          fixed_version: "1:9.6p1-3ubuntu13.9",
        },
      },
    ],
    revisions: [
      {
        id: "rev-21480-1",
        parent_revision_id: null,
        revision_number: 1,
        fix_type: "package_upgrade",
        structured_intent: {
          cve_id: "CVE-2026-21480",
          os_family: "ubuntu",
          action_type: "package_upgrade",
          package_name: "openssh-server",
          min_fixed_version: "1:9.6p1-3ubuntu13.9",
          service_name: "ssh",
          requires_reboot: false,
        },
        status: "sandbox_passed",
        reviewed_by: null,
        review_notes: "Awaiting human security review + WebAuthn hardware signature.",
        created_at: "2026-12-12T19:02:11Z",
        published_at: null,
      },
    ],
  }),

  makeBundle({
    cve: {
      cve_id: "CVE-2026-30914",
      title: "Windows OpenSSH Elevation of Privilege",
      description:
        "An elevation-of-privilege vulnerability in the Microsoft OpenSSH for Windows service allows an authenticated attacker to overwrite privileged session state on Windows 11 and Windows Server 2022.",
      cvss_v3_score: 8.8,
      cvss_v3_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
      cwe_ids: ["CWE-269"],
      published_at: "2026-12-11T12:00:00Z",
      modified_at: "2026-12-13T02:15:00Z",
    },
    signals: {
      cve_id: "CVE-2026-30914",
      epss_score: 0.812,
      epss_percentile: 0.981,
      in_cisa_kev: true,
      kev_due_date: "2026-12-28",
      has_public_poc: true,
      poc_references: [
        {
          url: "https://github.com/winsec-research/msrc-cve-2026-30914",
          repo: "winsec-research/msrc-cve-2026-30914",
          stars: 162,
          verified: true,
        },
      ],
      composite_priority_score: 89.2,
      updated_at: "2026-12-13T02:15:00Z",
    },
    affected_packages: [
      {
        id: "pkg-30914-1",
        cve_id: "CVE-2026-30914",
        ecosystem: "Windows:11",
        package_name: "Microsoft.OpenSSH.Beta",
        vulnerable_range: "< 9.8.1.0",
        fixed_version: "9.8.1.0",
        vendor_advisory_url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914",
        vex_status: "affected",
      },
      {
        id: "pkg-30914-2",
        cve_id: "CVE-2026-30914",
        ecosystem: "WindowsServer:2022",
        package_name: "Microsoft.OpenSSH.Beta",
        vulnerable_range: "< 9.8.1.0",
        fixed_version: "9.8.1.0",
        vendor_advisory_url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914",
        vex_status: "affected",
      },
    ],
    advisories: [
      {
        source: "Microsoft Security Response Center (MSRC CSAF)",
        advisory_id: "MSRC-2026-CVE-30914",
        fetched_at: "2026-12-13T02:15:00Z",
        raw_text:
          "MSRC Security Update Guide: CVE-2026-30914\nUpgrade Microsoft.OpenSSH.Beta via winget to >= 9.8.1.0.",
        structured_json: {
          publisher: "Microsoft MSRC",
          package: "Microsoft.OpenSSH.Beta",
          fixed_version: "9.8.1.0",
        },
      },
    ],
    revisions: [
      {
        id: "rev-30914-1",
        parent_revision_id: null,
        revision_number: 1,
        fix_type: "package_upgrade",
        structured_intent: {
          cve_id: "CVE-2026-30914",
          os_family: "windows",
          action_type: "package_upgrade",
          package_name: "Microsoft.OpenSSH.Beta",
          min_fixed_version: "9.8.1.0",
          service_name: "sshd",
          requires_reboot: false,
        },
        status: "sandbox_passed",
        reviewed_by: null,
        review_notes: "PowerShell 5.1 remediation verified inside Windows Sandbox VHDX.",
        created_at: "2026-12-13T02:20:00Z",
        published_at: null,
      },
    ],
  }),

  makeBundle({
    cve: {
      cve_id: "CVE-2026-29402",
      title: "macOS & Homebrew libarchive Path Traversal During Archive Extraction",
      description:
        "A directory traversal flaw in libarchive affecting macOS 15 Sequoia CLI tools and Homebrew formulae allows crafted archives to write arbitrary files outside the target directory.",
      cvss_v3_score: 8.1,
      cvss_v3_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H",
      cwe_ids: ["CWE-22"],
      published_at: "2026-12-10T16:00:00Z",
      modified_at: "2026-12-12T20:10:00Z",
    },
    signals: {
      cve_id: "CVE-2026-29402",
      epss_score: 0.674,
      epss_percentile: 0.954,
      in_cisa_kev: false,
      kev_due_date: null,
      has_public_poc: true,
      poc_references: [
        {
          url: "https://github.com/darwin-sec/libarchive-traversal-poc",
          repo: "darwin-sec/libarchive-traversal-poc",
          stars: 94,
          verified: true,
        },
      ],
      composite_priority_score: 61.9,
      updated_at: "2026-12-12T20:10:00Z",
    },
    affected_packages: [
      {
        id: "pkg-29402-1",
        cve_id: "CVE-2026-29402",
        ecosystem: "macOS:15",
        package_name: "libarchive",
        vulnerable_range: "< 3.7.7",
        fixed_version: "3.7.7",
        vendor_advisory_url: "https://support.apple.com/en-us/HT214902",
        vex_status: "affected",
      },
      {
        id: "pkg-29402-2",
        cve_id: "CVE-2026-29402",
        ecosystem: "Homebrew",
        package_name: "libarchive",
        vulnerable_range: "< 3.7.7",
        fixed_version: "3.7.7",
        vendor_advisory_url: "https://formulae.brew.sh/formula/libarchive",
        vex_status: "affected",
      },
    ],
    advisories: [
      {
        source: "Apple Security / Homebrew SecDB",
        advisory_id: "HT214902",
        fetched_at: "2026-12-12T20:10:00Z",
        raw_text: "Apple Security Update HT214902: Upgrade libarchive to >= 3.7.7.",
        structured_json: {
          vendor: "Apple / Homebrew",
          formula: "libarchive",
          fixed_version: "3.7.7",
        },
      },
    ],
    revisions: [
      {
        id: "rev-29402-1",
        parent_revision_id: null,
        revision_number: 1,
        fix_type: "package_upgrade",
        structured_intent: {
          cve_id: "CVE-2026-29402",
          os_family: "macos",
          action_type: "package_upgrade",
          package_name: "libarchive",
          min_fixed_version: "3.7.7",
          requires_reboot: false,
        },
        status: "sandbox_passed",
        reviewed_by: null,
        review_notes: "macOS 15 ephemeral VM verified brew upgrade & version check.",
        created_at: "2026-12-12T20:15:00Z",
        published_at: null,
      },
    ],
  }),

  makeBundle({
    cve: {
      cve_id: "CVE-2026-15329",
      title: "Sudo Heap Buffer Overflow in Chroot Path Normalization",
      description:
        "A heap-based buffer overflow in sudo's chroot argument canonicalization allows local authenticated users with limited sudoers privileges to execute arbitrary commands as root on RHEL 9.",
      cvss_v3_score: 7.8,
      cvss_v3_vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
      cwe_ids: ["CWE-122"],
      published_at: "2026-12-06T16:40:00Z",
      modified_at: "2026-12-12T10:05:00Z",
    },
    signals: {
      cve_id: "CVE-2026-15329",
      epss_score: 0.615,
      epss_percentile: 0.941,
      in_cisa_kev: false,
      kev_due_date: null,
      has_public_poc: false,
      poc_references: [],
      composite_priority_score: 48.8,
      updated_at: "2026-12-12T10:15:00Z",
    },
    affected_packages: [
      {
        id: "pkg-15329-1",
        cve_id: "CVE-2026-15329",
        ecosystem: "RedHat:9",
        package_name: "sudo",
        vulnerable_range: "< 1.9.15p5-3.el9_4",
        fixed_version: "1.9.15p5-3.el9_4",
        vendor_advisory_url: "https://access.redhat.com/errata/RHSA-2026:9841",
        vex_status: "under_investigation",
      },
    ],
    advisories: [
      {
        source: "Red Hat CSAF / VEX",
        advisory_id: "RHSA-2026:9841",
        fetched_at: "2026-12-12T10:05:00Z",
        raw_text: "Red Hat Security Advisory RHSA-2026:9841: Fixed in sudo-1.9.15p5-3.el9_4.",
        structured_json: {
          csaf_version: "2.0",
          fixed_rpm: "sudo-1.9.15p5-3.el9_4",
        },
      },
    ],
    revisions: [
      {
        id: "rev-15329-1",
        parent_revision_id: null,
        revision_number: 1,
        fix_type: "package_upgrade",
        structured_intent: {
          cve_id: "CVE-2026-15329",
          os_family: "rhel",
          action_type: "package_upgrade",
          package_name: "sudo",
          min_fixed_version: "1.9.15p5-1.el9_4",
          requires_reboot: false,
        },
        status: "sandbox_failed",
        reviewed_by: null,
        review_notes: "HALTS AT STAGE 3 CROSS-CHECK: Extracted 1.9.15p5-1.el9_4 < vendor 1.9.15p5-3.el9_4.",
        created_at: "2026-12-12T10:20:00Z",
        published_at: null,
        forceFailSandbox: true,
      },
    ],
  }),
];

const FALLBACK_AUDIT_LOGS: AuditLogEntry[] = [
  {
    id: 1044,
    actor_id: "00000000-0000-0000-0000-000000000002",
    actor_label: "zone2-sandbox-policy-engine",
    actor_ip: "172.16.88.2",
    action: "SANDBOX_VIOLATION_HALT",
    target_id: "rev-15329-1",
    cve_id: "CVE-2026-15329",
    diff_payload: {
      stage: "STAGE_3_VENDOR_CROSS_CHECK",
      reason: "min_fixed_version (1.9.15p5-1.el9_4) < official fixed_version (1.9.15p5-3.el9_4)",
    },
    created_at: "2026-12-12T10:20:03Z",
  },
];


const FALLBACK_WORLDWIDE_ADVISORIES: WorldwideAdvisoriesResponse = {
  last_sync_at: null,
  sources: {
    thehackernews: { name: "The Hacker News", category: "Threat News", status: "standby", count: 1 },
    krebsonsecurity: { name: "Krebs on Security", category: "Threat News", status: "standby", count: 0 },
    sans_isc: { name: "SANS ISC", category: "SOC Intel", status: "standby", count: 0 },
    securityweek: { name: "SecurityWeek", category: "Threat News", status: "standby", count: 0 },
    darkreading: { name: "Dark Reading", category: "Threat News", status: "standby", count: 0 },
    schneier: { name: "Schneier on Security", category: "SOC Intel", status: "standby", count: 0 },
    cisa_kev: { name: "CISA KEV Alerts", category: "Gov CERT", status: "standby", count: 1 },
    ncsc_uk: { name: "UK NCSC", category: "Gov CERT", status: "standby", count: 0 },
    msrc_blog: { name: "Microsoft MSRC", category: "Vendor PSIRT", status: "standby", count: 1 },
    ubuntu_usn: { name: "Ubuntu USN", category: "Vendor PSIRT", status: "standby", count: 0 },
    debian_dsa: { name: "Debian DSA", category: "Vendor PSIRT", status: "standby", count: 0 },
    github_security: { name: "GitHub Security", category: "Vendor PSIRT", status: "standby", count: 0 },
  },
  total: 3,
  items: [
    {
      id: "adv-default-1",
      source_id: "cisa_kev",
      source_name: "CISA KEV Alerts",
      category: "Gov CERT",
      source_ids: ["cisa_kev", "thehackernews"],
      corroboration_count: 2,
      corroborated_links: [
        {
          source_id: "cisa_kev",
          source_name: "CISA KEV Alerts",
          category: "Gov CERT",
          url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        },
        {
          source_id: "thehackernews",
          source_name: "The Hacker News",
          category: "Threat News",
          url: "https://thehackernews.com/",
        },
      ],
      title: "CISA & Threat Feeds Warn: OpenSSH Pre-Auth Signal Handler Race Condition (CVE-2026-21480)",
      url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
      summary:
        "Security teams urged to patch CVE-2026-21480 immediately following confirmed CISA KEV addition and public PoC activity across Linux servers.",
      published_at: "2026-12-13T05:00:00Z",
      cve_ids: ["CVE-2026-21480"],
      related_search_query: "CVE-2026-21480",
      in_cisa_kev: true,
      max_epss: 0.9412,
      urgency_score: 99.5,
      urgency_tier: "PATCH IMMEDIATELY",
      patch_sla: "< 24 Hours",
      reasons: ["In CISA KEV (CVE-2026-21480)", "Reported by 2 platforms", "Peak EPSS 94.1%"],
      local_remediation_status: { "CVE-2026-21480": "sandbox_passed" },
    },
    {
      id: "adv-default-2",
      source_id: "msrc_blog",
      source_name: "Microsoft MSRC",
      category: "Vendor PSIRT",
      source_ids: ["msrc_blog"],
      corroboration_count: 1,
      corroborated_links: [
        {
          source_id: "msrc_blog",
          source_name: "Microsoft MSRC",
          category: "Vendor PSIRT",
          url: "https://msrc.microsoft.com/",
        },
      ],
      title: "Microsoft MSRC: Windows OpenSSH Elevation of Privilege (CVE-2026-30914)",
      url: "https://msrc.microsoft.com/",
      summary:
        "MSRC advises administrators on Windows 11 and Windows Server 2022 to remediate CVE-2026-30914 via winget or Windows Update.",
      published_at: "2026-12-13T04:00:00Z",
      cve_ids: ["CVE-2026-30914"],
      related_search_query: "CVE-2026-30914",
      in_cisa_kev: true,
      max_epss: 0.812,
      urgency_score: 92.4,
      urgency_tier: "PATCH IMMEDIATELY",
      patch_sla: "< 24 Hours",
      reasons: ["In CISA KEV (CVE-2026-30914)", "Peak EPSS 81.2%"],
      local_remediation_status: { "CVE-2026-30914": "sandbox_passed" },
    },
    {
      id: "adv-default-3",
      source_id: "thehackernews",
      source_name: "The Hacker News",
      category: "Threat News",
      source_ids: ["thehackernews"],
      corroboration_count: 1,
      corroborated_links: [
        {
          source_id: "thehackernews",
          source_name: "The Hacker News",
          category: "Threat News",
          url: "https://thehackernews.com/",
        },
      ],
      title: "macOS & Homebrew libarchive Path Traversal During Archive Extraction (CVE-2026-29402)",
      url: "https://thehackernews.com/",
      summary:
        "Path traversal flaw CVE-2026-29402 allows arbitrary file overwrite when extracting crafted archives on macOS Sequoia.",
      published_at: "2026-12-12T20:00:00Z",
      cve_ids: ["CVE-2026-29402"],
      related_search_query: "CVE-2026-29402",
      in_cisa_kev: false,
      max_epss: 0.674,
      urgency_score: 64.2,
      urgency_tier: "HIGH PRIORITY",
      patch_sla: "< 72 Hours",
      reasons: ["Peak EPSS 67.4%", "Mentions 1 CVE(s)"],
      local_remediation_status: { "CVE-2026-29402": "sandbox_passed" },
    },
  ],
};

export const DEFAULT_ECOSYSTEMS: EcosystemMeta[] =
  snapshot.ecosystems && snapshot.ecosystems.length > 0
    ? snapshot.ecosystems
    : FALLBACK_ECOSYSTEMS;

export const INITIAL_CVE_BUNDLES: CveBundle[] =
  snapshot.bundles && snapshot.bundles.length > 0
    ? snapshot.bundles
    : FALLBACK_CVE_BUNDLES;

export const INITIAL_AUDIT_LOGS: AuditLogEntry[] =
  snapshot.audit_logs && snapshot.audit_logs.length > 0
    ? snapshot.audit_logs
    : FALLBACK_AUDIT_LOGS;

export const DEFAULT_WORLDWIDE_ADVISORIES: WorldwideAdvisoriesResponse =
  snapshot.advisories && snapshot.advisories.items?.length > 0
    ? snapshot.advisories
    : FALLBACK_WORLDWIDE_ADVISORIES;

export const SNAPSHOT_FEED_STATUS = snapshot.feed_status ?? null;
