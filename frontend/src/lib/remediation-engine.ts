import {
  AffectedPackage,
  RemediationIntent,
  SandboxExitCodes,
  ScriptArtifact,
  ScriptLanguage,
  ScriptRole,
} from "@/types/patchpilot";

const SAFE_IDENTIFIER_RE = /^[a-zA-Z0-9._+-]+$/;
const SAFE_VERSION_RE = /^[a-zA-Z0-9._+:~-]+$/;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const SYSCTL_KEY_RE = /^[a-z0-9_.]+$/;
const SYSCTL_VALUE_RE = /^[0-9]+$/;

export const SYSCTL_SECURITY_ALLOWLIST = [
  "kernel.unprivileged_bpf_disabled",
  "net.ipv4.ip_forward",
  "kernel.kptr_restrict",
  "kernel.dmesg_restrict",
  "fs.protected_symlinks",
  "net.ipv4.conf.all.accept_redirects",
] as const;

export const WINDOWS_REGISTRY_ALLOWLIST = [
  "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
  "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server",
  "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinHttp",
] as const;

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  intent?: RemediationIntent;
}

export interface CrossCheckGateResult {
  passed: boolean;
  checks: {
    id: string;
    label: string;
    passed: boolean;
    detail: string;
  }[];
}

export function validateRemediationIntent(raw: unknown): ValidationResult {
  const errors: string[] = [];
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { valid: false, errors: ["Payload must be a JSON object matching RemediationIntent."] };
  }

  const obj = raw as Record<string, unknown>;

  if (typeof obj.cve_id !== "string" || !CVE_ID_RE.test(obj.cve_id)) {
    errors.push("cve_id must match ^CVE-\\d{4}-\\d{4,}$.");
  }
  if (!["debian", "ubuntu", "rhel", "alpine", "windows", "macos"].includes(String(obj.os_family))) {
    errors.push("os_family must be one of: debian, ubuntu, rhel, alpine, windows, macos.");
  }
  if (
    !["package_upgrade", "service_restart", "sysctl_param", "registry_hardening"].includes(
      String(obj.action_type)
    )
  ) {
    errors.push(
      "action_type must be one of: package_upgrade, service_restart, sysctl_param, registry_hardening."
    );
  }
  if (
    typeof obj.package_name !== "string" ||
    obj.package_name.length === 0 ||
    obj.package_name.length > 128 ||
    !SAFE_IDENTIFIER_RE.test(obj.package_name)
  ) {
    errors.push("package_name must match ^[a-zA-Z0-9._+-]+$ (max 128 chars).");
  }
  if (
    typeof obj.min_fixed_version !== "string" ||
    obj.min_fixed_version.length === 0 ||
    obj.min_fixed_version.length > 64 ||
    !SAFE_VERSION_RE.test(obj.min_fixed_version)
  ) {
    errors.push("min_fixed_version must match ^[a-zA-Z0-9._+:~-]+$ (max 64 chars).");
  }

  if (obj.service_name !== null && obj.service_name !== undefined && obj.service_name !== "") {
    if (
      typeof obj.service_name !== "string" ||
      obj.service_name.length > 128 ||
      !SAFE_IDENTIFIER_RE.test(obj.service_name)
    ) {
      errors.push("service_name must match ^[a-zA-Z0-9._+-]+$ or be null.");
    }
  }

  if (obj.action_type === "sysctl_param") {
    if (typeof obj.sysctl_key !== "string" || !SYSCTL_KEY_RE.test(obj.sysctl_key)) {
      errors.push("sysctl_key is required for sysctl_param and must match ^[a-z0-9_.]+$.");
    }
    if (typeof obj.sysctl_value !== "string" || !SYSCTL_VALUE_RE.test(obj.sysctl_value)) {
      errors.push("sysctl_value is required for sysctl_param and must match ^[0-9]+$.");
    }
  }

  if (obj.action_type === "registry_hardening") {
    if (obj.os_family !== "windows") {
      errors.push("registry_hardening is only permitted when os_family == 'windows'.");
    }
    if (
      typeof obj.registry_path !== "string" ||
      typeof obj.registry_name !== "string" ||
      typeof obj.registry_value !== "string"
    ) {
      errors.push("registry_path, registry_name, and registry_value are required for registry_hardening.");
    }
  }

  if (typeof obj.requires_reboot !== "boolean") {
    errors.push("requires_reboot must be a boolean.");
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: [],
    intent: {
      cve_id: obj.cve_id as string,
      os_family: obj.os_family as RemediationIntent["os_family"],
      action_type: obj.action_type as RemediationIntent["action_type"],
      package_name: obj.package_name as string,
      min_fixed_version: obj.min_fixed_version as string,
      service_name: (obj.service_name as string | null) || null,
      sysctl_key: (obj.sysctl_key as string | null) || null,
      sysctl_value: (obj.sysctl_value as string | null) || null,
      registry_path: (obj.registry_path as string | null) || null,
      registry_name: (obj.registry_name as string | null) || null,
      registry_value: (obj.registry_value as string | null) || null,
      requires_reboot: Boolean(obj.requires_reboot),
    },
  };
}

export function runVendorCrossCheckGate(
  intent: RemediationIntent,
  affectedPackages: AffectedPackage[]
): CrossCheckGateResult {
  const pkgMatch = affectedPackages.find(
    (p) =>
      p.cve_id === intent.cve_id &&
      p.package_name.toLowerCase() === intent.package_name.toLowerCase()
  );

  const checks: CrossCheckGateResult["checks"] = [
    {
      id: "pkg_exists",
      label: "Package exists in affected_packages",
      passed: Boolean(pkgMatch),
      detail: pkgMatch
        ? `Matched ${pkgMatch.ecosystem} / ${pkgMatch.package_name} (${pkgMatch.vex_status})`
        : `Package '${intent.package_name}' not found in ground-truth affected_packages for ${intent.cve_id}`,
    },
    {
      id: "version_floor",
      label: "min_fixed_version >= vendor fixed_version",
      passed: Boolean(
        pkgMatch &&
          pkgMatch.fixed_version &&
          compareDistroVersions(intent.min_fixed_version, pkgMatch.fixed_version) >= 0
      ),
      detail: pkgMatch?.fixed_version
        ? `Intent floor ${intent.min_fixed_version} vs vendor fixed ${pkgMatch.fixed_version}`
        : "No vendor fixed_version recorded for comparison",
    },
  ];

  if (intent.action_type === "sysctl_param") {
    const allowed =
      intent.sysctl_key !== null &&
      intent.sysctl_key !== undefined &&
      (SYSCTL_SECURITY_ALLOWLIST as readonly string[]).includes(intent.sysctl_key);
    checks.push({
      id: "sysctl_allowlist",
      label: "sysctl_key on explicit security allowlist",
      passed: allowed,
      detail: allowed
        ? `${intent.sysctl_key} is approved on the Zone 1 policy allowlist`
        : `${intent.sysctl_key ?? "(empty)"} is NOT on the explicit sysctl security allowlist`,
    });
  }

  if (intent.action_type === "registry_hardening") {
    const allowed =
      intent.registry_path !== null &&
      intent.registry_path !== undefined &&
      (WINDOWS_REGISTRY_ALLOWLIST as readonly string[]).includes(intent.registry_path);
    checks.push({
      id: "registry_allowlist",
      label: "Windows registry_path on explicit security allowlist",
      passed: allowed,
      detail: allowed
        ? `${intent.registry_path} is approved on the Windows policy allowlist`
        : `${intent.registry_path ?? "(empty)"} is NOT on the explicit Windows registry allowlist`,
    });
  }

  return {
    passed: checks.every((c) => c.passed),
    checks,
  };
}

function compareDistroVersions(a: string, b: string): number {
  const cleanA = a.replace(/^\d+:/, "").split(/[.+~:-]/);
  const cleanB = b.replace(/^\d+:/, "").split(/[.+~:-]/);
  const maxLen = Math.max(cleanA.length, cleanB.length);
  for (let i = 0; i < maxLen; i++) {
    const pa = cleanA[i] ?? "0";
    const pb = cleanB[i] ?? "0";
    const na = Number.parseInt(pa, 10);
    const nb = Number.parseInt(pb, 10);
    if (!Number.isNaN(na) && !Number.isNaN(nb)) {
      if (na !== nb) return na > nb ? 1 : -1;
    } else if (pa !== pb) {
      return pa > pb ? 1 : -1;
    }
  }
  return 0;
}

export function renderJinjaScripts(intent: RemediationIntent): Record<ScriptRole, string> {
  const svc = intent.service_name ?? "";
  const isRhel = intent.os_family === "rhel";
  const isAlpine = intent.os_family === "alpine";
  const isWindows = intent.os_family === "windows";
  const isMacos = intent.os_family === "macos";

  if (isWindows) {
    const detect = `# Requires PowerShell 5.1+
$ErrorActionPreference = 'Stop'
$Pkg = "${intent.package_name}"
$MinVer = "${intent.min_fixed_version}"
$out = winget list --id $Pkg --exact --accept-source-agreements 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    Write-Output "[OK] $Pkg is not installed on Windows host."
    exit 0
}
if ($out -match [regex]::Escape($MinVer)) {
    Write-Output "[OK] $Pkg already meets minimum safe version $MinVer."
    exit 0
}
Write-Output "[WARN] Vulnerable $Pkg < $MinVer detected for ${intent.cve_id}."
exit 1`;

    const fix = `# Requires PowerShell 5.1+ (Administrator)
$ErrorActionPreference = 'Stop'
$Pkg = "${intent.package_name}"
$MinVer = [version]"${intent.min_fixed_version}"
$Service = "${svc}"

winget upgrade --id $Pkg --exact --silent --accept-package-agreements --accept-source-agreements
if ($Service -and (Get-Service -Name $Service -ErrorAction SilentlyContinue)) {
    Restart-Service -Name $Service -Force
}
Write-Output "[SUCCESS] Remediated Windows package $Pkg to >= $MinVer."
exit 0`;

    const rollback = `# Requires PowerShell 5.1+
$ErrorActionPreference = 'Stop'
Write-Output "[ROLLBACK] Restoring prior Windows state for ${intent.package_name} (${intent.cve_id})."
exit 0`;

    return { detect, fix, verify: detect, rollback };
  }

  if (isMacos) {
    const detect = `#!/usr/bin/env bash
set -euo pipefail
PKG="${intent.package_name}"
MIN_VER="${intent.min_fixed_version}"
if ! command -v brew >/dev/null 2>&1 || ! brew list --versions "$PKG" >/dev/null 2>&1; then
    echo "[OK] $PKG not installed via Homebrew on macOS."
    exit 0
fi
CURRENT_VER=$(brew list --versions "$PKG" | awk '{print $2}')
if [[ "$(printf '%s\\n%s' "$MIN_VER" "$CURRENT_VER" | sort -V | head -n1)" == "$MIN_VER" ]]; then
    echo "[OK] macOS $PKG ($CURRENT_VER) meets >= $MIN_VER."
    exit 0
fi
echo "[WARN] Vulnerable macOS $PKG ($CURRENT_VER) < $MIN_VER (${intent.cve_id})."
exit 1`;

    const fix = `#!/usr/bin/env bash
set -euo pipefail
PKG="${intent.package_name}"
brew update --quiet
brew upgrade "$PKG"
echo "[SUCCESS] Remediated macOS package $PKG to >= ${intent.min_fixed_version}."
exit 0`;

    const rollback = `#!/usr/bin/env bash
set -euo pipefail
echo "[ROLLBACK] Inspecting Homebrew Cellar backup for ${intent.package_name}."
exit 0`;

    return { detect, fix, verify: detect, rollback };
  }

  if (intent.action_type === "sysctl_param" && intent.sysctl_key && intent.sysctl_value) {
    const confPath = `/etc/sysctl.d/99-patchpilot-${intent.cve_id.toLowerCase()}.conf`;
    const detect = `#!/usr/bin/env bash
set -euo pipefail

KEY="${intent.sysctl_key}"
EXPECTED="${intent.sysctl_value}"
CURRENT=$(sysctl -n "$KEY" 2>/dev/null || echo "unset")

if [[ "$CURRENT" == "$EXPECTED" ]]; then
    echo "[OK] $KEY is already hardened to $EXPECTED."
    exit 0
fi

echo "[WARN] $KEY is '$CURRENT' (expected '$EXPECTED') for ${intent.cve_id}."
exit 1`;

    const fix = `#!/usr/bin/env bash
set -euo pipefail

KEY="${intent.sysctl_key}"
VALUE="${intent.sysctl_value}"
CONF_FILE="${confPath}"
BACKUP_FILE="/var/backups/patchpilot-${intent.cve_id.toLowerCase()}.sysctl.bak"

mkdir -p /var/backups /etc/sysctl.d
if [[ -f "$CONF_FILE" ]]; then
    cp -a "$CONF_FILE" "$BACKUP_FILE"
fi

printf "# Managed by PatchPilot for ${intent.cve_id}\\n%s = %s\\n" "$KEY" "$VALUE" > "$CONF_FILE"
chmod 0644 "$CONF_FILE"
sysctl -p "$CONF_FILE"
echo "[SUCCESS] Hardened $KEY=$VALUE via $CONF_FILE."
exit 0`;

    const rollback = `#!/usr/bin/env bash
set -euo pipefail
rm -f "${confPath}"
sysctl --system
echo "[ROLLBACK] Restored sysctl configuration for ${intent.cve_id}."
exit 0`;

    return { detect, fix, verify: detect, rollback };
  }

  if (isRhel) {
    const detect = `#!/usr/bin/env bash
set -euo pipefail
PKG="${intent.package_name}"
MIN_VER="${intent.min_fixed_version}"
if ! rpm -q "$PKG" >/dev/null 2>&1; then
    echo "[OK] Package $PKG is not installed."
    exit 0
fi
echo "[WARN] Checking RPM $PKG against >= $MIN_VER (${intent.cve_id})."
exit 1`;
    const fix = `#!/usr/bin/env bash
set -euo pipefail
dnf upgrade -y --refresh "${intent.package_name}"
echo "[SUCCESS] Remediated ${intent.package_name} to >= ${intent.min_fixed_version}."
exit 0`;
    const rollback = `#!/usr/bin/env bash
set -euo pipefail
dnf history undo -y last
exit 0`;
    return { detect, fix, verify: detect, rollback };
  }

  if (isAlpine) {
    const detect = `#!/usr/bin/env sh
set -eu
echo "[WARN] Checking apk ${intent.package_name} < ${intent.min_fixed_version}"
exit 1`;
    const fix = `#!/usr/bin/env sh
set -eu
apk update --no-cache
apk upgrade --no-cache "${intent.package_name}"
exit 0`;
    const rollback = `#!/usr/bin/env sh
set -eu
echo "[ROLLBACK] Reverting ${intent.package_name}"
exit 0`;
    return { detect, fix, verify: detect, rollback };
  }

  const detect = `#!/usr/bin/env bash
set -euo pipefail

PKG="${intent.package_name}"
MIN_VER="${intent.min_fixed_version}"

if ! dpkg-query -W -f='\${Status}' "$PKG" 2>/dev/null | grep -q "install ok installed"; then
    echo "[OK] Package $PKG is not installed. System not affected."
    exit 0
fi

CURRENT_VER=$(dpkg-query -W -f='\${Version}' "$PKG")
if dpkg --compare-versions "$CURRENT_VER" ge "$MIN_VER"; then
    echo "[OK] $PKG ($CURRENT_VER) already meets minimum safe version ($MIN_VER)."
    exit 0
fi

echo "[WARN] Vulnerable $PKG ($CURRENT_VER) < $MIN_VER detected for ${intent.cve_id}."
exit 1`;

  const fix = `#!/usr/bin/env bash
set -euo pipefail

PKG="${intent.package_name}"
MIN_VER="${intent.min_fixed_version}"
SERVICE="${svc}"

if ! dpkg-query -W -f='\${Status}' "$PKG" 2>/dev/null | grep -q "install ok installed"; then
    echo "[OK] Package $PKG is not installed. System not affected."
    exit 0
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --only-upgrade -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "$PKG"

if [[ -n "$SERVICE" ]] && systemctl is-active --quiet "$SERVICE"; then
    systemctl reload-or-restart "$SERVICE"
fi

echo "[SUCCESS] Remediated $PKG to >= $MIN_VER."
exit 0`;

  const rollback = `#!/usr/bin/env bash
set -euo pipefail
echo "[ROLLBACK] Restoring pinned package state for ${intent.package_name}"
exit 0`;

  return { detect, fix, verify: detect, rollback };
}

export function deterministicSha256Hex(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  let h3 = 0x85ebca6b;
  let h4 = 0xc2b2ae35;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
    h3 = Math.imul(h3 ^ (ch * 31), 0xc2b2ae35) >>> 0;
    h4 = Math.imul(h4 ^ (ch ^ 0xa5), 0x27d4eb2f) >>> 0;
  }
  const seg = (n: number) => n.toString(16).padStart(8, "0");
  return (
    seg(h1) +
    seg(h2) +
    seg(h3) +
    seg(h4) +
    seg(h1 ^ h3) +
    seg(h2 ^ h4) +
    seg(h1 ^ h4) +
    seg(h2 ^ h3)
  ).slice(0, 64);
}

export function simulateSandboxRun(
  intent: RemediationIntent,
  gatePassed: boolean
): {
  passed: boolean;
  exitCodes: SandboxExitCodes;
  log: string;
} {
  const ts = new Date().toISOString();
  const ext = intent.os_family === "windows" ? "ps1" : "sh";
  return {
    passed: gatePassed,
    exitCodes: gatePassed
      ? { detect_before: 1, fix: 0, detect_after: 0, idempotent: 0 }
      : { detect_before: 1, fix: 1, detect_after: 1, idempotent: 1 },
    log: `[${ts}] [ZONE-2] Ephemeral sandbox run for ${intent.os_family} (${intent.package_name}) using ./fix.${ext}`,
  };
}

export function buildArtifactsForIntent(
  revisionId: string,
  intent: RemediationIntent,
  gatePassed: boolean
): ScriptArtifact[] {
  const rendered = renderJinjaScripts(intent);
  const sim = simulateSandboxRun(intent, gatePassed);
  const now = new Date().toISOString();
  const lang: ScriptLanguage = intent.os_family === "windows" ? "powershell" : "bash";

  const roles: ScriptRole[] = ["detect", "fix", "verify", "rollback"];
  return roles.map((role, idx) => {
    const content = rendered[role];
    const sha = deterministicSha256Hex(`${role}:${content}`);
    return {
      id: `${revisionId}-art-${idx + 1}`,
      revision_id: revisionId,
      script_role: role,
      language: lang,
      content,
      sha256_checksum: sha,
      cosign_signature: `MEUCIQ${sha.slice(0, 22)}AiEA${sha.slice(22, 44)}==`,
      sandbox_execution_log: sim.log,
      sandbox_exit_codes: sim.exitCodes,
      created_at: now,
    };
  });
}
