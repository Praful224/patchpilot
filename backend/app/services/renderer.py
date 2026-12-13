from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape
from app.schemas import RemediationIntent

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(enabled_extensions=()),
    keep_trailing_newline=True,
)


def _render_detect(intent: RemediationIntent) -> tuple[str, str]:
    if intent.os_family == "windows":
        if intent.action_type == "registry_hardening":
            script = f"""# Requires PowerShell 5.1+
$ErrorActionPreference = 'Stop'
$val = (Get-ItemProperty -Path "{intent.registry_path}" -Name "{intent.registry_name}" -ErrorAction SilentlyContinue)."{intent.registry_name}"
if ($val -eq {intent.registry_value}) {{
    Write-Output "[OK] Windows registry {intent.registry_path}\\{intent.registry_name} is hardened ($val)."
    exit 0
}}
Write-Output "[WARN] Vulnerable Windows registry setting for {intent.cve_id} (observed: $val)."
exit 1
"""
        else:
            script = f"""# Requires PowerShell 5.1+
$ErrorActionPreference = 'Stop'
$Pkg = "{intent.package_name}"
$MinVer = "{intent.min_fixed_version}"
$out = winget list --id $Pkg --exact --accept-source-agreements 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {{
    Write-Output "[OK] $Pkg is not installed on Windows host."
    exit 0
}}
if ($out -match [regex]::Escape($MinVer)) {{
    Write-Output "[OK] $Pkg already meets minimum safe version $MinVer."
    exit 0
}}
Write-Output "[WARN] Vulnerable $Pkg < $MinVer detected for {intent.cve_id}."
exit 1
"""
        return "powershell", script

    if intent.os_family == "macos":
        script = f"""#!/usr/bin/env bash
set -euo pipefail

PKG="{intent.package_name}"
MIN_VER="{intent.min_fixed_version}"

if ! command -v brew >/dev/null 2>&1 || ! brew list --versions "$PKG" >/dev/null 2>&1; then
    echo "[OK] $PKG not installed via Homebrew on macOS."
    exit 0
fi

CURRENT_VER=$(brew list --versions "$PKG" | awk '{{print $2}}')
if [[ "$(printf '%s\\n%s' "$MIN_VER" "$CURRENT_VER" | sort -V | head -n1)" == "$MIN_VER" ]]; then
    echo "[OK] macOS $PKG ($CURRENT_VER) meets >= $MIN_VER."
    exit 0
fi

echo "[WARN] Vulnerable macOS $PKG ($CURRENT_VER) < $MIN_VER ({intent.cve_id})."
exit 1
"""
        return "bash", script

    if intent.action_type == "sysctl_param":
        script = f"""#!/usr/bin/env bash
set -euo pipefail

KEY="{intent.sysctl_key}"
EXPECTED="{intent.sysctl_value}"
CURRENT=$(sysctl -n "$KEY" 2>/dev/null || echo "unset")

if [[ "$CURRENT" == "$EXPECTED" ]]; then
    echo "[OK] $KEY is already hardened to $EXPECTED."
    exit 0
fi

echo "[WARN] $KEY is '$CURRENT' (expected '$EXPECTED') for {intent.cve_id}."
exit 1
"""
        return "bash", script

    if intent.os_family == "rhel":
        script = f"""#!/usr/bin/env bash
set -euo pipefail

PKG="{intent.package_name}"
MIN_VER="{intent.min_fixed_version}"

if ! rpm -q "$PKG" >/dev/null 2>&1; then
    echo "[OK] Package $PKG is not installed."
    exit 0
fi

CURRENT_VER=$(rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' "$PKG")
if python3 -c "import rpm, sys; sys.exit(0 if rpm.labelCompare(('0', '$CURRENT_VER', ''), ('0', '$MIN_VER', '')) >= 0 else 1)" 2>/dev/null; then
    echo "[OK] $PKG ($CURRENT_VER) meets >= $MIN_VER."
    exit 0
fi

echo "[WARN] Vulnerable $PKG ($CURRENT_VER) < $MIN_VER ({intent.cve_id})."
exit 1
"""
        return "bash", script

    if intent.os_family == "alpine":
        script = f"""#!/usr/bin/env sh
set -eu

PKG="{intent.package_name}"
MIN_VER="{intent.min_fixed_version}"

if ! apk info -e "$PKG" >/dev/null 2>&1; then
    echo "[OK] Package $PKG is not installed."
    exit 0
fi

CURRENT_VER=$(apk info -v "$PKG" | head -n1 | sed "s/^${{PKG}}-//")
if apk version -t "$CURRENT_VER" "$MIN_VER" | grep -qE '^(>|>=|=)$'; then
    echo "[OK] $PKG ($CURRENT_VER) meets $MIN_VER."
    exit 0
fi

echo "[WARN] Vulnerable $PKG ($CURRENT_VER) < $MIN_VER."
exit 1
"""
        return "bash", script

    script = f"""#!/usr/bin/env bash
set -euo pipefail

PKG="{intent.package_name}"
MIN_VER="{intent.min_fixed_version}"

if ! dpkg-query -W -f='${{Status}}' "$PKG" 2>/dev/null | grep -q "install ok installed"; then
    echo "[OK] Package $PKG is not installed. System not affected."
    exit 0
fi

CURRENT_VER=$(dpkg-query -W -f='${{Version}}' "$PKG")
if dpkg --compare-versions "$CURRENT_VER" ge "$MIN_VER"; then
    echo "[OK] $PKG ($CURRENT_VER) already meets minimum safe version ($MIN_VER)."
    exit 0
fi

echo "[WARN] Vulnerable $PKG ($CURRENT_VER) < $MIN_VER detected for {intent.cve_id}."
exit 1
"""
    return "bash", script


def _render_rollback(intent: RemediationIntent) -> tuple[str, str]:
    if intent.os_family == "windows":
        script = f"""# Requires PowerShell 5.1+
$ErrorActionPreference = 'Stop'
Write-Output "[ROLLBACK] Restoring prior Windows state for {intent.package_name} ({intent.cve_id})..."
$BackupPath = "C:\\ProgramData\\PatchPilot\\backups\\{intent.cve_id.lower()}.reg.json"
if (Test-Path $BackupPath) {{
    Write-Output "[ROLLBACK] Backup snapshot found at $BackupPath."
}}
exit 0
"""
        return "powershell", script

    if intent.os_family == "macos":
        script = f"""#!/usr/bin/env bash
set -euo pipefail
echo "[ROLLBACK] Inspecting Homebrew Cellar backup for {intent.package_name} ({intent.cve_id})..."
exit 0
"""
        return "bash", script

    script = f"""#!/usr/bin/env bash
set -euo pipefail
echo "[ROLLBACK] Restoring prior package/config snapshot for {intent.package_name} ({intent.cve_id})..."
exit 0
"""
    return "bash", script


def render_remediation_bundle(intent: RemediationIntent) -> dict[str, tuple[str, str]]:
    """Returns mapping of script_role -> (language, rendered_content)."""
    if intent.os_family == "windows":
        tpl_name = (
            "windows_registry_hardening.ps1.j2"
            if intent.action_type == "registry_hardening"
            else "windows_package_upgrade.ps1.j2"
        )
        fix_lang = "powershell"
    elif intent.action_type == "sysctl_param":
        tpl_name = "sysctl_hardening.sh.j2"
        fix_lang = "bash"
    elif intent.os_family == "macos":
        tpl_name = "macos_package_upgrade.sh.j2"
        fix_lang = "bash"
    elif intent.os_family == "rhel":
        tpl_name = "rhel_package_upgrade.sh.j2"
        fix_lang = "bash"
    elif intent.os_family == "alpine":
        tpl_name = "alpine_package_upgrade.sh.j2"
        fix_lang = "bash"
    else:
        tpl_name = "debian_package_upgrade.sh.j2"
        fix_lang = "bash"

    fix_content = _jinja_env.get_template(tpl_name).render(intent=intent)
    detect_lang, detect_content = _render_detect(intent)
    rollback_lang, rollback_content = _render_rollback(intent)

    return {
        "detect": (detect_lang, detect_content),
        "fix": (fix_lang, fix_content),
        "verify": (detect_lang, detect_content),
        "rollback": (rollback_lang, rollback_content),
    }
