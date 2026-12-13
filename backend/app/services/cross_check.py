import re
from dataclasses import dataclass
from app.models import AffectedPackage
from app.schemas import RemediationIntent

SYSCTL_SECURITY_ALLOWLIST = frozenset(
    {
        "kernel.unprivileged_bpf_disabled",
        "net.ipv4.ip_forward",
        "kernel.kptr_restrict",
        "kernel.dmesg_restrict",
        "fs.protected_symlinks",
        "net.ipv4.conf.all.accept_redirects",
    }
)

WINDOWS_REGISTRY_ALLOWLIST = frozenset(
    {
        r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server",
        r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinHttp",
    }
)


@dataclass
class CrossCheckResult:
    passed: bool
    checks: list[dict]


def _tokenize_version(ver: str) -> list[tuple[int, str]]:
    cleaned = re.sub(r"^\d+:", "", ver.strip())
    parts = re.split(r"[.+~:-]+", cleaned)
    tokens: list[tuple[int, str]] = []
    for p in parts:
        if p.isdigit():
            tokens.append((0, str(int(p)).zfill(12)))
        else:
            tokens.append((1, p))
    return tokens


def compare_versions(a: str, b: str) -> int:
    ta = _tokenize_version(a)
    tb = _tokenize_version(b)
    if ta > tb:
        return 1
    if ta < tb:
        return -1
    return 0


def run_vendor_cross_check(
    intent: RemediationIntent, affected_packages: list[AffectedPackage]
) -> CrossCheckResult:
    pkg_match = next(
        (
            p
            for p in affected_packages
            if p.cve_id == intent.cve_id
            and p.package_name.lower() == intent.package_name.lower()
        ),
        None,
    )

    checks = [
        {
            "id": "pkg_exists",
            "label": "Package exists in affected_packages",
            "passed": pkg_match is not None,
            "detail": (
                f"Matched {pkg_match.ecosystem} / {pkg_match.package_name} ({pkg_match.vex_status})"
                if pkg_match
                else f"Package '{intent.package_name}' not found in ground-truth affected_packages for {intent.cve_id}"
            ),
        },
        {
            "id": "version_floor",
            "label": "min_fixed_version >= vendor fixed_version",
            "passed": bool(
                pkg_match
                and pkg_match.fixed_version
                and compare_versions(intent.min_fixed_version, pkg_match.fixed_version) >= 0
            ),
            "detail": (
                f"Intent floor {intent.min_fixed_version} vs vendor fixed {pkg_match.fixed_version}"
                if pkg_match and pkg_match.fixed_version
                else "No vendor fixed_version recorded"
            ),
        },
    ]

    if intent.action_type == "sysctl_param":
        allowed = intent.sysctl_key in SYSCTL_SECURITY_ALLOWLIST
        checks.append(
            {
                "id": "sysctl_allowlist",
                "label": "sysctl_key on explicit security allowlist",
                "passed": allowed,
                "detail": (
                    f"{intent.sysctl_key} approved on Zone 1 allowlist"
                    if allowed
                    else f"{intent.sysctl_key} is NOT on explicit sysctl allowlist"
                ),
            }
        )

    if intent.action_type == "registry_hardening":
        allowed = intent.registry_path in WINDOWS_REGISTRY_ALLOWLIST
        checks.append(
            {
                "id": "registry_allowlist",
                "label": "Windows registry_path on explicit security allowlist",
                "passed": allowed,
                "detail": (
                    f"{intent.registry_path} approved on Windows policy allowlist"
                    if allowed
                    else f"{intent.registry_path} is NOT on explicit Windows registry allowlist"
                ),
            }
        )

    return CrossCheckResult(passed=all(c["passed"] for c in checks), checks=checks)
