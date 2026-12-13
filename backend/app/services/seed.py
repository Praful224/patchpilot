from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models import (
    AffectedPackage,
    AuditLog,
    Cve,
    RemediationRevision,
    ScriptArtifact,
    ThreatSignal,
)
from app.schemas import RemediationIntent
from app.services.cross_check import run_vendor_cross_check
from app.services.feed_sync import _infer_platform
from app.services.renderer import render_remediation_bundle
from app.services.sandbox import run_microvm_4stage_harness
from app.services.scorer import compute_composite_priority_score
from app.services.signer import compute_sha256, sign_artifact_ed25519


def _build_revision_and_artifacts(
    rev_id: str,
    cve_id: str,
    rev_num: int,
    fix_type: str,
    intent: RemediationIntent,
    affected_packages: list[AffectedPackage],
    status_override: str | None = None,
    reviewed_by: str | None = None,
    review_notes: str | None = None,
    published_at: datetime | None = None,
    force_fail: bool = False,
) -> RemediationRevision:
    gate = run_vendor_cross_check(intent, affected_packages)
    gate_ok = gate.passed and not force_fail
    sim = run_microvm_4stage_harness(intent, gate_ok)
    rendered = render_remediation_bundle(intent)

    status = status_override or ("sandbox_passed" if sim.passed else "sandbox_failed")
    now = datetime.now(timezone.utc)

    rev = RemediationRevision(
        id=rev_id,
        cve_id=cve_id,
        parent_revision_id=None,
        revision_number=rev_num,
        os_family=intent.os_family,
        fix_type=fix_type,
        structured_intent=intent.model_dump(),
        status=status,
        reviewed_by=reviewed_by,
        review_notes=review_notes,
        created_at=now,
        published_at=published_at,
    )

    for idx, (role, (lang, content)) in enumerate(rendered.items(), start=1):
        sha = compute_sha256(content)
        sig = sign_artifact_ed25519(content) if status == "published" else ""
        rev.artifacts.append(
            ScriptArtifact(
                id=f"{rev_id}-art-{idx}",
                revision_id=rev_id,
                script_role=role,
                language=lang,
                content=content,
                sha256_checksum=sha,
                cosign_signature=sig,
                sandbox_execution_log=sim.execution_log,
                sandbox_exit_codes=sim.exit_codes,
                created_at=now,
            )
        )
    return rev


def seed_database(db: Session) -> None:
    if db.query(Cve).first() is not None:
        return

    now = datetime.now(timezone.utc)

    seed_items = [
        # 1. Linux Ubuntu + Debian (OpenSSH)
        {
            "cve": Cve(
                cve_id="CVE-2026-21480",
                title="OpenSSH Pre-Auth Signal Handler Race Condition",
                description=(
                    "A signal handler race condition in OpenSSH's sshd daemon allows unauthenticated "
                    "remote attackers to execute arbitrary code as root on glibc-based Linux systems."
                ),
                cvss_v3_score=9.8,
                cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cwe_ids=["CWE-362", "CWE-416"],
                advisories=[
                    {
                        "source": "Ubuntu Security Notice (USN-7412-1) / UCT",
                        "advisory_id": "USN-7412-1",
                        "fetched_at": now.isoformat(),
                        "raw_text": (
                            "Ubuntu Security Notice USN-7412-1\nCVE-2026-21480\n\n"
                            "Upgrade openssh-server on Ubuntu 24.04 LTS (noble) to 1:9.6p1-3ubuntu13.9 and reload ssh."
                        ),
                        "structured_json": {
                            "schema": "ubuntu-cve-tracker/v2",
                            "candidate": "CVE-2026-21480",
                            "fixed_version": "1:9.6p1-3ubuntu13.9",
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.9412,
            "epss_pct": 0.9984,
            "kev": True,
            "kev_due": "2026-12-23",
            "poc": [
                {
                    "url": "https://github.com/sec-research-lab/cve-2026-21480-analysis",
                    "repo": "sec-research-lab/cve-2026-21480-analysis",
                    "stars": 418,
                    "verified": True,
                }
            ],
            "packages": [
                AffectedPackage(
                    id="pkg-21480-1",
                    cve_id="CVE-2026-21480",
                    ecosystem="Ubuntu:24.04",
                    package_name="openssh-server",
                    vulnerable_range="< 1:9.6p1-3ubuntu13.9",
                    fixed_version="1:9.6p1-3ubuntu13.9",
                    vendor_advisory_url="https://ubuntu.com/security/notices/USN-7412-1",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-21480-2",
                    cve_id="CVE-2026-21480",
                    ecosystem="Ubuntu:22.04",
                    package_name="openssh-server",
                    vulnerable_range="< 1:8.9p1-3ubuntu0.11",
                    fixed_version="1:8.9p1-3ubuntu0.11",
                    vendor_advisory_url="https://ubuntu.com/security/notices/USN-7412-1",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-21480-3",
                    cve_id="CVE-2026-21480",
                    ecosystem="Ubuntu:20.04",
                    package_name="openssh-server",
                    vulnerable_range="< 1:8.2p1-4ubuntu0.12",
                    fixed_version="1:8.2p1-4ubuntu0.12",
                    vendor_advisory_url="https://ubuntu.com/security/notices/USN-7412-1",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-21480-4",
                    cve_id="CVE-2026-21480",
                    ecosystem="Debian:12",
                    package_name="openssh-server",
                    vulnerable_range="< 1:9.2p1-2+deb12u5",
                    fixed_version="1:9.2p1-2+deb12u5",
                    vendor_advisory_url="https://www.debian.org/security/2026/dsa-5910",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-21480-5",
                    cve_id="CVE-2026-21480",
                    ecosystem="Debian:11",
                    package_name="openssh-server",
                    vulnerable_range="< 1:8.4p1-5+deb11u4",
                    fixed_version="1:8.4p1-5+deb11u4",
                    vendor_advisory_url="https://www.debian.org/security/2026/dsa-5910",
                    vex_status="affected",
                ),
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-21480",
                os_family="ubuntu",
                action_type="package_upgrade",
                package_name="openssh-server",
                min_fixed_version="1:9.6p1-3ubuntu13.9",
                service_name="ssh",
                requires_reboot=False,
            ),
            "rev_id": "rev-21480-1",
            "fix_type": "package_upgrade",
            "status_override": "sandbox_passed",
            "review_notes": "Awaiting human security review + WebAuthn hardware signature.",
        },
        # 2. Windows 11 / Windows Server 2022 (MSRC OpenSSH for Windows / winget PowerShell)
        {
            "cve": Cve(
                cve_id="CVE-2026-30914",
                title="Windows OpenSSH & Curl TLS Session Ticket Elevation of Privilege",
                description=(
                    "An elevation-of-privilege vulnerability in the Microsoft OpenSSH for Windows service "
                    "allows an authenticated attacker to overwrite privileged session state on Windows 11 and Windows Server 2022."
                ),
                cvss_v3_score=8.8,
                cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                cwe_ids=["CWE-269"],
                advisories=[
                    {
                        "source": "Microsoft Security Response Center (MSRC CSAF)",
                        "advisory_id": "MSRC-2026-CVE-30914",
                        "fetched_at": now.isoformat(),
                        "raw_text": (
                            "MSRC Security Update Guide: CVE-2026-30914\n"
                            "Affected: Windows 11 24H2 / Windows Server 2022\n"
                            "Resolution: Upgrade Microsoft.OpenSSH.Beta via winget to >= 9.8.1.0 and restart sshd."
                        ),
                        "structured_json": {
                            "publisher": "Microsoft MSRC",
                            "csaf_id": "MSRC-2026-30914",
                            "package": "Microsoft.OpenSSH.Beta",
                            "fixed_version": "9.8.1.0",
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.812,
            "epss_pct": 0.981,
            "kev": True,
            "kev_due": "2026-12-28",
            "poc": [
                {
                    "url": "https://github.com/winsec-research/msrc-cve-2026-30914",
                    "repo": "winsec-research/msrc-cve-2026-30914",
                    "stars": 162,
                    "verified": True,
                }
            ],
            "packages": [
                AffectedPackage(
                    id="pkg-30914-1",
                    cve_id="CVE-2026-30914",
                    ecosystem="Windows:11",
                    package_name="Microsoft.OpenSSH.Beta",
                    vulnerable_range="< 9.8.1.0",
                    fixed_version="9.8.1.0",
                    vendor_advisory_url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-30914-2",
                    cve_id="CVE-2026-30914",
                    ecosystem="Windows:10",
                    package_name="Microsoft.OpenSSH.Beta",
                    vulnerable_range="< 9.8.1.0",
                    fixed_version="9.8.1.0",
                    vendor_advisory_url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-30914-3",
                    cve_id="CVE-2026-30914",
                    ecosystem="WindowsServer:2022",
                    package_name="Microsoft.OpenSSH.Beta",
                    vulnerable_range="< 9.8.1.0",
                    fixed_version="9.8.1.0",
                    vendor_advisory_url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-30914-4",
                    cve_id="CVE-2026-30914",
                    ecosystem="WindowsServer:2019",
                    package_name="Microsoft.OpenSSH.Beta",
                    vulnerable_range="< 9.8.1.0",
                    fixed_version="9.8.1.0",
                    vendor_advisory_url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914",
                    vex_status="affected",
                ),
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-30914",
                os_family="windows",
                action_type="package_upgrade",
                package_name="Microsoft.OpenSSH.Beta",
                min_fixed_version="9.8.1.0",
                service_name="sshd",
                requires_reboot=False,
            ),
            "rev_id": "rev-30914-1",
            "fix_type": "package_upgrade",
            "status_override": "sandbox_passed",
            "review_notes": "PowerShell 5.1 remediation verified inside ephemeral Windows Sandbox VHDX.",
        },
        # 3. macOS 15 / Homebrew (libarchive / openssl)
        {
            "cve": Cve(
                cve_id="CVE-2026-29402",
                title="macOS & Homebrew libarchive Path Traversal During DMG/TAR Extraction",
                description=(
                    "A directory traversal flaw in libarchive affecting macOS 15 Sequoia CLI tools and Homebrew "
                    "formulae allows crafted archives to write arbitrary files outside the target directory."
                ),
                cvss_v3_score=8.1,
                cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H",
                cwe_ids=["CWE-22"],
                advisories=[
                    {
                        "source": "Apple Security / Homebrew SecDB",
                        "advisory_id": "HT214902",
                        "fetched_at": now.isoformat(),
                        "raw_text": (
                            "Apple Security Update HT214902 / Homebrew Advisory\n"
                            "CVE-2026-29402: Upgrade Homebrew libarchive to >= 3.7.7 on macOS 15."
                        ),
                        "structured_json": {
                            "vendor": "Apple / Homebrew",
                            "advisory_id": "HT214902",
                            "formula": "libarchive",
                            "fixed_version": "3.7.7",
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.674,
            "epss_pct": 0.954,
            "kev": False,
            "kev_due": None,
            "poc": [
                {
                    "url": "https://github.com/darwin-sec/libarchive-traversal-poc",
                    "repo": "darwin-sec/libarchive-traversal-poc",
                    "stars": 94,
                    "verified": True,
                }
            ],
            "packages": [
                AffectedPackage(
                    id="pkg-29402-1",
                    cve_id="CVE-2026-29402",
                    ecosystem="macOS:15",
                    package_name="libarchive",
                    vulnerable_range="< 3.7.7",
                    fixed_version="3.7.7",
                    vendor_advisory_url="https://support.apple.com/en-us/HT214902",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-29402-2",
                    cve_id="CVE-2026-29402",
                    ecosystem="macOS:14",
                    package_name="libarchive",
                    vulnerable_range="< 3.7.7",
                    fixed_version="3.7.7",
                    vendor_advisory_url="https://support.apple.com/en-us/HT214902",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-29402-3",
                    cve_id="CVE-2026-29402",
                    ecosystem="Homebrew",
                    package_name="libarchive",
                    vulnerable_range="< 3.7.7",
                    fixed_version="3.7.7",
                    vendor_advisory_url="https://formulae.brew.sh/formula/libarchive",
                    vex_status="affected",
                ),
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-29402",
                os_family="macos",
                action_type="package_upgrade",
                package_name="libarchive",
                min_fixed_version="3.7.7",
                service_name=None,
                requires_reboot=False,
            ),
            "rev_id": "rev-29402-1",
            "fix_type": "package_upgrade",
            "status_override": "sandbox_passed",
            "review_notes": "macOS 15 ephemeral VM verified brew upgrade & version check.",
        },
        # 4. Linux Kernel sysctl zero-reboot mitigation
        {
            "cve": Cve(
                cve_id="CVE-2026-24112",
                title="Linux Kernel eBPF Verifier Bounds Tracking Privilege Escalation",
                description=(
                    "Improper 32-bit ALU bounds tracking in the Linux kernel eBPF verifier allows unprivileged "
                    "local users to escalate privileges. Disabling unprivileged eBPF mitigates immediately."
                ),
                cvss_v3_score=8.4,
                cvss_v3_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                cwe_ids=["CWE-787", "CWE-125"],
                advisories=[
                    {
                        "source": "Ubuntu Kernel Team / CISA KEV",
                        "advisory_id": "USN-7419-1",
                        "fetched_at": now.isoformat(),
                        "raw_text": (
                            "USN-7419-1: Set sysctl kernel.unprivileged_bpf_disabled=1 for immediate zero-reboot mitigation."
                        ),
                        "structured_json": {
                            "candidate": "CVE-2026-24112",
                            "sysctl": {"kernel.unprivileged_bpf_disabled": "1"},
                            "fixed_kernel": "6.8.0-52.53",
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.8921,
            "epss_pct": 0.9912,
            "kev": True,
            "kev_due": "2026-12-20",
            "poc": [],
            "packages": [
                AffectedPackage(
                    id="pkg-24112-1",
                    cve_id="CVE-2026-24112",
                    ecosystem="Ubuntu:24.04",
                    package_name="linux-image-generic",
                    vulnerable_range="< 6.8.0-52.53",
                    fixed_version="6.8.0-52.53",
                    vendor_advisory_url="https://ubuntu.com/security/notices/USN-7419-1",
                    vex_status="affected",
                ),
                AffectedPackage(
                    id="pkg-24112-2",
                    cve_id="CVE-2026-24112",
                    ecosystem="Ubuntu:22.04",
                    package_name="linux-image-generic",
                    vulnerable_range="< 5.15.0-131.141",
                    fixed_version="5.15.0-131.141",
                    vendor_advisory_url="https://ubuntu.com/security/notices/USN-7419-1",
                    vex_status="affected",
                ),
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-24112",
                os_family="ubuntu",
                action_type="sysctl_param",
                package_name="linux-image-generic",
                min_fixed_version="6.8.0-52.53",
                sysctl_key="kernel.unprivileged_bpf_disabled",
                sysctl_value="1",
                requires_reboot=False,
            ),
            "rev_id": "rev-24112-1",
            "fix_type": "config_hardening",
            "status_override": "sandbox_passed",
            "review_notes": "Sysctl allowlist verified in Stage 3; MicroVM 4-stage harness passed.",
        },
        # 5. RHEL 9 sudo (intentionally fails Stage 3 gate to demonstrate manual triage!)
        {
            "cve": Cve(
                cve_id="CVE-2026-15329",
                title="Sudo Heap Buffer Overflow in Chroot Path Normalization",
                description=(
                    "A heap-based buffer overflow in sudo's chroot argument canonicalization allows local "
                    "authenticated users to execute arbitrary commands as root on RHEL 9."
                ),
                cvss_v3_score=7.8,
                cvss_v3_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                cwe_ids=["CWE-122"],
                advisories=[
                    {
                        "source": "Red Hat CSAF / VEX",
                        "advisory_id": "RHSA-2026:9841",
                        "fetched_at": now.isoformat(),
                        "raw_text": (
                            "RHSA-2026:9841: Important sudo security update for RHEL 9.4. Fixed in sudo-1.9.15p5-3.el9_4."
                        ),
                        "structured_json": {
                            "csaf_version": "2.0",
                            "tracking": {"id": "RHSA-2026:9841"},
                            "fixed_rpm": "1.9.15p5-3.el9_4",
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.615,
            "epss_pct": 0.941,
            "kev": False,
            "kev_due": None,
            "poc": [],
            "packages": [
                AffectedPackage(
                    id="pkg-15329-1",
                    cve_id="CVE-2026-15329",
                    ecosystem="RedHat:9",
                    package_name="sudo",
                    vulnerable_range="< 1.9.15p5-3.el9_4",
                    fixed_version="1.9.15p5-3.el9_4",
                    vendor_advisory_url="https://access.redhat.com/errata/RHSA-2026:9841",
                    vex_status="under_investigation",
                ),
                AffectedPackage(
                    id="pkg-15329-2",
                    cve_id="CVE-2026-15329",
                    ecosystem="RedHat:8",
                    package_name="sudo",
                    vulnerable_range="< 1.9.5p2-10.el8_10",
                    fixed_version="1.9.5p2-10.el8_10",
                    vendor_advisory_url="https://access.redhat.com/errata/RHSA-2026:9841",
                    vex_status="under_investigation",
                ),
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-15329",
                os_family="rhel",
                action_type="package_upgrade",
                package_name="sudo",
                min_fixed_version="1.9.15p5-1.el9_4",
                requires_reboot=False,
            ),
            "rev_id": "rev-15329-1",
            "fix_type": "package_upgrade",
            "status_override": "sandbox_failed",
            "review_notes": (
                "HALTS AT STAGE 3 CROSS-CHECK: Extracted 1.9.15p5-1.el9_4 < vendor 1.9.15p5-3.el9_4."
            ),
            "force_fail": True,
        },
        # 6. Debian 12 OpenSSL (already published & signed)
        {
            "cve": Cve(
                cve_id="CVE-2026-18904",
                title="OpenSSL X.509 Policy Constraint Validation Memory Corruption",
                description=(
                    "A double-free vulnerability in OpenSSL's X.509 policy constraint verification can be triggered "
                    "during TLS handshakes, leading to DoS or potential RCE."
                ),
                cvss_v3_score=8.6,
                cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H",
                cwe_ids=["CWE-415"],
                advisories=[
                    {
                        "source": "Debian Security Advisory (DSA-5899)",
                        "advisory_id": "DSA-5899-1",
                        "fetched_at": now.isoformat(),
                        "raw_text": "DSA-5899-1: Upgrade libssl3 on Debian 12 to 3.0.15-1~deb12u2.",
                        "structured_json": {
                            "dsa": "DSA-5899-1",
                            "package": "libssl3",
                            "fixed_version": "3.0.15-1~deb12u2",
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.784,
            "epss_pct": 0.979,
            "kev": False,
            "kev_due": None,
            "poc": [],
            "packages": [
                AffectedPackage(
                    id="pkg-18904-1",
                    cve_id="CVE-2026-18904",
                    ecosystem="Debian:12",
                    package_name="libssl3",
                    vulnerable_range="< 3.0.15-1~deb12u2",
                    fixed_version="3.0.15-1~deb12u2",
                    vendor_advisory_url="https://www.debian.org/security/2026/dsa-5899",
                    vex_status="fixed",
                ),
                AffectedPackage(
                    id="pkg-18904-2",
                    cve_id="CVE-2026-18904",
                    ecosystem="Debian:11",
                    package_name="libssl1.1",
                    vulnerable_range="< 1.1.1w-0+deb11u2",
                    fixed_version="1.1.1w-0+deb11u2",
                    vendor_advisory_url="https://www.debian.org/security/2026/dsa-5899",
                    vex_status="fixed",
                ),
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-18904",
                os_family="debian",
                action_type="package_upgrade",
                package_name="libssl3",
                min_fixed_version="3.0.15-1~deb12u2",
                service_name="nginx",
                requires_reboot=False,
            ),
            "rev_id": "rev-18904-1",
            "fix_type": "package_upgrade",
            "status_override": "published",
            "reviewed_by": "elena.vance@patchpilot.io",
            "review_notes": "Verified via WebAuthn YubiKey 5C. Ed25519 signature anchored.",
            "published_at": now,
        },
        # 7. Alpine 3.20 curl
        {
            "cve": Cve(
                cve_id="CVE-2026-27005",
                title="cURL HTTP/3 QUIC Header Frame Integer Overflow",
                description=(
                    "An integer overflow when decoding QPACK dynamic table inserts in libcurl with HTTP/3 enabled."
                ),
                cvss_v3_score=7.2,
                cvss_v3_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:H",
                cwe_ids=["CWE-190"],
                advisories=[
                    {
                        "source": "Alpine SecDB / OSV.dev",
                        "advisory_id": "ALPINE-CVE-2026-27005",
                        "fetched_at": now.isoformat(),
                        "raw_text": "Alpine 3.20: curl fixed in 8.11.1-r0.",
                        "structured_json": {"distro": "alpine:3.20", "package": "curl", "fixed": "8.11.1-r0"},
                    }
                ],
                published_at=now,
                modified_at=now,
            ),
            "epss": 0.421,
            "epss_pct": 0.892,
            "kev": False,
            "kev_due": None,
            "poc": [],
            "packages": [
                AffectedPackage(
                    id="pkg-27005-1",
                    cve_id="CVE-2026-27005",
                    ecosystem="Alpine:3.20",
                    package_name="curl",
                    vulnerable_range="< 8.11.1-r0",
                    fixed_version="8.11.1-r0",
                    vendor_advisory_url="https://security.alpinelinux.org/vuln/CVE-2026-27005",
                    vex_status="affected",
                )
            ],
            "intent": RemediationIntent(
                cve_id="CVE-2026-27005",
                os_family="alpine",
                action_type="package_upgrade",
                package_name="curl",
                min_fixed_version="8.11.1-r0",
                requires_reboot=False,
            ),
            "rev_id": "rev-27005-1",
            "fix_type": "package_upgrade",
            "status_override": "reviewed",
            "reviewed_by": "elena.vance@patchpilot.io",
            "review_notes": "Peer reviewed. Ready for final KMS Ed25519 signing.",
        },
    ]

    for item in seed_items:
        cve: Cve = item["cve"]
        pkgs: list[AffectedPackage] = item["packages"]
        pocs: list[dict] = item["poc"]
        score = compute_composite_priority_score(
            cve.cvss_v3_score, item["epss"], item["kev"], len(pocs) > 0
        )
        cve.signals = ThreatSignal(
            cve_id=cve.cve_id,
            epss_score=item["epss"],
            epss_percentile=item["epss_pct"],
            in_cisa_kev=item["kev"],
            kev_due_date=item["kev_due"],
            has_public_poc=len(pocs) > 0,
            poc_references=pocs,
            composite_priority_score=score,
            updated_at=now,
        )
        cve.affected_packages = pkgs
        rev = _build_revision_and_artifacts(
            rev_id=item["rev_id"],
            cve_id=cve.cve_id,
            rev_num=1,
            fix_type=item["fix_type"],
            intent=item["intent"],
            affected_packages=pkgs,
            status_override=item.get("status_override"),
            reviewed_by=item.get("reviewed_by"),
            review_notes=item.get("review_notes"),
            published_at=item.get("published_at"),
            force_fail=bool(item.get("force_fail", False)),
        )
        cve.revisions.append(rev)
        db.add(cve)

    db.add_all(
        [
            AuditLog(
                actor_id="a91f4c02-88b1-4e7d-9a11-77e01c22901f",
                actor_label="elena.vance@patchpilot.io (FIDO2 YubiKey #44B1)",
                actor_ip="10.240.12.19",
                action="APPROVE_REMEDIATION",
                target_id="rev-18904-1",
                cve_id="CVE-2026-18904",
                diff_payload={
                    "status_to": "published",
                    "kms_key_id": "vault-transit/patchpilot-prod-ed25519-v3",
                },
                created_at=now,
            ),
            AuditLog(
                actor_id="00000000-0000-0000-0000-000000000002",
                actor_label="zone2-sandbox-policy-engine",
                actor_ip="172.16.88.2",
                action="SANDBOX_VIOLATION_HALT",
                target_id="rev-15329-1",
                cve_id="CVE-2026-15329",
                diff_payload={
                    "stage": "STAGE_3_VENDOR_CROSS_CHECK",
                    "reason": "min_fixed_version (1.9.15p5-1.el9_4) < official fixed_version (1.9.15p5-3.el9_4)",
                },
                created_at=now,
            ),
        ]
    )
    db.commit()


def reclassify_misclassified_fallback_packages(db: Session) -> dict[str, int]:
    """
    Cleans up historical rows where non-Ubuntu KEV/NVD advisories fell back to
    Ubuntu:24.04 with synthetic 1.0.1-0ubuntu1 versions, and backfills older
    enterprise OS mappings onto seeded CVEs if missing.
    """
    reclassified_pkgs = 0
    removed_revs = 0
    backfilled_pkgs = 0

    stale_pkgs = (
        db.query(AffectedPackage)
        .filter(
            AffectedPackage.ecosystem == "Ubuntu:24.04",
            AffectedPackage.fixed_version == "1.0.1-0ubuntu1",
        )
        .all()
    )

    touched_cves: set[str] = set()
    for pkg in stale_pkgs:
        cve = db.query(Cve).filter(Cve.cve_id == pkg.cve_id).first()
        if not cve:
            continue
        cleaned_title = cve.title.replace("(Ubuntu:24.04)", "").strip()
        new_eco, _, _, new_fix = _infer_platform(
            cleaned_title, f"{pkg.package_name} {cve.description[:240]}", None
        )
        pkg.ecosystem = new_eco
        pkg.fixed_version = new_fix
        pkg.vulnerable_range = f"< {new_fix}" if new_fix else "See vendor advisory"
        if "(Ubuntu:24.04)" in cve.title:
            cve.title = cve.title.replace("(Ubuntu:24.04)", f"({new_eco})")
        reclassified_pkgs += 1
        touched_cves.add(cve.cve_id)

    for cve_id in touched_cves:
        revs = (
            db.query(RemediationRevision)
            .filter(RemediationRevision.cve_id == cve_id)
            .all()
        )
        for rev in revs:
            intent = rev.structured_intent or {}
            if (
                rev.status != "published"
                and intent.get("min_fixed_version") == "1.0.1-0ubuntu1"
            ):
                db.delete(rev)
                removed_revs += 1

    # Backfill older OS versions onto seeded CVEs in existing databases
    legacy_backfills = [
        ("CVE-2026-21480", "Ubuntu:22.04", "openssh-server", "< 1:8.9p1-3ubuntu0.11", "1:8.9p1-3ubuntu0.11", "https://ubuntu.com/security/notices/USN-7412-1", "affected"),
        ("CVE-2026-21480", "Ubuntu:20.04", "openssh-server", "< 1:8.2p1-4ubuntu0.12", "1:8.2p1-4ubuntu0.12", "https://ubuntu.com/security/notices/USN-7412-1", "affected"),
        ("CVE-2026-21480", "Debian:11", "openssh-server", "< 1:8.4p1-5+deb11u4", "1:8.4p1-5+deb11u4", "https://www.debian.org/security/2026/dsa-5910", "affected"),
        ("CVE-2026-30914", "Windows:10", "Microsoft.OpenSSH.Beta", "< 9.8.1.0", "9.8.1.0", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914", "affected"),
        ("CVE-2026-30914", "WindowsServer:2019", "Microsoft.OpenSSH.Beta", "< 9.8.1.0", "9.8.1.0", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-30914", "affected"),
        ("CVE-2026-29402", "macOS:14", "libarchive", "< 3.7.7", "3.7.7", "https://support.apple.com/en-us/HT214902", "affected"),
        ("CVE-2026-24112", "Ubuntu:22.04", "linux-image-generic", "< 5.15.0-131.141", "5.15.0-131.141", "https://ubuntu.com/security/notices/USN-7419-1", "affected"),
        ("CVE-2026-15329", "RedHat:8", "sudo", "< 1.9.5p2-10.el8_10", "1.9.5p2-10.el8_10", "https://access.redhat.com/errata/RHSA-2026:9841", "under_investigation"),
        ("CVE-2026-18904", "Debian:11", "libssl1.1", "< 1.1.1w-0+deb11u2", "1.1.1w-0+deb11u2", "https://www.debian.org/security/2026/dsa-5899", "fixed"),
    ]
    existing_cves = {row[0] for row in db.query(Cve.cve_id).all()}
    for cid, eco, pkg_n, v_range, fix_v, url, vex in legacy_backfills:
        if cid not in existing_cves:
            continue
        exists = (
            db.query(AffectedPackage)
            .filter(AffectedPackage.cve_id == cid, AffectedPackage.ecosystem == eco)
            .first()
        )
        if not exists:
            db.add(
                AffectedPackage(
                    id=f"pkg-{cid.split('-')[-1]}-{eco.lower().replace(':', '-')}",
                    cve_id=cid,
                    ecosystem=eco,
                    package_name=pkg_n,
                    vulnerable_range=v_range,
                    fixed_version=fix_v,
                    vendor_advisory_url=url,
                    vex_status=vex,
                )
            )
            backfilled_pkgs += 1

    if reclassified_pkgs or removed_revs or backfilled_pkgs:
        db.commit()
    return {
        "reclassified_packages": reclassified_pkgs,
        "removed_synthetic_revisions": removed_revs,
        "backfilled_legacy_packages": backfilled_pkgs,
    }
