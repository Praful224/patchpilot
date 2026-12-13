from datetime import datetime, timedelta, timezone
import re
import uuid
import httpx
from sqlalchemy import func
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
from app.services.event_bus import event_bus
from app.services.renderer import render_remediation_bundle
from app.services.sandbox import run_microvm_4stage_harness
from app.services.scorer import compute_composite_priority_score
from app.services.signer import compute_sha256

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_SAFE_IDENT_RE = re.compile(r"[^a-zA-Z0-9._+-]+")
_SAFE_VER_RE = re.compile(r"[^a-zA-Z0-9._+:~-]+")

feed_sync_state: dict[str, object] = {
    "status": "idle",
    "last_sync_at": None,
    "last_ingested_count": 0,
    "last_updated_count": 0,
    "last_error": None,
    "sources": {
        "cisa_kev": {"url": CISA_KEV_URL, "status": "standby"},
        "first_epss": {"url": FIRST_EPSS_URL, "status": "standby"},
        "osv_dev": {"url": OSV_VULN_URL, "status": "standby"},
    },
}


def _sanitize_identifier(raw: str, fallback: str = "system-package") -> str:
    cleaned = _SAFE_IDENT_RE.sub("-", raw.strip()).strip(".-")
    return (cleaned or fallback)[:128]


def _sanitize_version(raw: str, fallback: str = "1.0.0") -> str:
    cleaned = _SAFE_VER_RE.sub(".", raw.strip()).strip(".")
    return (cleaned or fallback)[:64]


def _map_osv_ecosystem(eco: str) -> tuple[str, str | None]:
    """Maps an OSV ecosystem string (including older LTS versions) to (canonical_ecosystem, os_family)."""
    eco_low = eco.lower()
    if "ubuntu" in eco_low:
        for ver in ("24.04", "22.04", "20.04", "18.04"):
            if ver in eco_low:
                return f"Ubuntu:{ver}", "ubuntu"
        return "Ubuntu:24.04", "ubuntu"
    if "debian" in eco_low:
        for ver in ("12", "11", "10"):
            if ver in eco_low:
                return f"Debian:{ver}", "debian"
        return "Debian:12", "debian"
    if "red hat" in eco_low or "redhat" in eco_low or "rhel" in eco_low or "rocky" in eco_low or "almalinux" in eco_low:
        for ver in ("9", "8", "7"):
            if ver in eco_low:
                return f"RedHat:{ver}", "rhel"
        return "RedHat:9", "rhel"
    if "alpine" in eco_low:
        for ver in ("3.20", "3.19", "3.18"):
            if ver in eco_low:
                return f"Alpine:{ver}", "alpine"
        return "Alpine:3.20", "alpine"
    if eco in ("PyPI", "npm", "Go"):
        return eco, None
    return eco, None


def _extract_osv_packages(osv_data: dict | None) -> list[tuple[str, str | None, str, str]]:
    """Extracts all (ecosystem, os_family, package_name, fixed_version) tuples from OSV.dev."""
    if not osv_data or not isinstance(osv_data.get("affected"), list):
        return []
    out: list[tuple[str, str | None, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for aff in osv_data["affected"]:
        pkg = aff.get("package") or {}
        raw_eco = str(pkg.get("ecosystem") or "")
        name = str(pkg.get("name") or "")
        if not raw_eco or not name:
            continue
        fixed = ""
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
                    break
            if fixed:
                break
        eco, os_family = _map_osv_ecosystem(raw_eco)
        clean_name = _sanitize_identifier(name)
        if (eco, clean_name) not in seen and fixed:
            seen.add((eco, clean_name))
            out.append((eco, os_family, clean_name, _sanitize_version(fixed, "1.0.0")))
    return out[:8]


def _infer_platform(vendor: str, product: str, osv_data: dict | None) -> tuple[str, str | None, str, str | None]:
    """
    Returns (ecosystem, os_family, package_name, fixed_version_or_None).
    Never falsely maps non-Linux appliances/apps to Ubuntu.
    """
    osv_pkgs = _extract_osv_packages(osv_data)
    if osv_pkgs:
        return osv_pkgs[0]

    combined = f"{vendor} {product}".lower()
    pkg_name = _sanitize_identifier(product.replace(" ", "."), "vendor-pkg")

    if any(k in combined for k in ("microsoft", "windows", "exchange", "iis", "sharepoint", ".net")):
        if "server 2016" in combined:
            return ("WindowsServer:2016", "windows", pkg_name, None)
        if "server 2019" in combined:
            return ("WindowsServer:2019", "windows", pkg_name, None)
        if "server 2022" in combined or "windows server" in combined:
            return ("WindowsServer:2022", "windows", pkg_name, None)
        if "windows 10" in combined:
            return ("Windows:10", "windows", pkg_name, None)
        return ("Windows:11", "windows", pkg_name, None)

    if any(k in combined for k in ("apple", "macos", "darwin", "safari", "xcode")):
        if "ventura" in combined or "macos 13" in combined:
            return ("macOS:13", "macos", pkg_name, None)
        if "sonoma" in combined or "macos 14" in combined:
            return ("macOS:14", "macos", pkg_name, None)
        return ("macOS:15", "macos", pkg_name, None)

    if any(k in combined for k in ("red hat", "redhat", "rhel", "fedora", "centos", "rocky")):
        eco = "RedHat:8" if ("rhel 8" in combined or "red hat 8" in combined or "el8" in combined) else "RedHat:9"
        return (eco, "rhel", pkg_name, None)

    if "debian" in combined:
        eco = "Debian:11" if ("debian 11" in combined or "bullseye" in combined) else "Debian:12"
        return (eco, "debian", pkg_name, None)

    if "alpine" in combined:
        eco = "Alpine:3.19" if "3.19" in combined else "Alpine:3.20"
        return (eco, "alpine", pkg_name, None)

    if "ubuntu" in combined:
        if "20.04" in combined or "focal" in combined:
            return ("Ubuntu:20.04", "ubuntu", pkg_name, None)
        if "22.04" in combined or "jammy" in combined:
            return ("Ubuntu:22.04", "ubuntu", pkg_name, None)
        return ("Ubuntu:24.04", "ubuntu", pkg_name, None)

    if any(
        k in combined
        for k in (
            "pan-os", "palo alto", "fortios", "fortinet", "cisco", "juniper",
            "ivanti", "citrix", "sonicwall", "danfoss", "schneider", "siemens",
            "f5", "big-ip", "vmware", "esxi", "mikrotik", "checkpoint", "zyxel",
        )
    ):
        return ("Network:Appliance", None, pkg_name, None)

    return ("Vendor:Application", None, pkg_name, None)


def _fetch_epss_map(client: httpx.Client, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    if not cve_ids:
        return {}
    try:
        resp = client.get(FIRST_EPSS_URL, params={"cve": ",".join(cve_ids[:30])}, timeout=12.0)
        resp.raise_for_status()
        data = resp.json().get("data") or []
        out: dict[str, tuple[float, float]] = {}
        for row in data:
            cid = str(row.get("cve", "")).upper()
            if cid:
                out[cid] = (float(row.get("epss", 0.5)), float(row.get("percentile", 0.8)))
        feed_sync_state["sources"]["first_epss"]["status"] = "ok"  # type: ignore[index]
        return out
    except Exception:
        feed_sync_state["sources"]["first_epss"]["status"] = "degraded"  # type: ignore[index]
        return {}


def _fetch_osv_vuln(client: httpx.Client, cve_id: str) -> dict | None:
    try:
        resp = client.get(f"{OSV_VULN_URL}/{cve_id}", timeout=8.0)
        if resp.status_code == 200:
            feed_sync_state["sources"]["osv_dev"]["status"] = "ok"  # type: ignore[index]
            return resp.json()
    except Exception:
        pass
    return None


def _fetch_recent_nvd_cves(client: httpx.Client, days: int = 21, limit: int = 20) -> list[dict]:
    """Fetches real CVEs published in the last `days` (2-3 weeks) from NVD JSON 2.0."""
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    try:
        r = client.get(
            NVD_API_URL,
            params={"pubStartDate": start, "pubEndDate": end, "resultsPerPage": min(limit, 30)},
            timeout=12.0,
        )
        if r.status_code == 200:
            return r.json().get("vulnerabilities") or []
    except Exception:
        pass
    return []


def sync_live_threat_feeds(
    db: Session,
    limit: int = 25,
    client: httpx.Client | None = None,
) -> dict:
    """Pulls live CVEs from CISA KEV + NVD 21-day window + FIRST EPSS + OSV.dev, normalizes, and synthesizes."""
    now = datetime.now(timezone.utc)
    feed_sync_state["status"] = "syncing"
    feed_sync_state["last_error"] = None
    event_bus.publish("FEED_SYNC_STARTED", {"limit": limit})

    own_client = client is None
    http = client or httpx.Client(follow_redirects=True, timeout=15.0)
    ingested_cves: list[str] = []
    updated_cves: list[str] = []

    try:
        kev_resp = http.get(CISA_KEV_URL)
        kev_resp.raise_for_status()
        kev_json = kev_resp.json()
        feed_sync_state["sources"]["cisa_kev"]["status"] = "ok"  # type: ignore[index]

        vulns = kev_json.get("vulnerabilities") or []
        recent_vulns = sorted(
            vulns,
            key=lambda v: str(v.get("dateAdded", "")),
            reverse=True,
        )[: max(1, min(limit, 30))]

        nvd_recent = _fetch_recent_nvd_cves(http, days=21, limit=min(limit, 20))

        candidate_ids = [
            str(v.get("cveID", "")).upper()
            for v in recent_vulns
            if re.match(r"^CVE-\d{4}-\d{4,}$", str(v.get("cveID", "")).upper())
        ]
        for nv in nvd_recent:
            cid = str((nv.get("cve") or {}).get("id", "")).upper()
            if re.match(r"^CVE-\d{4}-\d{4,}$", cid) and cid not in candidate_ids:
                candidate_ids.append(cid)

        epss_map = _fetch_epss_map(http, candidate_ids)

        for entry in recent_vulns:
            cve_id = str(entry.get("cveID", "")).upper()
            if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
                continue

            existing = (
                db.query(Cve)
                .filter(func.upper(Cve.cve_id) == cve_id)
                .first()
            )
            epss_score, epss_pct = epss_map.get(cve_id, (0.72, 0.96))

            if existing:
                if existing.signals:
                    existing.signals.epss_score = epss_score
                    existing.signals.epss_percentile = epss_pct
                    existing.signals.in_cisa_kev = True
                    existing.signals.kev_due_date = entry.get("dueDate")
                    existing.signals.composite_priority_score = compute_composite_priority_score(
                        existing.cvss_v3_score,
                        epss_score,
                        True,
                        existing.signals.has_public_poc,
                    )
                    existing.signals.updated_at = now
                    updated_cves.append(cve_id)
                continue

            if len(ingested_cves) >= limit:
                continue

            osv_data = _fetch_osv_vuln(http, cve_id)
            vendor = str(entry.get("vendorProject", "Vendor"))
            product = str(entry.get("product", "Software"))
            osv_multi = _extract_osv_packages(osv_data)
            ecosystem, os_family, pkg_name, fixed_ver = _infer_platform(
                vendor, product, osv_data
            )

            cvss_score = 8.8
            title = str(entry.get("vulnerabilityName") or f"{vendor} {product} Vulnerability")
            desc = str(
                entry.get("shortDescription")
                or f"CISA KEV listed vulnerability in {vendor} {product}."
            )

            if osv_multi:
                pkgs = [
                    AffectedPackage(
                        id=f"pkg-{uuid.uuid4().hex[:10]}",
                        cve_id=cve_id,
                        ecosystem=m_eco,
                        package_name=m_pkg,
                        vulnerable_range=f"< {m_fix}",
                        fixed_version=m_fix,
                        vendor_advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        vex_status="affected",
                    )
                    for m_eco, _, m_pkg, m_fix in osv_multi
                ]
            else:
                pkgs = [
                    AffectedPackage(
                        id=f"pkg-{uuid.uuid4().hex[:10]}",
                        cve_id=cve_id,
                        ecosystem=ecosystem,
                        package_name=pkg_name,
                        vulnerable_range=f"< {fixed_ver}" if fixed_ver else "See vendor advisory",
                        fixed_version=fixed_ver,
                        vendor_advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        vex_status="affected",
                    )
                ]

            revisions: list[RemediationRevision] = []
            rev_id = f"rev-{uuid.uuid4().hex[:10]}"
            if os_family and fixed_ver:
                intent = RemediationIntent(
                    cve_id=cve_id,
                    os_family=os_family,  # type: ignore[arg-type]
                    action_type="package_upgrade",
                    package_name=pkg_name,
                    min_fixed_version=fixed_ver,
                    service_name=None,
                    requires_reboot=False,
                )

                gate = run_vendor_cross_check(intent, pkgs)
                sim = run_microvm_4stage_harness(intent, gate.passed)
                rendered = render_remediation_bundle(intent)

                rev = RemediationRevision(
                    id=rev_id,
                    cve_id=cve_id,
                    parent_revision_id=None,
                    revision_number=1,
                    os_family=os_family,
                    fix_type="package_upgrade",
                    structured_intent=intent.model_dump(),
                    status="sandbox_passed" if sim.passed else "sandbox_failed",
                    review_notes=(
                        f"Auto-synthesized from live CISA KEV + FIRST EPSS ({epss_score:.4f}) sync."
                    ),
                    created_at=now,
                )

                for idx, (role, (lang, content)) in enumerate(rendered.items(), start=1):
                    rev.artifacts.append(
                        ScriptArtifact(
                            id=f"{rev_id}-art-{idx}",
                            revision_id=rev_id,
                            script_role=role,
                            language=lang,
                            content=content,
                            sha256_checksum=compute_sha256(content),
                            cosign_signature="",
                            sandbox_execution_log=sim.execution_log,
                            sandbox_exit_codes=sim.exit_codes,
                            created_at=now,
                        )
                    )
                revisions.append(rev)

            score = compute_composite_priority_score(cvss_score, epss_score, True, False)
            cwe_list = [str(x) for x in (entry.get("cwes") or ["CWE-20"])][:4]

            cve = Cve(
                cve_id=cve_id,
                title=title,
                description=desc,
                cvss_v3_score=cvss_score,
                cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cwe_ids=cwe_list,
                advisories=[
                    {
                        "source": "CISA KEV + FIRST EPSS + OSV.dev (Live Feed)",
                        "advisory_id": cve_id,
                        "fetched_at": now.isoformat(),
                        "raw_text": (
                            f"CISA KEV Added: {entry.get('dateAdded')}\n"
                            f"Due Date: {entry.get('dueDate')}\n"
                            f"Required Action: {entry.get('requiredAction')}\n\n{desc}"
                        ),
                        "structured_json": {
                            "kev": entry,
                            "epss": {"score": epss_score, "percentile": epss_pct},
                            "osv_matched": bool(osv_data),
                        },
                    }
                ],
                published_at=now,
                modified_at=now,
                signals=ThreatSignal(
                    cve_id=cve_id,
                    epss_score=epss_score,
                    epss_percentile=epss_pct,
                    in_cisa_kev=True,
                    kev_due_date=entry.get("dueDate"),
                    has_public_poc=False,
                    poc_references=[],
                    composite_priority_score=score,
                    updated_at=now,
                ),
                affected_packages=pkgs,
                revisions=revisions,
            )
            db.add(cve)
            db.add(
                AuditLog(
                    actor_id="00000000-0000-0000-0000-000000000001",
                    actor_label="zone1-live-feed-ingestor (CISA KEV + EPSS)",
                    actor_ip="127.0.0.1",
                    action="EDIT_INTENT_JSON",
                    target_id=rev_id,
                    cve_id=cve_id,
                    diff_payload={
                        "source": "CISA_KEV_LIVE",
                        "ecosystem": ecosystem,
                        "epss_score": epss_score,
                    },
                    created_at=now,
                )
            )
            ingested_cves.append(cve_id)
            event_bus.publish(
                "CVE_INGESTED",
                {
                    "cve_id": cve_id,
                    "ecosystem": ecosystem,
                    "priority_score": score,
                },
            )

        # Also ingest recent 21-day NVD CVEs (solved or unsolved) so Page 1+ stays populated with latest world CVEs
        for nv in nvd_recent:
            if len(ingested_cves) >= limit:
                break
            cve_obj = nv.get("cve") or {}
            cve_id = str(cve_obj.get("id", "")).upper()
            if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
                continue
            if db.query(Cve).filter(func.upper(Cve.cve_id) == cve_id).first():
                continue

            descs = cve_obj.get("descriptions") or []
            en_desc = next(
                (d.get("value") for d in descs if d.get("lang") == "en"),
                "Recent NVD vulnerability.",
            )
            metrics = cve_obj.get("metrics") or {}
            cvss_score = 7.5
            cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            for mk in ("cvssMetricV31", "cvssMetricV30"):
                arr = metrics.get(mk) or []
                if arr:
                    cd = arr[0].get("cvssData") or {}
                    cvss_score = float(cd.get("baseScore", 7.5))
                    cvss_vector = str(cd.get("vectorString", cvss_vector))
                    break

            osv_data = _fetch_osv_vuln(http, cve_id)
            osv_multi = _extract_osv_packages(osv_data)
            ecosystem, _, pkg_name, fixed_ver = _infer_platform("", en_desc[:120], osv_data)
            epss_score, epss_pct = epss_map.get(cve_id, (0.15, 0.55))
            score = compute_composite_priority_score(cvss_score, epss_score, False, False)

            pub_raw = str(cve_obj.get("published") or now.isoformat()).replace("Z", "+00:00")
            try:
                pub_dt = datetime.fromisoformat(pub_raw)
            except Exception:
                pub_dt = now

            if osv_multi:
                pkgs = [
                    AffectedPackage(
                        id=f"pkg-{uuid.uuid4().hex[:10]}",
                        cve_id=cve_id,
                        ecosystem=m_eco,
                        package_name=m_pkg,
                        vulnerable_range=f"< {m_fix}",
                        fixed_version=m_fix,
                        vendor_advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        vex_status="affected",
                    )
                    for m_eco, _, m_pkg, m_fix in osv_multi
                ]
                ecosystem = osv_multi[0][0]
                pkg_name = osv_multi[0][2]
            else:
                pkgs = [
                    AffectedPackage(
                        id=f"pkg-{uuid.uuid4().hex[:10]}",
                        cve_id=cve_id,
                        ecosystem=ecosystem,
                        package_name=pkg_name,
                        vulnerable_range=f"< {fixed_ver}" if fixed_ver else "See NVD advisory",
                        fixed_version=fixed_ver,
                        vendor_advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        vex_status="affected",
                    )
                ]
            cve = Cve(
                cve_id=cve_id,
                title=f"{cve_id} — {pkg_name} ({ecosystem})",
                description=en_desc,
                cvss_v3_score=cvss_score,
                cvss_v3_vector=cvss_vector,
                cwe_ids=["CWE-20"],
                advisories=[
                    {
                        "source": "NVD JSON 2.0 (21-Day Live Feed)",
                        "advisory_id": cve_id,
                        "fetched_at": now.isoformat(),
                        "raw_text": en_desc,
                        "structured_json": cve_obj,
                    }
                ],
                published_at=pub_dt,
                modified_at=now,
                signals=ThreatSignal(
                    cve_id=cve_id,
                    epss_score=epss_score,
                    epss_percentile=epss_pct,
                    in_cisa_kev=False,
                    kev_due_date=None,
                    has_public_poc=False,
                    poc_references=[],
                    composite_priority_score=score,
                    updated_at=now,
                ),
                affected_packages=pkgs,
                revisions=[],
            )
            db.add(cve)
            ingested_cves.append(cve_id)

        db.commit()
        feed_sync_state["status"] = "ok"
        feed_sync_state["last_sync_at"] = now.isoformat()
        feed_sync_state["last_ingested_count"] = len(ingested_cves)
        feed_sync_state["last_updated_count"] = len(updated_cves)

        event_bus.publish(
            "FEED_SYNC_COMPLETED",
            {
                "ingested": ingested_cves,
                "updated": updated_cves,
                "last_sync_at": now.isoformat(),
            },
        )
        return {
            "status": "ok",
            "ingested_count": len(ingested_cves),
            "updated_count": len(updated_cves),
            "ingested_cves": ingested_cves,
            "updated_cves": updated_cves,
            "last_sync_at": now.isoformat(),
        }
    except Exception as exc:
        db.rollback()
        feed_sync_state["status"] = "error"
        feed_sync_state["last_error"] = str(exc)
        feed_sync_state["sources"]["cisa_kev"]["status"] = "error"  # type: ignore[index]
        event_bus.publish("FEED_SYNC_ERROR", {"error": str(exc)})
        raise
    finally:
        if own_client:
            http.close()
