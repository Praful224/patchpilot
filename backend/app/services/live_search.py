from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import re
import uuid
import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.models import AffectedPackage, Cve, RemediationRevision
from app.services.scorer import compute_composite_priority_score

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_SAFE_IDENT_RE = re.compile(r"[^a-zA-Z0-9._+-]+")
_kev_cache: dict[str, dict] = {}
_kev_loaded_at: datetime | None = None


def _sanitize_ident(raw: str, fallback: str = "unknown-pkg") -> str:
    cleaned = _SAFE_IDENT_RE.sub("-", raw.strip()).strip(".-")
    return (cleaned or fallback)[:128]


def _get_kev_lookup(client: httpx.Client) -> dict[str, dict]:
    global _kev_cache, _kev_loaded_at
    now = datetime.now(timezone.utc)
    if _kev_cache and _kev_loaded_at and (now - _kev_loaded_at).total_seconds() < 1800:
        return _kev_cache
    try:
        r = client.get(CISA_KEV_URL, timeout=8.0)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        _kev_cache = {
            str(v.get("cveID", "")).upper(): v for v in vulns if v.get("cveID")
        }
        _kev_loaded_at = now
    except Exception:
        pass
    return _kev_cache


def _fetch_nvd(client: httpx.Client, query: str, limit: int) -> list[dict]:
    params = (
        {"cveId": query.upper()}
        if _CVE_RE.match(query)
        else {"keywordSearch": query, "resultsPerPage": min(limit, 15)}
    )
    try:
        r = client.get(NVD_API_URL, params=params, timeout=8.0)
        if r.status_code != 200:
            return []
        return r.json().get("vulnerabilities") or []
    except Exception:
        return []


def _fetch_osv(client: httpx.Client, query: str) -> list[dict]:
    try:
        if _CVE_RE.match(query):
            r = client.get(f"{OSV_VULN_URL}/{query.upper()}", timeout=6.0)
            return [r.json()] if r.status_code == 200 else []
        # Try package lookup on OSV when query looks like a package identifier
        if " " not in query and len(query) >= 2:
            r = client.post(
                OSV_QUERY_URL,
                json={"package": {"name": query.lower()}},
                timeout=6.0,
            )
            if r.status_code == 200:
                return (r.json().get("vulns") or [])[:10]
    except Exception:
        pass
    return []


def _fetch_epss(client: httpx.Client, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    if not cve_ids:
        return {}
    try:
        r = client.get(
            FIRST_EPSS_URL,
            params={"cve": ",".join(cve_ids[:30])},
            timeout=6.0,
        )
        if r.status_code != 200:
            return {}
        out: dict[str, tuple[float, float]] = {}
        for row in r.json().get("data") or []:
            cid = str(row.get("cve", "")).upper()
            if cid:
                out[cid] = (float(row.get("epss", 0.0)), float(row.get("percentile", 0.0)))
        return out
    except Exception:
        return {}


def _infer_eco_from_cpe_or_desc(text: str) -> tuple[str, str | None]:
    low = text.lower()
    if "microsoft" in low or "windows" in low:
        if "server 2019" in low:
            return ("WindowsServer:2019", "windows")
        if "server 2022" in low:
            return ("WindowsServer:2022", "windows")
        if "windows 10" in low:
            return ("Windows:10", "windows")
        return ("Windows:11", "windows")
    if "apple" in low or "macos" in low or "darwin" in low or "safari" in low:
        if "sonoma" in low or "macos 14" in low:
            return ("macOS:14", "macos")
        if "ventura" in low or "macos 13" in low:
            return ("macOS:13", "macos")
        return ("macOS:15", "macos")
    if "redhat" in low or "red hat" in low or "rhel" in low or "fedora" in low:
        return ("RedHat:8" if "el8" in low or "rhel 8" in low else "RedHat:9", "rhel")
    if "debian" in low:
        return ("Debian:11" if "11" in low or "bullseye" in low else "Debian:12", "debian")
    if "alpine" in low:
        return ("Alpine:3.19" if "3.19" in low else "Alpine:3.20", "alpine")
    if "ubuntu" in low:
        if "20.04" in low or "focal" in low:
            return ("Ubuntu:20.04", "ubuntu")
        if "22.04" in low or "jammy" in low:
            return ("Ubuntu:22.04", "ubuntu")
        return ("Ubuntu:24.04", "ubuntu")
    if any(k in low for k in ("pan-os", "palo alto", "fortios", "cisco", "juniper", "ivanti", "citrix", "danfoss", "vmware")):
        return ("Network:Appliance", None)
    if "pypi" in low or "python" in low or "pip" in low:
        return ("PyPI", None)
    if "npm" in low or "node.js" in low:
        return ("npm", None)
    return ("Vendor:Application", None)


def _parse_nvd_item(item: dict, epss_map: dict[str, tuple[float, float]], kev_map: dict[str, dict]) -> dict | None:
    cve_obj = item.get("cve") or {}
    cve_id = str(cve_obj.get("id", "")).upper()
    if not _CVE_RE.match(cve_id):
        return None

    descriptions = cve_obj.get("descriptions") or []
    en_desc = next(
        (d.get("value") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value") if descriptions else "No description available.",
    )

    metrics = cve_obj.get("metrics") or {}
    cvss_score = 0.0
    cvss_vector = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            cvss_data = arr[0].get("cvssData") or {}
            cvss_score = float(cvss_data.get("baseScore", 0.0))
            cvss_vector = str(cvss_data.get("vectorString", ""))
            break

    cwe_ids: list[str] = []
    for w in cve_obj.get("weaknesses") or []:
        for wd in w.get("description") or []:
            val = str(wd.get("value", ""))
            if val.startswith("CWE-"):
                cwe_ids.append(val)

    # Extract product/CPE hints for package-first display
    affected_pkgs: list[dict] = []
    configs = cve_obj.get("configurations") or []
    seen_pkgs: set[tuple[str, str]] = set()
    for cfg in configs:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                crit = str(match.get("criteria", ""))
                parts = crit.split(":")
                if len(parts) >= 5:
                    vendor, product = parts[3], parts[4]
                    eco, _ = _infer_eco_from_cpe_or_desc(f"{vendor} {product} {en_desc}")
                    pkg_name = _sanitize_ident(product, "unknown")
                    if (eco, pkg_name) not in seen_pkgs and len(affected_pkgs) < 4:
                        seen_pkgs.add((eco, pkg_name))
                        end_excl = match.get("versionEndExcluding")
                        end_incl = match.get("versionEndIncluding")
                        vuln_range = (
                            f"< {end_excl}"
                            if end_excl
                            else f"<= {end_incl}"
                            if end_incl
                            else "See NVD CPE"
                        )
                        affected_pkgs.append(
                            {
                                "id": f"upstream-{uuid.uuid4().hex[:8]}",
                                "cve_id": cve_id,
                                "ecosystem": eco,
                                "package_name": pkg_name,
                                "vulnerable_range": vuln_range,
                                "fixed_version": end_excl or None,
                                "vendor_advisory_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                                "vex_status": "affected",
                            }
                        )

    if not affected_pkgs:
        eco, _ = _infer_eco_from_cpe_or_desc(en_desc)
        affected_pkgs.append(
            {
                "id": f"upstream-{uuid.uuid4().hex[:8]}",
                "cve_id": cve_id,
                "ecosystem": eco,
                "package_name": _sanitize_ident(cve_id.lower()),
                "vulnerable_range": "Upstream NVD record",
                "fixed_version": None,
                "vendor_advisory_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "vex_status": "affected",
            }
        )

    kev_entry = kev_map.get(cve_id)
    in_kev = kev_entry is not None
    epss_score, epss_pct = epss_map.get(cve_id, (0.0, 0.0))
    now_iso = datetime.now(timezone.utc).isoformat()
    pub = str(cve_obj.get("published") or now_iso)
    mod = str(cve_obj.get("lastModified") or now_iso)

    return {
        "in_local_db": False,
        "cve": {
            "cve_id": cve_id,
            "title": (kev_entry.get("vulnerabilityName") if kev_entry else None)
            or f"{cve_id} — {affected_pkgs[0]['package_name']} ({affected_pkgs[0]['ecosystem']})",
            "description": en_desc,
            "cvss_v3_score": cvss_score,
            "cvss_v3_vector": cvss_vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_ids": cwe_ids[:4],
            "published_at": pub,
            "modified_at": mod,
        },
        "signals": {
            "cve_id": cve_id,
            "epss_score": epss_score,
            "epss_percentile": epss_pct,
            "in_cisa_kev": in_kev,
            "kev_due_date": kev_entry.get("dueDate") if kev_entry else None,
            "has_public_poc": False,
            "poc_references": [],
            "composite_priority_score": compute_composite_priority_score(
                cvss_score, epss_score, in_kev, False
            ),
            "updated_at": now_iso,
        },
        "affected_packages": affected_pkgs,
        "advisories": [
            {
                "source": "NVD JSON 2.0 (Live Search)",
                "advisory_id": cve_id,
                "fetched_at": now_iso,
                "raw_text": en_desc,
                "structured_json": cve_obj,
            }
        ],
        "revisions": [],
    }


def _parse_osv_item(osv: dict, epss_map: dict[str, tuple[float, float]], kev_map: dict[str, dict]) -> dict | None:
    aliases = [str(a).upper() for a in (osv.get("aliases") or [])]
    raw_id = str(osv.get("id", "")).upper()
    cve_id = raw_id if _CVE_RE.match(raw_id) else next((a for a in aliases if _CVE_RE.match(a)), "")
    if not cve_id:
        return None

    summary = str(osv.get("summary") or osv.get("details") or f"OSV Advisory {raw_id}")
    details = str(osv.get("details") or summary)
    affected_pkgs: list[dict] = []
    for aff in (osv.get("affected") or [])[:4]:
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "OSV")
        name = _sanitize_ident(str(pkg.get("name") or "unknown"))
        fixed = None
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
                    break
            if fixed:
                break
        affected_pkgs.append(
            {
                "id": f"osv-{uuid.uuid4().hex[:8]}",
                "cve_id": cve_id,
                "ecosystem": eco,
                "package_name": name,
                "vulnerable_range": f"< {fixed}" if fixed else "See OSV ranges",
                "fixed_version": fixed,
                "vendor_advisory_url": f"https://osv.dev/vulnerability/{raw_id}",
                "vex_status": "affected",
            }
        )

    if not affected_pkgs:
        return None

    kev_entry = kev_map.get(cve_id)
    in_kev = kev_entry is not None
    epss_score, epss_pct = epss_map.get(cve_id, (0.0, 0.0))
    now_iso = datetime.now(timezone.utc).isoformat()
    cvss = 7.5

    return {
        "in_local_db": False,
        "cve": {
            "cve_id": cve_id,
            "title": summary[:160],
            "description": details,
            "cvss_v3_score": cvss,
            "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_ids": [],
            "published_at": str(osv.get("published") or now_iso),
            "modified_at": str(osv.get("modified") or now_iso),
        },
        "signals": {
            "cve_id": cve_id,
            "epss_score": epss_score,
            "epss_percentile": epss_pct,
            "in_cisa_kev": in_kev,
            "kev_due_date": kev_entry.get("dueDate") if kev_entry else None,
            "has_public_poc": False,
            "poc_references": [],
            "composite_priority_score": compute_composite_priority_score(
                cvss, epss_score, in_kev, False
            ),
            "updated_at": now_iso,
        },
        "affected_packages": affected_pkgs,
        "advisories": [
            {
                "source": "OSV.dev (Live Search)",
                "advisory_id": raw_id,
                "fetched_at": now_iso,
                "raw_text": details,
                "structured_json": osv,
            }
        ],
        "revisions": [],
    }


def search_all_cves_live(
    db: Session,
    query: str,
    ecosystem: str = "all",
    limit: int = 15,
    serialize_fn=None,
    client: httpx.Client | None = None,
) -> dict:
    """Searches local DB (solved & unsolved) AND real-time upstream NVD + OSV + KEV + EPSS."""
    q = query.strip()
    local_cves = (
        db.query(Cve)
        .options(
            joinedload(Cve.signals),
            joinedload(Cve.affected_packages),
            joinedload(Cve.revisions).joinedload(RemediationRevision.artifacts),
        )
        .all()
    )

    local_matches: list[dict] = []
    seen_ids: set[str] = set()
    q_low = q.lower()

    for c in local_cves:
        if ecosystem != "all" and not any(
            p.ecosystem.lower() == ecosystem.lower() for p in c.affected_packages
        ):
            continue
        if q_low:
            pkg_blob = " ".join(f"{p.ecosystem} {p.package_name}" for p in c.affected_packages).lower()
            if (
                q_low not in c.cve_id.lower()
                and q_low not in c.title.lower()
                and q_low not in c.description.lower()
                and q_low not in pkg_blob
            ):
                continue
        serialized = serialize_fn(c)
        serialized["in_local_db"] = True
        local_matches.append(serialized)
        seen_ids.add(c.cve_id.upper())

    upstream_matches: list[dict] = []
    upstream_sources_queried: list[str] = []

    if len(q) >= 3:
        own_client = client is None
        http = client or httpx.Client(follow_redirects=True, timeout=8.0)
        try:
            with ThreadPoolExecutor(max_workers=3) as pool:
                f_nvd = pool.submit(_fetch_nvd, http, q, limit)
                f_osv = pool.submit(_fetch_osv, http, q)
                f_kev = pool.submit(_get_kev_lookup, http)

                nvd_raw = f_nvd.result()
                osv_raw = f_osv.result()
                kev_map = f_kev.result()

            upstream_sources_queried = ["NVD 2.0", "OSV.dev", "CISA KEV", "FIRST EPSS"]

            raw_cve_ids: list[str] = []
            for item in nvd_raw:
                cid = str((item.get("cve") or {}).get("id", "")).upper()
                if cid:
                    raw_cve_ids.append(cid)
            for osv in osv_raw:
                aliases = [str(a).upper() for a in (osv.get("aliases") or [])]
                rid = str(osv.get("id", "")).upper()
                cid = rid if _CVE_RE.match(rid) else next((a for a in aliases if _CVE_RE.match(a)), "")
                if cid:
                    raw_cve_ids.append(cid)

            epss_map = _fetch_epss(http, list(dict.fromkeys(raw_cve_ids)))

            for osv in osv_raw:
                parsed = _parse_osv_item(osv, epss_map, kev_map)
                if parsed and parsed["cve"]["cve_id"] not in seen_ids:
                    if ecosystem == "all" or any(
                        p["ecosystem"].lower() == ecosystem.lower()
                        for p in parsed["affected_packages"]
                    ):
                        seen_ids.add(parsed["cve"]["cve_id"])
                        upstream_matches.append(parsed)

            for item in nvd_raw:
                parsed = _parse_nvd_item(item, epss_map, kev_map)
                if parsed and parsed["cve"]["cve_id"] not in seen_ids:
                    if ecosystem == "all" or any(
                        p["ecosystem"].lower() == ecosystem.lower()
                        for p in parsed["affected_packages"]
                    ):
                        seen_ids.add(parsed["cve"]["cve_id"])
                        upstream_matches.append(parsed)
        finally:
            if own_client:
                http.close()

    combined = local_matches + upstream_matches[:limit]
    combined.sort(key=lambda x: x["signals"]["composite_priority_score"], reverse=True)
    return {
        "query": q,
        "total": len(combined),
        "local_count": len(local_matches),
        "upstream_count": len(upstream_matches[:limit]),
        "sources": upstream_sources_queried,
        "results": combined,
    }
