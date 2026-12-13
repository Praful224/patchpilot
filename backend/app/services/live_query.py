from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import math
import re
import httpx
from sqlalchemy.orm import Session, joinedload

from app.models import Cve, RemediationRevision
from app.services.live_search import (
    NVD_API_URL,
    _CVE_RE,
    _fetch_epss,
    _fetch_osv,
    _get_kev_lookup,
    _parse_nvd_item,
    _parse_osv_item,
)


def _cve_num_key(cve_id: str) -> tuple[int, int]:
    m = re.match(r"^CVE-(\d{4})-(\d+)$", cve_id.upper())
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def resolve_timeframe_bounds(
    timeframe: str,
    date_from: str | None = None,
    date_to: str | None = None,
) -> tuple[datetime | None, datetime | None]:
    now = datetime.now(timezone.utc)
    if timeframe == "custom" and (date_from or date_to):
        start = datetime.fromisoformat(f"{date_from}T00:00:00+00:00") if date_from else None
        end = datetime.fromisoformat(f"{date_to}T23:59:59+00:00") if date_to else None
        return start, end
    if timeframe == "today":
        return now - timedelta(days=1), now
    if timeframe == "week":
        return now - timedelta(days=7), now
    if timeframe == "month":
        return now - timedelta(days=30), now
    if timeframe == "year":
        return datetime(now.year, 1, 1, 0, 0, 0, tzinfo=timezone.utc), now
    return None, None


def _nvd_severity_param(min_cvss: float | None) -> str | None:
    if min_cvss is None:
        return None
    if min_cvss >= 9.0:
        return "CRITICAL"
    if min_cvss >= 7.0:
        return "HIGH"
    if min_cvss >= 4.0:
        return "MEDIUM"
    return None


def _fetch_nvd_page(
    client: httpx.Client,
    query: str,
    start: datetime | None,
    end: datetime | None,
    min_cvss: float | None,
    start_index: int = 0,
    results_per_page: int = 20,
) -> tuple[list[dict], int]:
    """Queries NVD 2.0 and returns (vulnerabilities_slice, true_totalResults)."""
    params: dict[str, str | int] = {
        "resultsPerPage": max(1, min(results_per_page, 100)),
        "startIndex": max(0, start_index),
    }

    q = query.strip()
    if _CVE_RE.match(q):
        params["cveId"] = q.upper()
    else:
        if q:
            params["keywordSearch"] = q
        if start and end:
            params["pubStartDate"] = start.strftime("%Y-%m-%dT%H:%M:%S.000")
            params["pubEndDate"] = end.strftime("%Y-%m-%dT%H:%M:%S.000")
        sev = _nvd_severity_param(min_cvss)
        if sev:
            params["cvssV3Severity"] = sev

    try:
        r = client.get(NVD_API_URL, params=params, timeout=10.0)
        if r.status_code == 200:
            data = r.json()
            return (
                data.get("vulnerabilities") or [],
                int(data.get("totalResults", 0)),
            )
    except Exception:
        pass
    return [], 0


def _split_119d_windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """Splits a date span into <= 119-day NVD-compliant chunks, ordered newest-first."""
    windows: list[tuple[datetime, datetime]] = []
    cur_end = end
    while cur_end > start and len(windows) < 4:
        cur_start = max(start, cur_end - timedelta(days=119))
        windows.append((cur_start, cur_end))
        cur_end = cur_start - timedelta(seconds=1)
    return windows


def _fetch_nvd_with_true_total(
    client: httpx.Client,
    query: str,
    start: datetime | None,
    end: datetime | None,
    min_cvss: float | None,
    start_index: int,
    results_per_page: int,
) -> tuple[list[dict], int]:
    q = query.strip()
    if _CVE_RE.match(q) or (not start and not end):
        return _fetch_nvd_page(
            client, q, None, None, min_cvss, start_index, results_per_page
        )

    eff_end = end or datetime.now(timezone.utc)
    eff_start = start or (eff_end - timedelta(days=30))
    windows = _split_119d_windows(eff_start, eff_end)
    if len(windows) == 1:
        return _fetch_nvd_page(
            client, q, windows[0][0], windows[0][1], min_cvss, start_index, results_per_page
        )

    # Multi-window (e.g. "This Year"): fetch requested slice from newest window & sum totalResults across chunks
    with ThreadPoolExecutor(max_workers=len(windows)) as pool:
        f_primary = pool.submit(
            _fetch_nvd_page,
            client,
            q,
            windows[0][0],
            windows[0][1],
            min_cvss,
            start_index,
            results_per_page,
        )
        f_counts = [
            pool.submit(_fetch_nvd_page, client, q, w[0], w[1], min_cvss, 0, 1)
            for w in windows[1:]
        ]
        primary_items, primary_total = f_primary.result()
        extra_totals = sum(f.result()[1] for f in f_counts)
    return primary_items, primary_total + extra_totals


def query_cves_unified(
    db: Session,
    serialize_fn,
    q: str = "",
    ecosystem: str = "all",
    status: str = "all",
    timeframe: str = "month",
    date_from: str | None = None,
    date_to: str | None = None,
    min_cvss: float | None = None,
    max_cvss: float | None = None,
    sort: str = "priority",
    page: int = 1,
    page_size: int = 8,
    include_upstream: bool = True,
    client: httpx.Client | None = None,
) -> dict:
    """
    Unified CVE query engine across Local DB + Live Upstream (NVD 2.0 + OSV.dev + CISA KEV + FIRST EPSS).
    Preserves true NVD totalResults (e.g. tens of thousands per year) and supports deep NVD startIndex paging.
    """
    q_clean = q.strip()
    q_low = q_clean.lower()
    cutoff_start, cutoff_end = resolve_timeframe_bounds(timeframe, date_from, date_to)
    exact_cve_query = bool(_CVE_RE.match(q_clean))

    # 1. Filter Local DB first
    local_cves = (
        db.query(Cve)
        .options(
            joinedload(Cve.signals),
            joinedload(Cve.affected_packages),
            joinedload(Cve.revisions).joinedload(RemediationRevision.artifacts),
        )
        .all()
    )

    local_items: list[dict] = []
    seen_ids: set[str] = set()

    def _matches_filters(item: dict) -> bool:
        cve = item["cve"]
        sig = item["signals"]
        revs = item["revisions"]
        latest_rev = revs[-1] if revs else None

        if (cutoff_start or cutoff_end) and not exact_cve_query:
            pub_str = str(cve.get("published_at") or "").replace("Z", "+00:00")
            try:
                pub_dt = datetime.fromisoformat(pub_str)
                if pub_dt.tzinfo is None:
                    pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                if cutoff_start and pub_dt < cutoff_start:
                    return False
                if cutoff_end and pub_dt > cutoff_end:
                    return False
            except Exception:
                pass

        cvss_val = round(float(cve.get("cvss_v3_score", 0.0)), 1)
        if min_cvss is not None and cvss_val < round(min_cvss, 1):
            return False
        if max_cvss is not None and cvss_val > round(max_cvss, 1):
            return False

        if ecosystem != "all" and not any(
            str(p.get("ecosystem", "")).lower() == ecosystem.lower()
            for p in item.get("affected_packages", [])
        ):
            return False

        if status == "kev" and not sig.get("in_cisa_kev"):
            return False
        if status == "high_epss" and float(sig.get("epss_score", 0.0)) < 0.5:
            return False
        if status == "unsolved" and len(revs) > 0:
            return False
        if status == "needs_review" and (
            not latest_rev or latest_rev.get("status") not in ("sandbox_passed", "reviewed")
        ):
            return False
        if status == "failed" and (
            not latest_rev or latest_rev.get("status") != "sandbox_failed"
        ):
            return False
        if status == "published" and (
            not latest_rev or latest_rev.get("status") != "published"
        ):
            return False

        if q_low:
            pkg_blob = " ".join(
                f"{p.get('ecosystem', '')} {p.get('package_name', '')}"
                for p in item.get("affected_packages", [])
            ).lower()
            if (
                q_low not in str(cve.get("cve_id", "")).lower()
                and q_low not in str(cve.get("title", "")).lower()
                and q_low not in str(cve.get("description", "")).lower()
                and q_low not in pkg_blob
            ):
                return False

        return True

    for c in local_cves:
        item = serialize_fn(c)
        item["in_local_db"] = True
        if _matches_filters(item):
            local_items.append(item)
            seen_ids.add(c.cve_id.upper())

    local_matched = len(local_items)
    global_nvd_total = 0
    kev_catalog_total = 0
    upstream_items: list[dict] = []

    # Calculate NVD startIndex so Page 2, 3, ... actually pages through NVD's live catalog
    global_offset = (page - 1) * page_size
    nvd_start_index = max(0, global_offset - local_matched)
    fetch_batch = max(page_size * 2, 24)

    if include_upstream:
        own_client = client is None
        http = client or httpx.Client(follow_redirects=True, timeout=10.0)
        try:
            with ThreadPoolExecutor(max_workers=3) as pool:
                f_nvd = pool.submit(
                    _fetch_nvd_with_true_total,
                    http,
                    q_clean,
                    cutoff_start,
                    cutoff_end,
                    min_cvss,
                    nvd_start_index,
                    fetch_batch,
                )
                f_osv = (
                    pool.submit(_fetch_osv, http, q_clean)
                    if len(q_clean) >= 2 and page == 1
                    else None
                )
                f_kev = pool.submit(_get_kev_lookup, http)

                nvd_raw, global_nvd_total = f_nvd.result()
                osv_raw = f_osv.result() if f_osv else []
                kev_map = f_kev.result()
                kev_catalog_total = len(kev_map)

            raw_ids: list[str] = []
            for it in nvd_raw:
                cid = str((it.get("cve") or {}).get("id", "")).upper()
                if cid:
                    raw_ids.append(cid)
            for osv in osv_raw:
                aliases = [str(a).upper() for a in (osv.get("aliases") or [])]
                rid = str(osv.get("id", "")).upper()
                cid = rid if _CVE_RE.match(rid) else next((a for a in aliases if _CVE_RE.match(a)), "")
                if cid:
                    raw_ids.append(cid)

            epss_map = _fetch_epss(http, list(dict.fromkeys(raw_ids)))

            for osv in osv_raw:
                parsed = _parse_osv_item(osv, epss_map, kev_map)
                if parsed and parsed["cve"]["cve_id"] not in seen_ids and _matches_filters(parsed):
                    seen_ids.add(parsed["cve"]["cve_id"])
                    upstream_items.append(parsed)

            for it in nvd_raw:
                parsed = _parse_nvd_item(it, epss_map, kev_map)
                if parsed and parsed["cve"]["cve_id"] not in seen_ids and _matches_filters(parsed):
                    seen_ids.add(parsed["cve"]["cve_id"])
                    upstream_items.append(parsed)
        finally:
            if own_client:
                http.close()

    def _sort_key(x: dict):
        if sort == "cvss_desc":
            return float(x["cve"]["cvss_v3_score"])
        if sort == "cve_desc" or sort == "cve_asc":
            return _cve_num_key(x["cve"]["cve_id"])
        if sort == "newest":
            return str(x["cve"]["published_at"])
        return float(x["signals"]["composite_priority_score"])

    reverse_sort = sort != "cve_asc"
    local_items.sort(key=_sort_key, reverse=reverse_sort)
    upstream_items.sort(key=_sort_key, reverse=reverse_sort)

    # True total when NVD returns unfiltered/keyword matches; fall back to local+upstream count if narrowed strictly locally
    if include_upstream and global_nvd_total > 0 and ecosystem == "all" and status == "all" and max_cvss is None and (min_cvss is None or min_cvss in (4.0, 7.0, 9.0)):
        effective_total = max(local_matched + len(upstream_items), global_nvd_total)
    else:
        effective_total = local_matched + len(upstream_items)

    total_pages = max(1, math.ceil(effective_total / page_size))
    safe_page = min(page, total_pages)
    effective_offset = (safe_page - 1) * page_size

    # Combine local items + upstream slice for the clamped safe_page
    if effective_offset < local_matched:
        local_slice = local_items[effective_offset : effective_offset + page_size]
        need_upstream = max(0, page_size - len(local_slice))
        page_items = local_slice + upstream_items[:need_upstream]
    else:
        page_items = upstream_items[:page_size]

    return {
        "total": effective_total,
        "local_matched": local_matched,
        "upstream_matched": len(upstream_items),
        "global_nvd_total": global_nvd_total,
        "kev_catalog_total": kev_catalog_total,
        "page": safe_page,
        "page_size": page_size,
        "total_pages": total_pages,
        "timeframe": timeframe,
        "sort": sort,
        "items": page_items,
    }
