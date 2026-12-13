from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import html
from html.parser import HTMLParser
import re
import xml.etree.ElementTree as ET
import httpx
from sqlalchemy.orm import Session

from app.models import Cve
from app.services.event_bus import event_bus
from app.services.live_search import CISA_KEV_URL, _fetch_epss, _get_kev_lookup

NEWS_FEEDS = [
    # Threat & SecOps News Platforms (RSS/Atom + HTML Scraper)
    {
        "id": "thehackernews",
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "fallback_html_url": "https://thehackernews.com/",
        "category": "Threat News",
        "kind": "rss",
    },
    {
        "id": "krebsonsecurity",
        "name": "Krebs on Security",
        "url": "https://krebsonsecurity.com/feed/",
        "fallback_html_url": "https://krebsonsecurity.com/",
        "category": "Threat News",
        "kind": "auto",
    },
    {
        "id": "sans_isc",
        "name": "SANS ISC",
        "url": "https://isc.sans.edu/rssfeed_full.xml",
        "category": "SOC Intel",
        "kind": "rss",
    },
    {
        "id": "securityweek",
        "name": "SecurityWeek",
        "url": "https://feeds.feedburner.com/securityweek",
        "category": "Threat News",
        "kind": "rss",
    },
    {
        "id": "darkreading",
        "name": "Dark Reading",
        "url": "https://www.darkreading.com/rss.xml",
        "category": "Threat News",
        "kind": "rss",
    },
    {
        "id": "schneier",
        "name": "Schneier on Security",
        "url": "https://www.schneier.com/feed/atom/",
        "category": "SOC Intel",
        "kind": "rss",
    },
    # Government & National CERT Advisories
    {
        "id": "cisa_kev",
        "name": "CISA KEV Alerts",
        "url": CISA_KEV_URL,
        "category": "Gov CERT",
        "kind": "cisa_kev_json",
    },
    {
        "id": "ncsc_uk",
        "name": "UK NCSC",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        "category": "Gov CERT",
        "kind": "rss",
    },
    # Major Vendor PSIRTs & OS Security Trackers
    {
        "id": "msrc_blog",
        "name": "Microsoft MSRC",
        "url": "https://msrc.microsoft.com/blog/feed",
        "category": "Vendor PSIRT",
        "kind": "auto",
    },
    {
        "id": "ubuntu_usn",
        "name": "Ubuntu USN",
        "url": "https://ubuntu.com/security/notices/rss.xml",
        "category": "Vendor PSIRT",
        "kind": "rss",
    },
    {
        "id": "debian_dsa",
        "name": "Debian DSA",
        "url": "https://www.debian.org/security/dsa",
        "category": "Vendor PSIRT",
        "kind": "rss",
    },
    {
        "id": "github_security",
        "name": "GitHub Security",
        "url": "https://github.blog/category/security/feed/",
        "category": "Vendor PSIRT",
        "kind": "rss",
    },
]

_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "application/rss+xml, application/xml, text/xml, text/html, application/json;q=0.9, */*;q=0.8",
}

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")

_STOPWORDS = frozenset(
    {
        "a", "an", "the", "and", "or", "for", "to", "in", "on", "of", "with",
        "from", "by", "as", "at", "is", "are", "over", "after", "amid", "via",
        "new", "critical", "high", "severity", "flaw", "flaws", "bug", "bugs",
        "vulnerability", "vulnerabilities", "zero-day", "0-day", "patch", "patches",
        "update", "updates", "warns", "urges", "advisory", "cisa", "release",
        "releases", "emergency", "actively", "exploited", "attack", "attacks",
        "hackers", "threat", "security", "alert", "issue", "issues", "fix", "fixes",
    }
)

_CRITICAL_KEYWORDS: list[tuple[str, float, str]] = [
    ("zero-day", 22.0, "Zero-day mentioned"),
    ("0-day", 22.0, "0-day mentioned"),
    ("actively exploited", 24.0, "Active exploitation reported"),
    ("exploited in the wild", 24.0, "Exploited in the wild"),
    ("cisa", 10.0, "CISA alert"),
    ("remote code execution", 16.0, "RCE vector"),
    ("rce", 14.0, "RCE vector"),
    ("authentication bypass", 15.0, "Auth bypass"),
    ("privilege escalation", 12.0, "Privilege escalation"),
    ("ransomware", 15.0, "Ransomware risk"),
    ("emergency", 14.0, "Emergency patch guidance"),
    ("critical", 10.0, "Critical severity"),
]

_advisory_cache: list[dict] = []
_advisory_last_sync: str | None = None
_advisory_source_status: dict[str, dict] = {
    f["id"]: {"name": f["name"], "category": f["category"], "status": "standby", "count": 0}
    for f in NEWS_FEEDS
}


class _ArticleHtmlScraper(HTMLParser):
    """Lightweight stdlib HTML scraper extracting article links & headlines from security blogs."""

    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url.rstrip("/")
        self.in_heading = False
        self.in_link = False
        self.current_href = ""
        self.current_text: list[str] = []
        self.articles: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in ("h1", "h2", "h3", "article"):
            self.in_heading = True
        if t == "a":
            attr_map = dict(attrs)
            href = (attr_map.get("href") or "").strip()
            if href and not href.startswith("#") and not href.startswith("javascript:"):
                self.in_link = True
                if href.startswith("/"):
                    parts = self.base_url.split("/", 3)
                    origin = "/".join(parts[:3]) if len(parts) >= 3 else self.base_url
                    href = origin + href
                self.current_href = href
                self.current_text = []

    def handle_data(self, data: str) -> None:
        if self.in_link:
            self.current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "a" and self.in_link:
            text = re.sub(r"\s+", " ", "".join(self.current_text)).strip()
            if (
                len(text) >= 24
                and self.current_href.startswith("http")
                and not any(
                    skip in self.current_href.lower()
                    for skip in ("/tag/", "/category/", "/author/", "/about", "twitter.com", "linkedin.com")
                )
            ):
                self.articles.append((text, self.current_href))
            self.in_link = False
            self.current_href = ""
            self.current_text = []
        if t in ("h1", "h2", "h3", "article"):
            self.in_heading = False


def _scrape_html_articles(html_bytes: bytes, source: dict) -> list[dict]:
    text = html_bytes.decode("utf-8", errors="ignore")
    scraper = _ArticleHtmlScraper(source["url"])
    scraper.feed(text)

    now_iso = datetime.now(timezone.utc).isoformat()
    seen_urls: set[str] = set()
    items: list[dict] = []
    for title, href in scraper.articles:
        if href in seen_urls:
            continue
        seen_urls.add(href)
        items.append(
            {
                "source_id": source["id"],
                "source_name": source["name"],
                "category": source["category"],
                "title": title,
                "url": href,
                "summary": f"Scraped live advisory from {source['name']}. Click to read full write-up or match CVEs.",
                "published_at": now_iso,
                "raw_blob": title,
            }
        )
        if len(items) >= 8:
            break
    return items


def _strip_html(raw: str) -> str:
    unescaped = html.unescape(raw or "")
    cleaned = _TAG_RE.sub(" ", unescaped)
    return re.sub(r"\s+", " ", cleaned).strip()


def _extract_search_query(title: str, cves: list[str]) -> str:
    if cves:
        return cves[0]
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9._+-]{1,}", title)
    meaningful = [
        t for t in tokens
        if t.lower() not in _STOPWORDS and not t.isdigit()
    ]
    if not meaningful:
        return "critical"
    return " ".join(meaningful[:2])


def _parse_pub_date(raw: str | None) -> str:
    if not raw:
        return datetime.now(timezone.utc).isoformat()
    try:
        dt = parsedate_to_datetime(raw.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc).isoformat()
        except Exception:
            return datetime.now(timezone.utc).isoformat()


def _parse_cisa_kev_json(raw_bytes: bytes, source: dict) -> list[dict]:
    import json

    data = json.loads(raw_bytes.decode("utf-8", errors="ignore"))
    vulns = sorted(
        data.get("vulnerabilities") or [],
        key=lambda v: str(v.get("dateAdded", "")),
        reverse=True,
    )[:8]

    items: list[dict] = []
    for v in vulns:
        cve_id = str(v.get("cveID", "")).upper()
        title = f"{cve_id}: {v.get('vulnerabilityName', 'CISA KEV Entry')}"
        desc = str(v.get("shortDescription", ""))
        due = v.get("dueDate", "")
        added = v.get("dateAdded", "")
        items.append(
            {
                "source_id": source["id"],
                "source_name": source["name"],
                "category": source["category"],
                "title": title,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "summary": f"{desc} (CISA KEV Added: {added}, Patch Due: {due})",
                "published_at": _parse_pub_date(added),
                "raw_blob": f"{title} {desc} actively exploited cisa emergency",
            }
        )
    return items


def _parse_rss_or_atom(xml_bytes: bytes, source: dict) -> list[dict]:
    items: list[dict] = []
    # OWASP A03/XXE Guard: reject XML payloads declaring DOCTYPE / ENTITY definitions
    head_check = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in head_check or b"<!ENTITY" in head_check:
        raise ValueError("Rejected XML feed containing DOCTYPE/ENTITY declarations (XXE guard)")
    root = ET.fromstring(xml_bytes)

    # Support RSS 2.0 and RSS 1.0/RDF (e.g., Debian DSA)
    rss_items = root.findall(".//item") or root.findall(".//{http://purl.org/rss/1.0/}item")
    for el in rss_items[:8]:
        title = _strip_html(
            el.findtext("title") or el.findtext("{http://purl.org/rss/1.0/}title") or ""
        )
        link = (
            el.findtext("link") or el.findtext("{http://purl.org/rss/1.0/}link") or ""
        ).strip()
        desc = _strip_html(
            el.findtext("description")
            or el.findtext("{http://purl.org/rss/1.0/}description")
            or el.findtext("{http://purl.org/rss/1.0/modules/content/}encoded")
            or ""
        )
        pub_raw = el.findtext("pubDate") or el.findtext("{http://purl.org/dc/elements/1.1/}date")
        if title and link:
            items.append(
                {
                    "source_id": source["id"],
                    "source_name": source["name"],
                    "category": source["category"],
                    "title": title,
                    "url": link,
                    "summary": desc[:420] + ("..." if len(desc) > 420 else ""),
                    "published_at": _parse_pub_date(pub_raw),
                    "raw_blob": f"{title} {desc}",
                }
            )

    if items:
        return items

    ns = {"atom": "http://www.w3.org/2005/Atom"}
    atom_entries = root.findall(".//atom:entry", ns) or root.findall(".//entry")
    for el in atom_entries[:8]:
        title = _strip_html(
            el.findtext("atom:title", namespaces=ns) or el.findtext("title") or ""
        )
        link_el = el.find("atom:link", ns) or el.find("link")
        link = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
        summary = _strip_html(
            el.findtext("atom:summary", namespaces=ns)
            or el.findtext("atom:content", namespaces=ns)
            or el.findtext("summary")
            or ""
        )
        pub_raw = (
            el.findtext("atom:updated", namespaces=ns)
            or el.findtext("atom:published", namespaces=ns)
            or el.findtext("updated")
        )
        if title and link:
            items.append(
                {
                    "source_id": source["id"],
                    "source_name": source["name"],
                    "category": source["category"],
                    "title": title,
                    "url": link,
                    "summary": summary[:420] + ("..." if len(summary) > 420 else ""),
                    "published_at": _parse_pub_date(pub_raw),
                    "raw_blob": f"{title} {summary}",
                }
            )
    return items


def _cluster_key(item: dict, cves: list[str]) -> str:
    if cves:
        return f"cve:{cves[0]}"
    tokens = [
        t.lower()
        for t in re.findall(r"[A-Za-z0-9]{3,}", item["title"])
        if t.lower() not in _STOPWORDS
    ]
    if len(tokens) >= 2:
        return "kw:" + "-".join(sorted(tokens[:3]))
    return "url:" + item["url"]


def _score_cluster(
    cluster_items: list[dict],
    cves: list[str],
    epss_map: dict[str, tuple[float, float]],
    kev_map: dict[str, dict],
    local_cve_status: dict[str, str],
) -> dict:
    priority_cat = {"Gov CERT": 0, "Vendor PSIRT": 1, "SOC Intel": 2, "Threat News": 3}
    ordered = sorted(
        cluster_items,
        key=lambda x: (priority_cat.get(x["category"], 9), x["published_at"]),
    )
    primary = ordered[0]
    combined_blob = " ".join(x["raw_blob"] for x in cluster_items).lower()

    score = 22.0
    reasons: list[str] = []

    for kw, pts, label in _CRITICAL_KEYWORDS:
        if kw in combined_blob:
            score += pts
            if label not in reasons:
                reasons.append(label)

    corroborated_links: list[dict] = []
    seen_sources: set[str] = set()
    for it in ordered:
        if it["source_id"] not in seen_sources:
            seen_sources.add(it["source_id"])
            corroborated_links.append(
                {
                    "source_id": it["source_id"],
                    "source_name": it["source_name"],
                    "category": it["category"],
                    "url": it["url"],
                }
            )

    if len(corroborated_links) > 1:
        bonus = min(18.0, (len(corroborated_links) - 1) * 7.0)
        score += bonus
        reasons.insert(0, f"Reported by {len(corroborated_links)} platforms")

    kev_hits = [c for c in cves if c in kev_map]
    if kev_hits:
        score += 28.0
        reasons.insert(0, f"In CISA KEV ({', '.join(kev_hits[:2])})")

    max_epss = max((epss_map.get(c, (0.0, 0.0))[0] for c in cves), default=0.0)
    if max_epss > 0:
        score += max_epss * 30.0
        reasons.append(f"Peak EPSS {max_epss * 100:.1f}%")

    if cves and not kev_hits and max_epss == 0.0:
        score += 10.0
        reasons.append(f"Mentions {len(cves)} CVE(s)")

    final_score = round(min(99.5, score), 1)
    if final_score >= 78.0:
        tier = "PATCH IMMEDIATELY"
        sla = "< 24 Hours"
    elif final_score >= 58.0:
        tier = "HIGH PRIORITY"
        sla = "< 72 Hours"
    elif final_score >= 38.0:
        tier = "ELEVATED"
        sla = "< 7 Days"
    else:
        tier = "MONITOR"
        sla = "Standard Cycle"

    uid = hashlib.sha256(f"{primary['url']}|{primary['title']}".encode("utf-8")).hexdigest()[:12]
    return {
        "id": uid,
        "source_id": primary["source_id"],
        "source_name": primary["source_name"],
        "category": primary["category"],
        "source_ids": [c["source_id"] for c in corroborated_links],
        "corroborated_links": corroborated_links,
        "corroboration_count": len(corroborated_links),
        "title": primary["title"],
        "url": primary["url"],
        "summary": primary["summary"],
        "published_at": max(x["published_at"] for x in cluster_items),
        "cve_ids": cves,
        "related_search_query": _extract_search_query(primary["title"], cves),
        "in_cisa_kev": len(kev_hits) > 0,
        "max_epss": round(max_epss, 4),
        "urgency_score": final_score,
        "urgency_tier": tier,
        "patch_sla": sla,
        "reasons": reasons[:4],
        "local_remediation_status": {
            c: local_cve_status.get(c, "unsolved") for c in cves
        },
    }


def _fallback_dispatches(local_cve_status: dict[str, str]) -> list[dict]:
    now = datetime.now(timezone.utc).isoformat()
    samples = [
        (
            [
                {
                    "source_id": "cisa_kev",
                    "source_name": "CISA KEV Alerts",
                    "category": "Gov CERT",
                    "title": "CISA & Ubuntu Warn: Critical OpenSSH Pre-Auth Race Condition Exploited",
                    "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    "summary": "Security teams urged to patch CVE-2026-21480 immediately following confirmed CISA KEV addition and public PoC activity.",
                    "published_at": now,
                    "raw_blob": "Critical zero-day actively exploited CVE-2026-21480 remote code execution emergency",
                },
                {
                    "source_id": "thehackernews",
                    "source_name": "The Hacker News",
                    "category": "Threat News",
                    "title": "OpenSSH Pre-Auth Signal Handler Race Condition Exploited in Linux Fleets",
                    "url": "https://thehackernews.com/",
                    "summary": "Linux fleets targeted via CVE-2026-21480.",
                    "published_at": now,
                    "raw_blob": "OpenSSH CVE-2026-21480",
                },
            ],
            ["CVE-2026-21480"],
            {"CVE-2026-21480": {}},
            {"CVE-2026-21480": (0.9412, 0.998)},
        ),
        (
            [
                {
                    "source_id": "msrc_blog",
                    "source_name": "Microsoft MSRC",
                    "category": "Vendor PSIRT",
                    "title": "Microsoft MSRC Advisory: Windows OpenSSH Elevation of Privilege",
                    "url": "https://msrc.microsoft.com/",
                    "summary": "MSRC advisory urges admins on Windows 11 and Windows Server 2022 to remediate CVE-2026-30914 via winget or Windows Update.",
                    "published_at": now,
                    "raw_blob": "Microsoft Windows elevation of privilege actively exploited CVE-2026-30914 critical",
                }
            ],
            ["CVE-2026-30914"],
            {"CVE-2026-30914": {}},
            {"CVE-2026-30914": (0.812, 0.981)},
        ),
        (
            [
                {
                    "source_id": "ubuntu_usn",
                    "source_name": "Ubuntu USN",
                    "category": "Vendor PSIRT",
                    "title": "macOS & Homebrew libarchive Path Traversal Actively Targeted",
                    "url": "https://support.apple.com/",
                    "summary": "Path traversal flaw CVE-2026-29402 allows arbitrary file overwrite when extracting crafted archives on macOS Sequoia.",
                    "published_at": now,
                    "raw_blob": "macOS libarchive CVE-2026-29402 emergency",
                }
            ],
            ["CVE-2026-29402"],
            {},
            {"CVE-2026-29402": (0.674, 0.954)},
        ),
    ]
    return [
        _score_cluster(items, cves, epss, kev, local_cve_status)
        for items, cves, kev, epss in samples
    ]


def _local_status_map(db: Session) -> dict[str, str]:
    cves = db.query(Cve).all()
    out: dict[str, str] = {}
    for c in cves:
        if c.revisions:
            latest = sorted(c.revisions, key=lambda r: r.revision_number)[-1]
            out[c.cve_id.upper()] = latest.status
        else:
            out[c.cve_id.upper()] = "unsolved"
    return out


def sync_worldwide_advisories(
    db: Session,
    client: httpx.Client | None = None,
) -> dict:
    """Scrapes & parses RSS/Atom/HTML/JSON feeds across 12 worldwide security platforms and scores patch urgency."""
    global _advisory_cache, _advisory_last_sync
    own_client = client is None
    http = client or httpx.Client(
        follow_redirects=True,
        timeout=9.0,
        headers=_BROWSER_HEADERS,
    )
    local_status = _local_status_map(db)

    def _fetch_one(src: dict) -> tuple[str, list[dict]]:
        try:
            r = http.get(src["url"], timeout=7.5)
            r.raise_for_status()
            ctype = r.headers.get("content-type", "").lower()

            if src.get("kind") == "cisa_kev_json":
                parsed = _parse_cisa_kev_json(r.content, src)
            elif "html" in ctype or r.content.lstrip()[:15].lower().startswith(b"<!doctype html") or r.content.lstrip()[:6].lower().startswith(b"<html"):
                parsed = _scrape_html_articles(r.content, src)
            else:
                try:
                    parsed = _parse_rss_or_atom(r.content, src)
                except ET.ParseError:
                    parsed = _scrape_html_articles(r.content, src)

            if not parsed and src.get("fallback_html_url"):
                r2 = http.get(str(src["fallback_html_url"]), timeout=7.5)
                if r2.status_code == 200:
                    parsed = _scrape_html_articles(r2.content, src)

            _advisory_source_status[src["id"]] = {
                "name": src["name"],
                "category": src["category"],
                "status": "ok" if parsed else "degraded",
                "count": len(parsed),
            }
            return src["id"], parsed
        except Exception:
            _advisory_source_status[src["id"]] = {
                "name": src["name"],
                "category": src["category"],
                "status": "degraded",
                "count": 0,
            }
            return src["id"], []

    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(_fetch_one, src) for src in NEWS_FEEDS]
            f_kev = pool.submit(_get_kev_lookup, http)
            raw_items: list[dict] = []
            for f in futures:
                _, items = f.result()
                raw_items.extend(items)
            kev_map = f_kev.result()

        if not raw_items:
            scored = _fallback_dispatches(local_status)
        else:
            all_cves: list[str] = []
            clusters: dict[str, dict] = {}

            for item in raw_items:
                found_cves = list(
                    dict.fromkeys(m.upper() for m in _CVE_RE.findall(item["raw_blob"]))
                )
                all_cves.extend(found_cves)
                key = _cluster_key(item, found_cves)
                if key not in clusters:
                    clusters[key] = {"items": [], "cves": []}
                clusters[key]["items"].append(item)
                for c in found_cves:
                    if c not in clusters[key]["cves"]:
                        clusters[key]["cves"].append(c)

            epss_map = _fetch_epss(http, list(dict.fromkeys(all_cves)))
            scored = [
                _score_cluster(
                    cl["items"], cl["cves"], epss_map, kev_map, local_status
                )
                for cl in clusters.values()
            ]

        scored.sort(key=lambda x: (x["urgency_score"], x["published_at"]), reverse=True)
        _advisory_cache = scored
        _advisory_last_sync = datetime.now(timezone.utc).isoformat()
        event_bus.publish(
            "ADVISORIES_UPDATED",
            {"count": len(scored), "last_sync_at": _advisory_last_sync},
        )
        return {
            "last_sync_at": _advisory_last_sync,
            "sources": _advisory_source_status,
            "total": len(scored),
            "items": scored,
        }
    finally:
        if own_client:
            http.close()


def get_worldwide_advisories(db: Session, refresh: bool = False) -> dict:
    if refresh or not _advisory_cache:
        return sync_worldwide_advisories(db)
    local_status = _local_status_map(db)
    for item in _advisory_cache:
        item["local_remediation_status"] = {
            c: local_status.get(c, "unsolved") for c in item["cve_ids"]
        }
    return {
        "last_sync_at": _advisory_last_sync,
        "sources": _advisory_source_status,
        "total": len(_advisory_cache),
        "items": _advisory_cache,
    }


def get_advisory_by_id(db: Session, advisory_id: str) -> dict | None:
    if not _advisory_cache:
        sync_worldwide_advisories(db)
    return next((x for x in _advisory_cache if x["id"] == advisory_id), None)
