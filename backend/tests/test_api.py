import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

_TEST_DB = Path(tempfile.gettempdir()) / "patchpilot_test.db"
if _TEST_DB.exists():
    _TEST_DB.unlink()
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB.as_posix()}"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from pydantic import ValidationError
from app.database import Base, SessionLocal, engine
from app.main import (
    _serialize_cve,
    approve_and_sign_revision,
    create_intent_revision,
    get_cve,
    ingest_advisory,
    list_audit_logs,
    list_cves_paginated,
    list_ecosystems,
    synthesize_cve_solution,
    track_upstream_cve,
    verify_artifact,
)
from app.schemas import (
    ApproveRequest,
    IngestAdvisoryRequest,
    IntentUpdateRequest,
    RemediationIntent,
    TrackUpstreamPackage,
    TrackUpstreamRequest,
)
from app.services.event_bus import event_bus
from app.services.feed_sync import sync_live_threat_feeds
from app.services.live_query import query_cves_unified
from app.services.live_search import search_all_cves_live
from app.services.news_advisories import sync_worldwide_advisories
from app.services.seed import seed_database


def _get_seeded_db():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    seed_database(db)
    return db


def _fake_request():
    return SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))


def test_ecosystems_include_windows_macos_and_linux():
    with _get_seeded_db() as db:
        ecos = list_ecosystems(db=db)
        ids = {e["id"] for e in ecos}
        assert "Windows:11" in ids
        assert "WindowsServer:2022" in ids
        assert "macOS:15" in ids
        assert "Homebrew" in ids
        assert "Ubuntu:24.04" in ids
        assert "Debian:12" in ids
        assert "RedHat:9" in ids
        assert "Alpine:3.20" in ids


def test_windows_powershell_and_macos_bash_rendering():
    with _get_seeded_db() as db:
        win = get_cve("CVE-2026-30914", db=db)
        win_fix = next(
            a for a in win["revisions"][-1]["artifacts"] if a["script_role"] == "fix"
        )
        assert win_fix["language"] == "powershell"
        assert "winget upgrade" in win_fix["content"]

        mac = get_cve("CVE-2026-29402", db=db)
        mac_fix = next(
            a for a in mac["revisions"][-1]["artifacts"] if a["script_role"] == "fix"
        )
        assert mac_fix["language"] == "bash"
        assert "brew upgrade" in mac_fix["content"]


def test_stage3_cross_check_and_webauthn_ed25519_signing():
    with _get_seeded_db() as db:
        rhel = get_cve("CVE-2026-15329", db=db)
        assert rhel["revisions"][-1]["status"] == "sandbox_failed"

        updated = create_intent_revision(
            "CVE-2026-15329",
            IntentUpdateRequest(
                structured_intent=RemediationIntent(
                    cve_id="CVE-2026-15329",
                    os_family="rhel",
                    action_type="package_upgrade",
                    package_name="sudo",
                    min_fixed_version="1.9.15p5-3.el9_4",
                    service_name=None,
                    requires_reboot=False,
                ),
                review_notes="Aligned floor with RHSA-2026:9841",
            ),
            request=_fake_request(),
            db=db,
        )
        v2 = updated["revisions"][-1]
        assert v2["revision_number"] == 2
        assert v2["status"] == "sandbox_passed"

        approved = approve_and_sign_revision(
            v2["id"],
            ApproveRequest(
                actor_email="elena.vance@patchpilot.io",
                yubikey_serial="YubiKey 5C #44B1",
                review_notes="Verified",
            ),
            request=_fake_request(),
            db=db,
        )
        pub_rev = approved["revisions"][-1]
        assert pub_rev["status"] == "published"
        fix_art = next(a for a in pub_rev["artifacts"] if a["script_role"] == "fix")
        assert len(fix_art["cosign_signature"]) > 16

        ver = verify_artifact(fix_art["id"], db=db)
        assert ver["sha256_match"] is True
        assert ver["ed25519_valid"] is True

        logs = list_audit_logs(db=db)
        assert any(
            l.action == "APPROVE_REMEDIATION" and l.cve_id == "CVE-2026-15329"
            for l in logs
        )


def test_pydantic_rejects_shell_injection_in_intent():
    with pytest.raises(ValidationError):
        RemediationIntent(
            cve_id="CVE-2026-21480",
            os_family="ubuntu",
            action_type="package_upgrade",
            package_name="openssh-server; rm -rf /",
            min_fixed_version="1:9.6p1-3ubuntu13.9",
            requires_reboot=False,
        )


def test_ingest_osv_advisory_endpoint():
    with _get_seeded_db() as db:
        created = ingest_advisory(
            IngestAdvisoryRequest(
                cve_id="CVE-2026-39991",
                title="Windows Curl QUIC Buffer Overflow",
                description="Buffer overflow in libcurl on Windows 11 when decoding QUIC frames.",
                cvss_v3_score=8.2,
                epss_score=0.65,
                in_cisa_kev=True,
                ecosystem="Windows:11",
                package_name="Microsoft.Curl",
                vulnerable_range="< 8.11.1",
                fixed_version="8.11.1",
                os_family="windows",
            ),
            db=db,
        )
        assert created["cve"]["cve_id"] == "CVE-2026-39991"
        assert created["revisions"][0]["status"] == "sandbox_passed"
        ecos = {e["id"]: e["cve_count"] for e in list_ecosystems(db=db)}
        assert ecos["Windows:11"] >= 2


def test_live_feed_sync_and_sse_event_bus():
    import httpx
    import json

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(
                200,
                json={
                    "totalResults": 1250,
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2026-44102",
                            "vendorProject": "Microsoft",
                            "product": "Windows Kernel",
                            "vulnerabilityName": "Windows Win32k Elevation of Privilege",
                            "shortDescription": "Live KEV test advisory for Windows.",
                            "dateAdded": "2026-12-12",
                            "dueDate": "2027-01-02",
                            "requiredAction": "Apply Microsoft security updates.",
                            "cwes": ["CWE-416"],
                        }
                    ]
                },
            )
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"cve": "CVE-2026-44102", "epss": "0.8850", "percentile": "0.9920"}
                    ]
                },
            )
        return httpx.Response(404, json={})

    q = event_bus.subscribe()
    try:
        with _get_seeded_db() as db:
            with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
                summary = sync_live_threat_feeds(db, limit=3, client=mock_http)
                assert summary["status"] == "ok"
                assert "CVE-2026-44102" in summary["ingested_cves"]

                bundle = get_cve("CVE-2026-44102", db=db)
                assert bundle["signals"]["epss_score"] == 0.885
                assert bundle["affected_packages"][0]["ecosystem"] == "Windows:11"

        events = []
        while not q.empty():
            raw = q.get_nowait()
            data_line = next(line for line in raw.splitlines() if line.startswith("data: "))
            events.append(json.loads(data_line[len("data: "):])["type"])

        assert "FEED_SYNC_STARTED" in events
        assert "CVE_INGESTED" in events
        assert "FEED_SYNC_COMPLETED" in events
    finally:
        event_bus.unsubscribe(q)


def test_live_search_returns_unsolved_upstream_cves_and_allows_tracking():
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "services.nvd.nist.gov" in url:
            return httpx.Response(
                200,
                json={
                    "totalResults": 1250,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-3094",
                                "descriptions": [
                                    {"lang": "en", "value": "Malicious backdoor in xz-utils liblzma."}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "baseScore": 10.0,
                                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                            }
                                        }
                                    ]
                                },
                                "configurations": [
                                    {
                                        "nodes": [
                                            {
                                                "cpeMatch": [
                                                    {
                                                        "criteria": "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
                                                        "versionEndExcluding": "5.6.2",
                                                    }
                                                ]
                                            }
                                        ]
                                    }
                                ],
                            }
                        }
                    ]
                },
            )
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(
                200,
                json={"data": [{"cve": "CVE-2024-3094", "epss": "0.912", "percentile": "0.995"}]},
            )
        return httpx.Response(404, json={})

    with _get_seeded_db() as db:
        with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
            res = search_all_cves_live(
                db=db,
                query="CVE-2024-3094",
                ecosystem="all",
                limit=10,
                serialize_fn=_serialize_cve,
                client=mock_http,
            )
            assert res["upstream_count"] >= 1
            hit = next(x for x in res["results"] if x["cve"]["cve_id"] == "CVE-2024-3094")
            assert hit["in_local_db"] is False
            assert hit["revisions"] == []

            # Track unsolved without synthesizing yet
            saved_unsolved = track_upstream_cve(
                TrackUpstreamRequest(
                    cve_id="CVE-2024-3094",
                    title=hit["cve"]["title"],
                    description=hit["cve"]["description"],
                    cvss_v3_score=10.0,
                    epss_score=0.912,
                    affected_packages=[
                        TrackUpstreamPackage(
                            ecosystem="Debian:12",
                            package_name="xz-utils",
                            vulnerable_range="< 5.6.2",
                            fixed_version="5.6.2",
                        )
                    ],
                    synthesize=False,
                ),
                db=db,
            )
            assert saved_unsolved["cve"]["cve_id"] == "CVE-2024-3094"
            assert saved_unsolved["revisions"] == []


def test_worldwide_advisories_rss_extraction_and_urgency_scoring():
    import httpx

    rss_xml = b"""<?xml version="1.0" encoding="UTF-8" ?>
    <rss version="2.0">
      <channel>
        <title>The Hacker News</title>
        <item>
          <title>Critical Zero-Day CVE-2026-21480 Actively Exploited in OpenSSH</title>
          <link>https://thehackernews.com/2026/12/openssh-zero-day.html</link>
          <description>Emergency patch needed for CVE-2026-21480 remote code execution.</description>
          <pubDate>Sun, 13 Dec 2026 06:00:00 GMT</pubDate>
        </item>
      </channel>
    </rss>"""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "TheHackersNews" in url:
            return httpx.Response(200, content=rss_xml)
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(
                200,
                json={"vulnerabilities": [{"cveID": "CVE-2026-21480"}]},
            )
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(
                200,
                json={"data": [{"cve": "CVE-2026-21480", "epss": "0.94", "percentile": "0.99"}]},
            )
        return httpx.Response(404, text="")

    with _get_seeded_db() as db:
        with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
            res = sync_worldwide_advisories(db=db, client=mock_http)
            assert res["total"] >= 1
            top = res["items"][0]
            assert "CVE-2026-21480" in top["cve_ids"]
            assert top["urgency_tier"] == "PATCH IMMEDIATELY"
            assert top["urgency_score"] >= 78.0
            assert top["in_cisa_kev"] is True


def test_advisory_related_search_query_differs_per_article():
    from app.services.news_advisories import _extract_search_query

    q1 = _extract_search_query("Microsoft Exchange Server Zero-Day Flaw", [])
    q2 = _extract_search_query("Google Chrome Emergency Security Update", [])
    assert q1 != q2
    assert "Microsoft" in q1 and "Exchange" in q1
    assert "Google" in q2 and "Chrome" in q2


def test_multi_platform_corroboration_clusters_same_cve():
    import httpx

    thn_rss = b"""<?xml version="1.0" encoding="UTF-8" ?>
    <rss version="2.0"><channel><item>
      <title>Critical OpenSSH CVE-2026-21480 Flaw</title>
      <link>https://thehackernews.com/a</link>
      <description>CVE-2026-21480 details.</description>
    </item></channel></rss>"""

    cisa_json = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-21480",
                "vulnerabilityName": "OpenSSH Pre-Auth Race Condition",
                "shortDescription": "CISA urges patching CVE-2026-21480.",
                "dateAdded": "2026-12-12",
                "dueDate": "2026-12-23",
            }
        ]
    }

    ubuntu_rss = b"""<?xml version="1.0" encoding="UTF-8" ?>
    <rss version="2.0"><channel><item>
      <title>USN-7412-1: OpenSSH CVE-2026-21480</title>
      <link>https://ubuntu.com/security/notices/USN-7412-1</link>
      <description>Active attacks using CVE-2026-21480.</description>
    </item></channel></rss>"""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "TheHackersNews" in url:
            return httpx.Response(200, content=thn_rss)
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(200, json=cisa_json)
        if "ubuntu.com/security/notices" in url:
            return httpx.Response(200, content=ubuntu_rss)
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2026-21480", "epss": "0.94", "percentile": "0.99"}]})
        return httpx.Response(404, text="")

    with _get_seeded_db() as db:
        with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
            res = sync_worldwide_advisories(db=db, client=mock_http)
            assert res["total"] == 1
            item = res["items"][0]
            assert item["corroboration_count"] == 3
            assert set(item["source_ids"]) == {"cisa_kev", "ubuntu_usn", "thehackernews"}
            assert len(res["sources"]) == 12


def test_html_scraper_extracts_articles_from_security_blog():
    from app.services.news_advisories import _scrape_html_articles

    html_doc = b"""
    <html><body>
      <h2><a href="/2026/12/critical-zero-day-update">Critical Zero-Day Flaw Patched in Microsoft Exchange Server</a></h2>
      <a href="/tag/security">Tag</a>
    </body></html>
    """
    items = _scrape_html_articles(
        html_doc,
        {"id": "krebsonsecurity", "name": "Krebs on Security", "url": "https://krebsonsecurity.com/", "category": "Threat News"},
    )
    assert len(items) == 1
    assert "Microsoft Exchange" in items[0]["title"]
    assert items[0]["url"] == "https://krebsonsecurity.com/2026/12/critical-zero-day-update"


def test_paginated_cves_sorting_and_llm_solution_synthesis():
    with _get_seeded_db() as db:
        page1 = list_cves_paginated(
            q="",
            ecosystem="all",
            status="all",
            days=21,
            sort="cve_desc",
            page=1,
            page_size=3,
            db=db,
        )
        assert page1["page"] == 1
        assert page1["page_size"] == 3
        assert page1["total"] >= 7
        assert page1["total_pages"] >= 3
        assert len(page1["items"]) == 3

        page2 = list_cves_paginated(
            q="",
            ecosystem="all",
            status="all",
            days=21,
            sort="cve_desc",
            page=2,
            page_size=3,
            db=db,
        )
        assert page2["items"][0]["cve"]["cve_id"] != page1["items"][0]["cve"]["cve_id"]

        # Run LLM Solution Aggregator on a CVE
        synth = synthesize_cve_solution("CVE-2026-30914", request=_fake_request(), db=db)
        assert len(synth["playbook"]["steps"]) >= 3
        assert synth["bundle"]["revisions"][-1]["revision_number"] >= 2
        assert synth["bundle"]["advisories"][0]["source"] == "PatchPilot LLM Solution Aggregator"


def test_timeframe_calendar_and_explicit_cvss_decimal_filter():
    with _get_seeded_db() as db:
        # Exact CVSS 9.8 filter
        exact_98 = list_cves_paginated(
            timeframe="month",
            min_cvss=9.8,
            max_cvss=9.8,
            db=db,
        )
        assert exact_98["total"] >= 1
        assert all(round(x["cve"]["cvss_v3_score"], 1) == 9.8 for x in exact_98["items"])

        # Custom calendar range in future should exclude older entries
        empty_range = list_cves_paginated(
            timeframe="custom",
            date_from="2030-01-01",
            date_to="2030-01-31",
            db=db,
        )
        assert empty_range["total"] == 0


def test_unified_query_engine_merges_month_cvss_and_paginates():
    import httpx
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "services.nvd.nist.gov" in url:
            return httpx.Response(
                200,
                json={
                    "totalResults": 1250,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": f"CVE-2026-9900{i}",
                                "published": now_iso,
                                "descriptions": [
                                    {"lang": "en", "value": f"Critical month vulnerability {i}."}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "baseScore": 9.8 if i % 2 == 0 else 7.5,
                                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                            }
                                        }
                                    ]
                                },
                            }
                        }
                        for i in range(1, 6)
                    ]
                },
            )
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(200, json={"data": []})
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(404, json={})

    with _get_seeded_db() as db:
        with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
            res = query_cves_unified(
                db=db,
                serialize_fn=_serialize_cve,
                timeframe="month",
                min_cvss=9.8,
                max_cvss=9.8,
                sort="cve_desc",
                page=1,
                page_size=2,
                include_upstream=True,
                client=mock_http,
            )
            assert res["total"] >= 3
            assert res["total_pages"] >= 2
            assert len(res["items"]) == 2
            assert all(round(x["cve"]["cvss_v3_score"], 1) == 9.8 for x in res["items"])


def test_non_linux_appliances_and_apps_do_not_default_to_ubuntu():
    import httpx
    from app.models import Cve
    from app.services.feed_sync import _infer_platform, sync_live_threat_feeds

    for vendor, product in [
        ("Palo Alto Networks", "PAN-OS"),
        ("Danfoss", "AK-SM 800A Series"),
        ("Meta Platforms", "WhatsApp"),
    ]:
        eco, os_fam, _, fixed_ver = _infer_platform(vendor, product, None)
        assert eco != "Ubuntu:24.04"
        assert os_fam is None
        assert fixed_ver is None

    win10_eco, win10_os, _, _ = _infer_platform("Microsoft", "Windows 10 Enterprise", None)
    assert win10_eco == "Windows:10"
    assert win10_os == "windows"

    mac14_eco, mac14_os, _, _ = _infer_platform("Apple", "macOS 14 Sonoma", None)
    assert mac14_eco == "macOS:14"
    assert mac14_os == "macos"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2026-99101",
                            "vendorProject": "Palo Alto Networks",
                            "product": "PAN-OS",
                            "vulnerabilityName": "PAN-OS Auth Bypass",
                            "shortDescription": "PAN-OS firewall vulnerability.",
                            "dateAdded": "2026-12-10",
                            "dueDate": "2026-12-30",
                            "requiredAction": "Apply PAN-OS hotfix",
                        },
                        {
                            "cveID": "CVE-2026-99102",
                            "vendorProject": "Canonical",
                            "product": "openssl",
                            "vulnerabilityName": "Multi-OS OpenSSL Legacy & LTS Flaw",
                            "shortDescription": "OpenSSL affects Ubuntu 20.04, 22.04, Debian 11, RHEL 8.",
                            "dateAdded": "2026-12-10",
                            "dueDate": "2026-12-30",
                            "requiredAction": "Upgrade openssl packages",
                        },
                    ]
                },
            )
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(200, json={"data": []})
        if "api.osv.dev/v1/vulns/CVE-2026-99102" in url:
            return httpx.Response(
                200,
                json={
                    "id": "CVE-2026-99102",
                    "affected": [
                        {
                            "package": {"ecosystem": "Ubuntu:20.04", "name": "openssl"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.1.1f-1ubuntu2.24"}]}],
                        },
                        {
                            "package": {"ecosystem": "Ubuntu:22.04", "name": "openssl"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.18"}]}],
                        },
                        {
                            "package": {"ecosystem": "Debian:11", "name": "openssl"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.1.1w-0+deb11u2"}]}],
                        },
                        {
                            "package": {"ecosystem": "RedHat:8", "name": "openssl"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1:1.1.1k-14.el8_10"}]}],
                        },
                    ],
                },
            )
        if "services.nvd.nist.gov" in url:
            return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(404, json={})

    with _get_seeded_db() as db:
        with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
            res = sync_live_threat_feeds(db, limit=10, client=mock_http)
            assert res["status"] == "ok"

        panos = db.query(Cve).filter(Cve.cve_id == "CVE-2026-99101").first()
        assert panos is not None
        assert all(p.ecosystem != "Ubuntu:24.04" for p in panos.affected_packages)
        assert all(p.fixed_version != "1.0.1-0ubuntu1" for p in panos.affected_packages)
        assert len(panos.revisions) == 0

        multi = db.query(Cve).filter(Cve.cve_id == "CVE-2026-99102").first()
        assert multi is not None
        ecos = {p.ecosystem for p in multi.affected_packages}
        assert {"Ubuntu:20.04", "Ubuntu:22.04", "Debian:11", "RedHat:8"}.issubset(ecos)


def test_legacy_ecosystems_and_startup_reclassification():
    from datetime import datetime, timezone
    from app.main import list_ecosystems
    from app.models import AffectedPackage, Cve, RemediationRevision, ThreatSignal
    from app.services.seed import reclassify_misclassified_fallback_packages

    with _get_seeded_db() as db:
        eco_ids = {e["id"] for e in list_ecosystems(db=db)}
        for expected in (
            "Ubuntu:22.04",
            "Ubuntu:20.04",
            "Debian:11",
            "RedHat:8",
            "Alpine:3.19",
            "Windows:10",
            "WindowsServer:2019",
            "WindowsServer:2016",
            "macOS:14",
            "macOS:13",
            "Network:Appliance",
            "Vendor:Application",
        ):
            assert expected in eco_ids

        now = datetime.now(timezone.utc)
        stale_cve = Cve(
            cve_id="CVE-2026-99109",
            title="Palo Alto PAN-OS Firewall Flaw (Ubuntu:24.04)",
            description="Palo Alto Networks PAN-OS SAML vulnerability.",
            cvss_v3_score=8.8,
            cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cwe_ids=["CWE-347"],
            advisories=[],
            published_at=now,
            modified_at=now,
            signals=ThreatSignal(
                cve_id="CVE-2026-99109",
                epss_score=0.05,
                epss_percentile=0.7,
                in_cisa_kev=True,
                composite_priority_score=51.4,
                updated_at=now,
            ),
            affected_packages=[
                AffectedPackage(
                    id="pkg-stale-99109",
                    cve_id="CVE-2026-99109",
                    ecosystem="Ubuntu:24.04",
                    package_name="PAN-OS",
                    vulnerable_range="< 1.0.1-0ubuntu1",
                    fixed_version="1.0.1-0ubuntu1",
                    vex_status="affected",
                )
            ],
            revisions=[
                RemediationRevision(
                    id="rev-stale-99109",
                    cve_id="CVE-2026-99109",
                    revision_number=1,
                    os_family="ubuntu",
                    fix_type="package_upgrade",
                    structured_intent={"min_fixed_version": "1.0.1-0ubuntu1"},
                    status="sandbox_passed",
                    created_at=now,
                )
            ],
        )
        db.add(stale_cve)
        db.commit()

        stats = reclassify_misclassified_fallback_packages(db)
        assert stats["reclassified_packages"] >= 1
        assert stats["removed_synthetic_revisions"] >= 1

        refreshed = db.query(Cve).filter(Cve.cve_id == "CVE-2026-99109").first()
        assert refreshed is not None
        assert refreshed.affected_packages[0].ecosystem == "Network:Appliance"
        assert refreshed.affected_packages[0].fixed_version is None
        assert len(refreshed.revisions) == 0
