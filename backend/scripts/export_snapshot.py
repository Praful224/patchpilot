"""
Exports live PatchPilot CVE intelligence, ecosystem counts, audit logs, and
worldwide advisories into frontend/src/data/live-snapshot.json for static
SEO page generation (sitemap + /review/[cveId]) and scheduled GitHub Pages builds.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
SNAPSHOT_PATH = ROOT_DIR / "frontend" / "src" / "data" / "live-snapshot.json"

sys.path.insert(0, str(BACKEND_DIR))

# Use an isolated temporary SQLite DB so CI builds are reproducible and clean.
_TMP_DB = Path(tempfile.gettempdir()) / "patchpilot_snapshot.db"
if _TMP_DB.exists():
    _TMP_DB.unlink()
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP_DB.as_posix()}"
os.environ["ENABLE_BACKGROUND_FEED_SYNC"] = "false"

from sqlalchemy import func  # noqa: E402
from sqlalchemy.orm import joinedload  # noqa: E402

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import _serialize_cve  # noqa: E402
from app.models import AffectedPackage, AuditLog, Cve, RemediationRevision  # noqa: E402
from app.services.ecosystems import get_ecosystem_catalog_with_counts  # noqa: E402
from app.services.feed_sync import feed_sync_state, sync_live_threat_feeds  # noqa: E402
from app.services.news_advisories import (  # noqa: E402
    get_worldwide_advisories,
    sync_worldwide_advisories,
)
from app.services.seed import (  # noqa: E402
    reclassify_misclassified_fallback_packages,
    seed_database,
)


def main() -> None:
    Base.metadata.create_all(bind=engine)
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        seed_database(db)
        reclassify_misclassified_fallback_packages(db)

        try:
            sync_live_threat_feeds(db, limit=30)
        except Exception as exc:
            print(f"[WARN] Live KEV/EPSS/NVD sync skipped ({exc}); using seeded baseline.")

        try:
            sync_worldwide_advisories(db)
        except Exception as exc:
            print(f"[WARN] Worldwide advisory sync skipped ({exc}); using baseline advisories.")

        cves = (
            db.query(Cve)
            .options(
                joinedload(Cve.signals),
                joinedload(Cve.affected_packages),
                joinedload(Cve.revisions).joinedload(RemediationRevision.artifacts),
            )
            .all()
        )
        bundles = [_serialize_cve(c) for c in cves]
        bundles.sort(
            key=lambda x: x["signals"]["composite_priority_score"],
            reverse=True,
        )

        eco_rows = (
            db.query(
                AffectedPackage.ecosystem,
                func.count(func.distinct(AffectedPackage.cve_id)),
            )
            .group_by(AffectedPackage.ecosystem)
            .all()
        )
        eco_counts = {eco: int(cnt) for eco, cnt in eco_rows}
        ecosystems = get_ecosystem_catalog_with_counts(eco_counts)

        audits = [
            {
                "id": a.id,
                "actor_id": a.actor_id,
                "actor_label": a.actor_label,
                "actor_ip": a.actor_ip,
                "action": a.action,
                "target_id": a.target_id,
                "cve_id": a.cve_id,
                "diff_payload": a.diff_payload,
                "created_at": (a.created_at or now).isoformat(),
            }
            for a in db.query(AuditLog)
            .order_by(AuditLog.id.desc())
            .limit(100)
            .all()
        ]
        advisories = get_worldwide_advisories(db=db, refresh=False)

    payload = {
        "generated_at": now.isoformat(),
        "feed_status": {
            "status": feed_sync_state.get("status", "snapshot"),
            "last_sync_at": feed_sync_state.get("last_sync_at") or now.isoformat(),
            "last_ingested_count": feed_sync_state.get("last_ingested_count", 0),
            "last_updated_count": feed_sync_state.get("last_updated_count", 0),
            "last_error": feed_sync_state.get("last_error"),
        },
        "bundles": bundles,
        "ecosystems": ecosystems,
        "audit_logs": audits,
        "advisories": advisories,
    }

    def _json_default(obj: object) -> str:
        if hasattr(obj, "isoformat"):
            return obj.isoformat()  # type: ignore[no-any-return]
        return str(obj)

    SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_PATH.write_text(
        json.dumps(payload, indent=2, default=_json_default),
        encoding="utf-8",
    )
    print(
        f"[OK] Exported {len(bundles)} CVEs, {len(advisories.get('items', []))} advisories -> {SNAPSHOT_PATH}"
    )


if __name__ == "__main__":
    main()
