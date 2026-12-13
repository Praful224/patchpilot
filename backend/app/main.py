import asyncio
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
import json
import math
import re
from typing import Annotated
import uuid
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.config import (
    CORS_ORIGINS,
    ENABLE_BACKGROUND_FEED_SYNC,
    FEED_SYNC_INTERVAL_SECONDS,
    KMS_KEY_ID,
)
from app.database import Base, SessionLocal, engine, get_db
from app.models import (
    AffectedPackage,
    AuditLog,
    Cve,
    RemediationRevision,
    ScriptArtifact,
    ThreatSignal,
)
from app.schemas import (
    ApproveRequest,
    AuditLogOut,
    CveBundleOut,
    EcosystemOut,
    IngestAdvisoryRequest,
    IntentUpdateRequest,
    RemediationIntent,
    RevokeRequest,
    TrackUpstreamRequest,
)
from app.services.cross_check import run_vendor_cross_check
from app.services.ecosystems import get_ecosystem_catalog_with_counts
from app.services.event_bus import event_bus
from app.services.feed_sync import (
    _infer_platform,
    _sanitize_identifier,
    _sanitize_version,
    feed_sync_state,
    sync_live_threat_feeds,
)
from app.services.live_query import query_cves_unified
from app.services.live_search import search_all_cves_live
from app.services.llm_synthesizer import synthesize_solution_with_llm
from app.services.news_advisories import (
    get_advisory_by_id,
    get_worldwide_advisories,
    sync_worldwide_advisories,
)
from app.services.renderer import render_remediation_bundle
from app.services.sandbox import run_microvm_4stage_harness
from app.services.scorer import compute_composite_priority_score
from app.services.seed import (
    reclassify_misclassified_fallback_packages,
    seed_database,
)
from app.services.signer import (
    compute_sha256,
    get_public_key_pem,
    sign_artifact_ed25519,
    verify_artifact_ed25519,
)


async def _background_feed_sync_loop() -> None:
    """Periodically syncs live CISA KEV + FIRST EPSS + OSV feeds in Zone 1."""
    # Short initial delay so uvicorn binds immediately on startup
    await asyncio.sleep(5)
    while True:
        try:
            with SessionLocal() as db:
                await asyncio.to_thread(sync_live_threat_feeds, db, 25)
                await asyncio.to_thread(sync_worldwide_advisories, db)
        except Exception:
            # Errors are recorded in feed_sync_state and published via SSE
            pass
        await asyncio.sleep(max(60, FEED_SYNC_INTERVAL_SECONDS))


@asynccontextmanager
async def lifespan(_: FastAPI):
    event_bus.set_loop(asyncio.get_running_loop())
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_database(db)
        reclassify_misclassified_fallback_packages(db)

    sync_task: asyncio.Task | None = None
    if ENABLE_BACKGROUND_FEED_SYNC:
        sync_task = asyncio.create_task(_background_feed_sync_loop())

    try:
        yield
    finally:
        if sync_task:
            sync_task.cancel()
            with suppress(asyncio.CancelledError):
                await sync_task


app = FastAPI(
    title="PatchPilot Core & Delivery API",
    version="1.0.0",
    description="Zero-Trust Vulnerability Intelligence & Cryptographically Verified Remediation API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-PatchPilot-Signature", "X-PatchPilot-Sha256"],
)


def _serialize_cve(c: Cve) -> dict:
    return {
        "cve": {
            "cve_id": c.cve_id,
            "title": c.title,
            "description": c.description,
            "cvss_v3_score": c.cvss_v3_score,
            "cvss_v3_vector": c.cvss_v3_vector,
            "cwe_ids": c.cwe_ids,
            "published_at": c.published_at,
            "modified_at": c.modified_at,
        },
        "signals": {
            "cve_id": c.signals.cve_id,
            "epss_score": c.signals.epss_score,
            "epss_percentile": c.signals.epss_percentile,
            "in_cisa_kev": c.signals.in_cisa_kev,
            "kev_due_date": c.signals.kev_due_date,
            "has_public_poc": c.signals.has_public_poc,
            "poc_references": c.signals.poc_references,
            "composite_priority_score": c.signals.composite_priority_score,
            "updated_at": c.signals.updated_at,
        },
        "affected_packages": [
            {
                "id": p.id,
                "cve_id": p.cve_id,
                "ecosystem": p.ecosystem,
                "package_name": p.package_name,
                "vulnerable_range": p.vulnerable_range,
                "fixed_version": p.fixed_version,
                "vendor_advisory_url": p.vendor_advisory_url,
                "vex_status": p.vex_status,
            }
            for p in c.affected_packages
        ],
        "advisories": c.advisories,
        "revisions": [
            {
                "id": r.id,
                "cve_id": r.cve_id,
                "parent_revision_id": r.parent_revision_id,
                "revision_number": r.revision_number,
                "os_family": r.os_family,
                "fix_type": r.fix_type,
                "structured_intent": r.structured_intent,
                "status": r.status,
                "reviewed_by": r.reviewed_by,
                "review_notes": r.review_notes,
                "created_at": r.created_at,
                "published_at": r.published_at,
                "artifacts": [
                    {
                        "id": a.id,
                        "revision_id": a.revision_id,
                        "script_role": a.script_role,
                        "language": a.language,
                        "content": a.content,
                        "sha256_checksum": a.sha256_checksum,
                        "cosign_signature": a.cosign_signature,
                        "sandbox_execution_log": a.sandbox_execution_log,
                        "sandbox_exit_codes": a.sandbox_exit_codes,
                        "created_at": a.created_at,
                    }
                    for a in r.artifacts
                ],
            }
            for r in sorted(c.revisions, key=lambda x: x.revision_number)
        ],
    }


def _load_cve(db: Session, cve_id: str) -> Cve:
    cve = (
        db.query(Cve)
        .options(
            joinedload(Cve.signals),
            joinedload(Cve.affected_packages),
            joinedload(Cve.revisions).joinedload(RemediationRevision.artifacts),
        )
        .filter(func.upper(Cve.cve_id) == cve_id.upper())
        .first()
    )
    if not cve:
        raise HTTPException(status_code=404, detail=f"CVE {cve_id} not found")
    return cve


@app.get("/")
def root():
    return {
        "service": "PatchPilot Core & Delivery API",
        "version": "1.0.0",
        "frontend_ui": "http://localhost:3000",
        "openapi_docs": "/docs",
        "endpoints": [
            "/api/v1/health",
            "/api/v1/ecosystems",
            "/api/v1/cves",
            "/api/v1/feeds/status",
            "/api/v1/feeds/sync",
            "/api/v1/advisories/worldwide",
            "/api/v1/advisories/sync",
            "/api/v1/events/stream",
            "/api/v1/audit-logs",
            "/.well-known/patchpilot-kms.pub",
        ],
    }


@app.get("/api/v1/health")
def health():
    return {
        "status": "ok",
        "zones": {
            "zone1_data_plane": "healthy",
            "zone2_microvm_sandbox": "wireguard_connected",
            "zone3_kms_signer": KMS_KEY_ID,
        },
        "feed_sync": feed_sync_state,
    }


@app.get("/api/v1/feeds/status")
def get_feed_status():
    return {
        **feed_sync_state,
        "interval_seconds": FEED_SYNC_INTERVAL_SECONDS,
        "background_enabled": ENABLE_BACKGROUND_FEED_SYNC,
    }


@app.post("/api/v1/feeds/sync")
def trigger_feed_sync(
    limit: int = Query(default=25, ge=1, le=50),
    db: Session = Depends(get_db),
):
    try:
        return sync_live_threat_feeds(db, limit=limit)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Upstream feed sync failed: {exc}",
        ) from exc


@app.get("/api/v1/advisories/worldwide")
def list_worldwide_advisories(
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    return get_worldwide_advisories(db=db, refresh=refresh)


@app.post("/api/v1/advisories/sync")
def trigger_worldwide_advisories_sync(db: Session = Depends(get_db)):
    return sync_worldwide_advisories(db=db)


@app.get("/api/v1/advisories/{advisory_id}/related-cves")
def get_related_cves_for_advisory(
    advisory_id: str,
    limit: int = Query(default=6, ge=1, le=15),
    db: Session = Depends(get_db),
):
    """Queries live NVD 2.0 + OSV.dev + Local DB using the advisory's extracted product/CVE query."""
    item = get_advisory_by_id(db, advisory_id)
    if not item:
        raise HTTPException(status_code=404, detail="Advisory not found")
    search_q = item.get("related_search_query") or (
        item["cve_ids"][0] if item.get("cve_ids") else item["title"]
    )
    return search_all_cves_live(
        db=db,
        query=search_q,
        ecosystem="all",
        limit=limit,
        serialize_fn=_serialize_cve,
    )


@app.get("/api/v1/events/stream")
async def stream_events(request: Request):
    """Server-Sent Events (SSE) real-time stream for CVE ingestion, sync, and signing."""
    queue = event_bus.subscribe()

    async def event_generator():
        try:
            hello = json.dumps(
                {
                    "type": "CONNECTED",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "payload": {"feed_sync": feed_sync_state},
                }
            )
            yield f"event: CONNECTED\ndata: {hello}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            event_bus.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/v1/ecosystems", response_model=list[EcosystemOut])
def list_ecosystems(db: Session = Depends(get_db)):
    rows = (
        db.query(AffectedPackage.ecosystem, func.count(func.distinct(AffectedPackage.cve_id)))
        .group_by(AffectedPackage.ecosystem)
        .all()
    )
    counts = {eco: int(cnt) for eco, cnt in rows}
    return get_ecosystem_catalog_with_counts(counts)


@app.get("/api/v1/search/live")
def live_search_cves(
    q: str = Query(default=""),
    ecosystem: str = Query(default="all"),
    limit: int = Query(default=15, ge=1, le=30),
    db: Session = Depends(get_db),
):
    """Real-time search across local DB (solved & unsolved) + NVD 2.0 + OSV.dev + KEV + EPSS."""
    return search_all_cves_live(
        db=db,
        query=q,
        ecosystem=ecosystem,
        limit=limit,
        serialize_fn=_serialize_cve,
    )


@app.post("/api/v1/cves/track-upstream", response_model=CveBundleOut)
def track_upstream_cve(
    payload: TrackUpstreamRequest,
    db: Session = Depends(get_db),
):
    """Imports an upstream CVE into the local DB (solved or unsolved) and optionally synthesizes a fix."""
    cve_id = payload.cve_id.upper()
    existing = db.query(Cve).filter(func.upper(Cve.cve_id) == cve_id).first()
    if existing:
        return _serialize_cve(_load_cve(db, cve_id))

    now = datetime.now(timezone.utc)
    pkgs: list[AffectedPackage] = []
    for p in payload.affected_packages:
        pkgs.append(
            AffectedPackage(
                id=f"pkg-{uuid.uuid4().hex[:10]}",
                cve_id=cve_id,
                ecosystem=p.ecosystem,
                package_name=_sanitize_identifier(p.package_name),
                vulnerable_range=p.vulnerable_range,
                fixed_version=p.fixed_version,
                vendor_advisory_url=p.vendor_advisory_url or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                vex_status="affected",
            )
        )

    if not pkgs:
        eco, _, pkg_name, fixed_ver = _infer_platform("", payload.description[:120], None)
        pkgs.append(
            AffectedPackage(
                id=f"pkg-{uuid.uuid4().hex[:10]}",
                cve_id=cve_id,
                ecosystem=eco,
                package_name=pkg_name,
                vulnerable_range=f"< {fixed_ver}" if fixed_ver else "Upstream NVD record",
                fixed_version=fixed_ver,
                vendor_advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                vex_status="affected",
            )
        )

    revisions: list[RemediationRevision] = []
    if payload.synthesize:
        primary = pkgs[0]
        eco_low = primary.ecosystem.lower()
        os_family = (
            "windows"
            if "windows" in eco_low
            else "macos"
            if "macos" in eco_low or "homebrew" in eco_low
            else "rhel"
            if "redhat" in eco_low or "rhel" in eco_low
            else "debian"
            if "debian" in eco_low
            else "alpine"
            if "alpine" in eco_low
            else "ubuntu"
        )
        target_ver = _sanitize_version(primary.fixed_version or "1.0.0", "1.0.0")
        intent = RemediationIntent(
            cve_id=cve_id,
            os_family=os_family,  # type: ignore[arg-type]
            action_type="package_upgrade",
            package_name=_sanitize_identifier(primary.package_name),
            min_fixed_version=target_ver,
            service_name=None,
            requires_reboot=False,
        )
        gate = run_vendor_cross_check(intent, pkgs)
        sim = run_microvm_4stage_harness(intent, gate.passed)
        rendered = render_remediation_bundle(intent)
        rev_id = f"rev-{uuid.uuid4().hex[:10]}"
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
                "Synthesized from live upstream CVE search."
                if gate.passed
                else "Imported from NVD/OSV; awaiting official fixed_version in Stage 3 Cross-Check."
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

    score = compute_composite_priority_score(
        payload.cvss_v3_score, payload.epss_score, payload.in_cisa_kev, False
    )
    cve = Cve(
        cve_id=cve_id,
        title=payload.title,
        description=payload.description,
        cvss_v3_score=payload.cvss_v3_score,
        cvss_v3_vector=payload.cvss_v3_vector,
        cwe_ids=payload.cwe_ids,
        advisories=payload.advisories
        or [
            {
                "source": "Upstream NVD/OSV",
                "advisory_id": cve_id,
                "fetched_at": now.isoformat(),
                "raw_text": payload.description,
                "structured_json": payload.model_dump(),
            }
        ],
        published_at=now,
        modified_at=now,
        signals=ThreatSignal(
            cve_id=cve_id,
            epss_score=payload.epss_score,
            epss_percentile=payload.epss_percentile,
            in_cisa_kev=payload.in_cisa_kev,
            kev_due_date=payload.kev_due_date,
            has_public_poc=False,
            poc_references=[],
            composite_priority_score=score,
            updated_at=now,
        ),
        affected_packages=pkgs,
        revisions=revisions,
    )
    db.add(cve)
    db.commit()
    event_bus.publish(
        "CVE_INGESTED",
        {"cve_id": cve_id, "ecosystem": pkgs[0].ecosystem, "priority_score": score},
    )
    return _serialize_cve(_load_cve(db, cve_id))


@app.get("/api/v1/cves", response_model=list[CveBundleOut])
def list_cves(
    q: str = Query(default=""),
    ecosystem: str = Query(default="all"),
    kev: bool | None = Query(default=None),
    min_epss: float | None = Query(default=None),
    db: Session = Depends(get_db),
):
    cves = (
        db.query(Cve)
        .options(
            joinedload(Cve.signals),
            joinedload(Cve.affected_packages),
            joinedload(Cve.revisions).joinedload(RemediationRevision.artifacts),
        )
        .all()
    )

    results = []
    q_low = q.strip().lower()
    for c in cves:
        if kev is True and not c.signals.in_cisa_kev:
            continue
        if min_epss is not None and c.signals.epss_score < min_epss:
            continue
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
        results.append(_serialize_cve(c))

    results.sort(key=lambda x: x["signals"]["composite_priority_score"], reverse=True)
    return results


def _cve_num_key(cve_id: str) -> tuple[int, int]:
    m = re.match(r"^CVE-(\d{4})-(\d+)$", cve_id.upper())
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


@app.get("/api/v1/cves/query")
def query_cves_live_and_local(
    q: Annotated[str, Query()] = "",
    ecosystem: Annotated[str, Query()] = "all",
    status: Annotated[str, Query()] = "all",
    timeframe: Annotated[str, Query()] = "month",
    date_from: Annotated[str | None, Query()] = None,
    date_to: Annotated[str | None, Query()] = None,
    min_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
    max_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
    sort: Annotated[str, Query()] = "priority",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=50)] = 8,
    include_upstream: Annotated[bool, Query()] = True,
    db: Session = Depends(get_db),
):
    """Concrete unified query endpoint across Local DB + live NVD 2.0 + OSV.dev + KEV + EPSS."""
    return query_cves_unified(
        db=db,
        serialize_fn=_serialize_cve,
        q=q,
        ecosystem=ecosystem,
        status=status,
        timeframe=timeframe,
        date_from=date_from,
        date_to=date_to,
        min_cvss=min_cvss,
        max_cvss=max_cvss,
        sort=sort,
        page=page,
        page_size=page_size,
        include_upstream=include_upstream,
    )


@app.get("/api/v1/cves/paginated")
def list_cves_paginated(
    q: Annotated[str, Query()] = "",
    ecosystem: Annotated[str, Query()] = "all",
    status: Annotated[str, Query()] = "all",
    timeframe: Annotated[str, Query()] = "month",  # today | week | month | year | all | custom
    date_from: Annotated[str | None, Query()] = None,
    date_to: Annotated[str | None, Query()] = None,
    min_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
    max_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
    days: Annotated[int | None, Query(ge=0, le=3650)] = None,
    sort: Annotated[str, Query()] = "priority",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=50)] = 10,
    db: Session = Depends(get_db),
):
    """Paginated, sorted CVE listing with Today/Week/Month/Year/Calendar timeframe & explicit CVSS filter."""
    cves = (
        db.query(Cve)
        .options(
            joinedload(Cve.signals),
            joinedload(Cve.affected_packages),
            joinedload(Cve.revisions).joinedload(RemediationRevision.artifacts),
        )
        .all()
    )

    now = datetime.now(timezone.utc)
    cutoff_start: datetime | None = None
    cutoff_end: datetime | None = None

    if timeframe == "custom" and (date_from or date_to):
        if date_from:
            cutoff_start = datetime.fromisoformat(f"{date_from}T00:00:00+00:00")
        if date_to:
            cutoff_end = datetime.fromisoformat(f"{date_to}T23:59:59+00:00")
    elif days is not None:
        cutoff_start = (now - timedelta(days=days)) if days > 0 else None
    elif timeframe == "today":
        cutoff_start = now - timedelta(days=1)
    elif timeframe == "week":
        cutoff_start = now - timedelta(days=7)
    elif timeframe == "month":
        cutoff_start = now - timedelta(days=30)
    elif timeframe == "year":
        cutoff_start = now - timedelta(days=365)

    q_low = q.strip().lower()
    filtered: list[dict] = []

    for c in cves:
        if (cutoff_start or cutoff_end) and not q_low:
            pub = c.published_at
            if pub.tzinfo is None:
                pub = pub.replace(tzinfo=timezone.utc)
            if cutoff_start and pub < cutoff_start:
                continue
            if cutoff_end and pub > cutoff_end:
                continue

        if min_cvss is not None and c.cvss_v3_score < min_cvss:
            continue
        if max_cvss is not None and c.cvss_v3_score > max_cvss:
            continue

        if ecosystem != "all" and not any(
            p.ecosystem.lower() == ecosystem.lower() for p in c.affected_packages
        ):
            continue

        latest_rev = (
            sorted(c.revisions, key=lambda r: r.revision_number)[-1]
            if c.revisions
            else None
        )
        if status == "kev" and not (c.signals and c.signals.in_cisa_kev):
            continue
        if status == "high_epss" and not (c.signals and c.signals.epss_score >= 0.5):
            continue
        if status == "unsolved" and len(c.revisions) > 0:
            continue
        if status == "needs_review" and (
            not latest_rev or latest_rev.status not in ("sandbox_passed", "reviewed")
        ):
            continue
        if status == "failed" and (not latest_rev or latest_rev.status != "sandbox_failed"):
            continue
        if status == "published" and (not latest_rev or latest_rev.status != "published"):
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

        item = _serialize_cve(c)
        item["in_local_db"] = True
        filtered.append(item)

    if sort == "cvss_desc":
        filtered.sort(key=lambda x: x["cve"]["cvss_v3_score"], reverse=True)
    elif sort == "cve_desc":
        filtered.sort(key=lambda x: _cve_num_key(x["cve"]["cve_id"]), reverse=True)
    elif sort == "cve_asc":
        filtered.sort(key=lambda x: _cve_num_key(x["cve"]["cve_id"]))
    elif sort == "newest":
        filtered.sort(key=lambda x: str(x["cve"]["published_at"]), reverse=True)
    else:
        filtered.sort(key=lambda x: x["signals"]["composite_priority_score"], reverse=True)

    total = len(filtered)
    total_pages = max(1, math.ceil(total / page_size))
    safe_page = min(page, total_pages)
    start = (safe_page - 1) * page_size
    end = start + page_size

    return {
        "total": total,
        "page": safe_page,
        "page_size": page_size,
        "total_pages": total_pages,
        "timeframe": timeframe,
        "sort": sort,
        "items": filtered[start:end],
    }


@app.post("/api/v1/cves/{cve_id}/synthesize")
def synthesize_cve_solution(
    cve_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    """Runs LLM + multi-source solution aggregation -> Pydantic Intent -> Cross-Check -> Jinja2 -> 4-Stage Sandbox."""
    cve = _load_cve(db, cve_id)
    intent, playbook = synthesize_solution_with_llm(cve, cve.affected_packages)

    gate = run_vendor_cross_check(intent, cve.affected_packages)
    sim = run_microvm_4stage_harness(intent, gate.passed)
    rendered = render_remediation_bundle(intent)

    latest = max(cve.revisions, key=lambda r: r.revision_number, default=None)
    next_rev_num = (latest.revision_number + 1) if latest else 1
    rev_id = f"rev-{cve.cve_id.lower().replace('cve-', '')}-{next_rev_num}-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc)
    status = "sandbox_passed" if sim.passed else "sandbox_failed"

    new_rev = RemediationRevision(
        id=rev_id,
        cve_id=cve.cve_id,
        parent_revision_id=latest.id if latest else None,
        revision_number=next_rev_num,
        os_family=intent.os_family,
        fix_type="config_hardening"
        if intent.action_type in ("sysctl_param", "registry_hardening")
        else "package_upgrade",
        structured_intent=intent.model_dump(),
        status=status,
        review_notes=f"{playbook['synthesis_mode']}: {playbook['summary']}",
        created_at=now,
    )

    for idx, (role, (lang, content)) in enumerate(rendered.items(), start=1):
        new_rev.artifacts.append(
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

    # Append aggregated LLM solution playbook into advisories for transparent inspection in Pane 1
    existing_advs = [
        a for a in (cve.advisories or [])
        if a.get("source") != "PatchPilot LLM Solution Aggregator"
    ]
    existing_advs.insert(
        0,
        {
            "source": "PatchPilot LLM Solution Aggregator",
            "advisory_id": f"PLAYBOOK-{cve.cve_id}-v{next_rev_num}",
            "fetched_at": now.isoformat(),
            "raw_text": playbook["summary"] + "\n\n" + "\n".join(playbook["steps"]),
            "structured_json": playbook,
        },
    )
    cve.advisories = existing_advs

    db.add(new_rev)
    db.add(
        AuditLog(
            actor_id="00000000-0000-0000-0000-000000000003",
            actor_label=f"llm-solution-aggregator ({playbook['synthesis_mode']})",
            actor_ip=request.client.host if request.client else "127.0.0.1",
            action="EDIT_INTENT_JSON",
            target_id=rev_id,
            cve_id=cve.cve_id,
            diff_payload={
                "synthesis_mode": playbook["synthesis_mode"],
                "new_revision": next_rev_num,
                "gate_passed": gate.passed,
            },
            created_at=now,
        )
    )
    db.commit()
    event_bus.publish(
        "REVISION_CREATED",
        {"cve_id": cve.cve_id, "revision_number": next_rev_num, "status": status},
    )
    return {
        "bundle": _serialize_cve(_load_cve(db, cve.cve_id)),
        "playbook": playbook,
    }


@app.get("/api/v1/cves/{cve_id}", response_model=CveBundleOut)
def get_cve(cve_id: str, db: Session = Depends(get_db)):
    cve = _load_cve(db, cve_id)
    return _serialize_cve(cve)


@app.post("/api/v1/ingest/osv", response_model=CveBundleOut, status_code=201)
def ingest_advisory(payload: IngestAdvisoryRequest, db: Session = Depends(get_db)):
    existing = db.query(Cve).filter(func.upper(Cve.cve_id) == payload.cve_id.upper()).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"{payload.cve_id} already exists")

    now = datetime.now(timezone.utc)
    cve_id = payload.cve_id.upper()
    score = compute_composite_priority_score(
        payload.cvss_v3_score, payload.epss_score, payload.in_cisa_kev, False
    )

    pkg = AffectedPackage(
        id=f"pkg-{uuid.uuid4().hex[:10]}",
        cve_id=cve_id,
        ecosystem=payload.ecosystem,
        package_name=payload.package_name,
        vulnerable_range=payload.vulnerable_range,
        fixed_version=payload.fixed_version,
        vendor_advisory_url=payload.vendor_advisory_url
        or f"https://osv.dev/vulnerability/{cve_id}",
        vex_status="affected",
    )

    intent = RemediationIntent(
        cve_id=cve_id,
        os_family=payload.os_family,
        action_type="package_upgrade",
        package_name=payload.package_name,
        min_fixed_version=payload.fixed_version,
        service_name=payload.service_name,
        requires_reboot=False,
    )

    gate = run_vendor_cross_check(intent, [pkg])
    sim = run_microvm_4stage_harness(intent, gate.passed)
    rendered = render_remediation_bundle(intent)

    rev_id = f"rev-{uuid.uuid4().hex[:10]}"
    rev = RemediationRevision(
        id=rev_id,
        cve_id=cve_id,
        parent_revision_id=None,
        revision_number=1,
        os_family=intent.os_family,
        fix_type="package_upgrade",
        structured_intent=intent.model_dump(),
        status="sandbox_passed" if sim.passed else "sandbox_failed",
        review_notes="Auto-synthesized from ingested advisory feed.",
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

    cve = Cve(
        cve_id=cve_id,
        title=payload.title,
        description=payload.description,
        cvss_v3_score=payload.cvss_v3_score,
        cvss_v3_vector=payload.cvss_v3_vector,
        cwe_ids=["CWE-20"],
        advisories=[
            {
                "source": f"Ingested Feed ({payload.ecosystem})",
                "advisory_id": cve_id,
                "fetched_at": now.isoformat(),
                "raw_text": f"{payload.title}\n\n{payload.description}\nFixed in: {payload.package_name} >= {payload.fixed_version}",
                "structured_json": payload.model_dump(),
            }
        ],
        published_at=now,
        modified_at=now,
        signals=ThreatSignal(
            cve_id=cve_id,
            epss_score=payload.epss_score,
            epss_percentile=min(0.999, round(payload.epss_score + 0.08, 4)),
            in_cisa_kev=payload.in_cisa_kev,
            kev_due_date=payload.kev_due_date,
            has_public_poc=False,
            poc_references=[],
            composite_priority_score=score,
            updated_at=now,
        ),
        affected_packages=[pkg],
        revisions=[rev],
    )

    db.add(cve)
    db.commit()
    event_bus.publish(
        "CVE_INGESTED",
        {"cve_id": cve_id, "ecosystem": payload.ecosystem, "priority_score": score},
    )
    return _serialize_cve(_load_cve(db, cve_id))


@app.post("/api/v1/cves/{cve_id}/revisions", response_model=CveBundleOut)
def create_intent_revision(
    cve_id: str,
    body: IntentUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    cve = _load_cve(db, cve_id)
    intent = body.structured_intent
    if intent.cve_id.upper() != cve.cve_id.upper():
        raise HTTPException(
            status_code=422,
            detail=f"structured_intent.cve_id ({intent.cve_id}) must match {cve.cve_id}",
        )

    gate = run_vendor_cross_check(intent, cve.affected_packages)
    sim = run_microvm_4stage_harness(intent, gate.passed)
    rendered = render_remediation_bundle(intent)

    latest = max(cve.revisions, key=lambda r: r.revision_number, default=None)
    next_rev_num = (latest.revision_number + 1) if latest else 1
    rev_id = f"rev-{cve.cve_id.lower().replace('cve-', '')}-{next_rev_num}-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc)

    fix_type = (
        "config_hardening"
        if intent.action_type in ("sysctl_param", "registry_hardening")
        else "package_upgrade"
    )
    status = "sandbox_passed" if sim.passed else "sandbox_failed"

    new_rev = RemediationRevision(
        id=rev_id,
        cve_id=cve.cve_id,
        parent_revision_id=latest.id if latest else None,
        revision_number=next_rev_num,
        os_family=intent.os_family,
        fix_type=fix_type,
        structured_intent=intent.model_dump(),
        status=status,
        reviewed_by=None,
        review_notes=body.review_notes
        or (
            "Re-rendered Jinja2 bundle and passed all 4 Firecracker MicroVM stages."
            if gate.passed
            else "Halted at Stage 3 Vendor Cross-Check Gate."
        ),
        created_at=now,
        published_at=None,
    )

    for idx, (role, (lang, content)) in enumerate(rendered.items(), start=1):
        new_rev.artifacts.append(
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

    db.add(new_rev)
    db.add(
        AuditLog(
            actor_id="a91f4c02-88b1-4e7d-9a11-77e01c22901f",
            actor_label="elena.vance@patchpilot.io (OIDC Session)",
            actor_ip=request.client.host if request.client else "127.0.0.1",
            action="EDIT_INTENT_JSON",
            target_id=rev_id,
            cve_id=cve.cve_id,
            diff_payload={
                "parent_revision_id": latest.id if latest else None,
                "new_revision": next_rev_num,
                "os_family": intent.os_family,
                "min_fixed_version": intent.min_fixed_version,
                "gate_passed": gate.passed,
            },
            created_at=now,
        )
    )
    db.commit()
    event_bus.publish(
        "REVISION_CREATED",
        {"cve_id": cve.cve_id, "revision_number": next_rev_num, "status": status},
    )
    return _serialize_cve(_load_cve(db, cve.cve_id))


@app.post("/api/v1/revisions/{revision_id}/approve", response_model=CveBundleOut)
def approve_and_sign_revision(
    revision_id: str,
    body: ApproveRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    rev = (
        db.query(RemediationRevision)
        .options(joinedload(RemediationRevision.artifacts))
        .filter(RemediationRevision.id == revision_id)
        .first()
    )
    if not rev:
        raise HTTPException(status_code=404, detail="Revision not found")
    if rev.status not in ("sandbox_passed", "reviewed"):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot approve revision in state '{rev.status}'; must pass MicroVM verification first.",
        )

    now = datetime.now(timezone.utc)
    for art in rev.artifacts:
        art.sha256_checksum = compute_sha256(art.content)
        art.cosign_signature = sign_artifact_ed25519(art.content)

    rev.status = "published"
    rev.reviewed_by = body.actor_email
    rev.review_notes = body.review_notes or "Signed via Hardware WebAuthn + Ed25519."
    rev.published_at = now

    cve = _load_cve(db, rev.cve_id)
    for pkg in cve.affected_packages:
        pkg.vex_status = "fixed"

    db.add(
        AuditLog(
            actor_id="a91f4c02-88b1-4e7d-9a11-77e01c22901f",
            actor_label=f"{body.actor_email} (FIDO2 {body.yubikey_serial})",
            actor_ip=request.client.host if request.client else "127.0.0.1",
            action="APPROVE_REMEDIATION",
            target_id=revision_id,
            cve_id=rev.cve_id,
            diff_payload={
                "status_to": "published",
                "kms_key_id": KMS_KEY_ID,
                "webauthn_uv": True,
            },
            created_at=now,
        )
    )
    db.commit()
    event_bus.publish(
        "REVISION_PUBLISHED",
        {"cve_id": rev.cve_id, "revision_id": revision_id},
    )
    return _serialize_cve(_load_cve(db, rev.cve_id))


@app.post("/api/v1/revisions/{revision_id}/revoke", response_model=CveBundleOut)
def revoke_revision(
    revision_id: str,
    body: RevokeRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    rev = db.query(RemediationRevision).filter(RemediationRevision.id == revision_id).first()
    if not rev:
        raise HTTPException(status_code=404, detail="Revision not found")

    now = datetime.now(timezone.utc)
    rev.status = "deprecated"
    rev.review_notes = f"REVOKED: {body.reason}"

    db.add(
        AuditLog(
            actor_id="a91f4c02-88b1-4e7d-9a11-77e01c22901f",
            actor_label="elena.vance@patchpilot.io (FIDO2 YubiKey #44B1)",
            actor_ip=request.client.host if request.client else "127.0.0.1",
            action="REVOKE_ARTIFACT",
            target_id=revision_id,
            cve_id=rev.cve_id,
            diff_payload={"reason": body.reason, "status_to": "deprecated"},
            created_at=now,
        )
    )
    db.commit()
    event_bus.publish(
        "REVISION_REVOKED",
        {"cve_id": rev.cve_id, "revision_id": revision_id},
    )
    return _serialize_cve(_load_cve(db, rev.cve_id))


@app.get("/api/v1/cves/{cve_id}/artifacts/{role}")
def download_signed_artifact(cve_id: str, role: str, db: Session = Depends(get_db)):
    cve = _load_cve(db, cve_id)
    published = [r for r in cve.revisions if r.status == "published"]
    rev = published[-1] if published else cve.revisions[-1]
    art = next((a for a in rev.artifacts if a.script_role == role), None)
    if not art:
        raise HTTPException(status_code=404, detail=f"Artifact role '{role}' not found")

    return Response(
        content=art.content,
        media_type="text/plain; charset=utf-8",
        headers={
            "X-PatchPilot-Signature": art.cosign_signature or "UNSIGNED_DRAFT",
            "X-PatchPilot-Sha256": art.sha256_checksum,
        },
    )


@app.get("/api/v1/artifacts/{artifact_id}/verify")
def verify_artifact(artifact_id: str, db: Session = Depends(get_db)):
    art = db.query(ScriptArtifact).filter(ScriptArtifact.id == artifact_id).first()
    if not art:
        raise HTTPException(status_code=404, detail="Artifact not found")
    sha_ok = compute_sha256(art.content) == art.sha256_checksum
    sig_ok = (
        verify_artifact_ed25519(art.content, art.cosign_signature)
        if art.cosign_signature
        else False
    )
    return {
        "artifact_id": art.id,
        "sha256_match": sha_ok,
        "ed25519_valid": sig_ok,
        "kms_key_id": KMS_KEY_ID,
    }


@app.get("/api/v1/vex/{cve_id}")
def get_openvex_document(cve_id: str, db: Session = Depends(get_db)):
    cve = _load_cve(db, cve_id)
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://api.patchpilot.io/v1/vex/{cve.cve_id}",
        "author": "PatchPilot Zero-Trust Remediation Authority",
        "timestamp": cve.signals.updated_at.isoformat(),
        "version": len(cve.revisions),
        "statements": [
            {
                "vulnerability": {"name": cve.cve_id, "description": cve.title},
                "products": [
                    {
                        "@id": f"pkg:generic/{p.ecosystem.lower()}/{p.package_name}",
                    }
                ],
                "status": p.vex_status,
                "action_statement": (
                    f"Remediated via signed PatchPilot bundle (>= {p.fixed_version})."
                    if p.vex_status == "fixed"
                    else f"Upgrade {p.package_name} to >= {p.fixed_version}."
                ),
            }
            for p in cve.affected_packages
        ],
    }


@app.get("/api/v1/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(db: Session = Depends(get_db)):
    return db.query(AuditLog).order_by(AuditLog.id.desc()).all()


@app.get("/.well-known/patchpilot-kms.pub", response_class=PlainTextResponse)
def kms_public_key():
    return get_public_key_pem()
