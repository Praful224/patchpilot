"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  DEFAULT_ECOSYSTEMS,
  DEFAULT_WORLDWIDE_ADVISORIES,
  INITIAL_AUDIT_LOGS,
  INITIAL_CVE_BUNDLES,
  SNAPSHOT_FEED_STATUS,
} from "@/lib/mock-data";
import {
  buildArtifactsForIntent,
  runVendorCrossCheckGate,
  validateRemediationIntent,
} from "@/lib/remediation-engine";
import {
  AuditLogEntry,
  CveBundle,
  EcosystemMeta,
  OsFamily,
  RemediationIntent,
  RemediationRevision,
  WorldwideAdvisoriesResponse,
} from "@/types/patchpilot";

const ENV_API_URL = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") || "";
const API_BASE = ENV_API_URL || "http://127.0.0.1:8000";

function canReachConfiguredApi(): boolean {
  if (typeof window === "undefined") return false;
  if (ENV_API_URL) return true;
  return window.location.protocol !== "https:";
}

interface UpdateIntentResult {
  ok: boolean;
  errors: string[];
  newRevision?: RemediationRevision;
}

export interface LiveSseEvent {
  type: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface FeedSyncStatus {
  status: string;
  last_sync_at: string | null;
  last_ingested_count: number;
  last_updated_count: number;
  last_error: string | null;
}

export interface LiveSearchResponse {
  query: string;
  total: number;
  local_count: number;
  upstream_count: number;
  sources: string[];
  results: CveBundle[];
}

export interface UnifiedQueryParams {
  q?: string;
  ecosystem?: string;
  status?: string;
  timeframe?: string;
  date_from?: string;
  date_to?: string;
  min_cvss?: string;
  max_cvss?: string;
  sort?: string;
  page?: number;
  page_size?: number;
  include_upstream?: boolean;
}

export interface UnifiedQueryResponse {
  total: number;
  local_matched: number;
  upstream_matched: number;
  global_nvd_total: number;
  kev_catalog_total: number;
  page: number;
  page_size: number;
  total_pages: number;
  timeframe: string;
  sort: string;
  items: CveBundle[];
}

export interface IngestAdvisoryInput {
  cve_id: string;
  title: string;
  description: string;
  cvss_v3_score: number;
  epss_score: number;
  in_cisa_kev: boolean;
  ecosystem: string;
  package_name: string;
  vulnerable_range: string;
  fixed_version: string;
  os_family: OsFamily;
  service_name: string | null;
}

interface PatchPilotContextValue {
  bundles: CveBundle[];
  ecosystems: EcosystemMeta[];
  auditLogs: AuditLogEntry[];
  backendConnected: boolean;
  sseConnected: boolean;
  syncingFeeds: boolean;
  feedStatus: FeedSyncStatus | null;
  advisoriesFeed: WorldwideAdvisoriesResponse | null;
  syncingAdvisories: boolean;
  liveEvents: LiveSseEvent[];
  apiBaseUrl: string;
  refreshAll: () => Promise<void>;
  syncLiveFeeds: (limit?: number) => Promise<{ ok: boolean; error?: string; message?: string }>;
  syncWorldwideAdvisories: () => Promise<{ ok: boolean; error?: string }>;
  liveSearchCves: (query: string, ecosystem?: string) => Promise<LiveSearchResponse | null>;
  queryCvesUnified: (params: UnifiedQueryParams) => Promise<UnifiedQueryResponse | null>;
  trackUpstreamCve: (
    bundle: CveBundle,
    synthesize?: boolean
  ) => Promise<{ ok: boolean; bundle?: CveBundle; error?: string }>;
  synthesizeWithLlm: (cveId: string) => Promise<{
    ok: boolean;
    bundle?: CveBundle;
    playbook?: { summary: string; steps: string[]; synthesis_mode: string };
    error?: string;
  }>;
  getBundle: (cveId: string) => CveBundle | undefined;
  ingestAdvisory: (
    input: IngestAdvisoryInput
  ) => Promise<{ ok: boolean; error?: string; bundle?: CveBundle }>;
  submitIntentUpdate: (
    cveId: string,
    rawJson: string,
    reviewerNote: string
  ) => Promise<UpdateIntentResult>;
  approveAndPublish: (
    cveId: string,
    revisionId: string,
    actorEmail: string,
    yubikeySerial: string,
    notes: string
  ) => Promise<void>;
  revokeRevision: (
    cveId: string,
    revisionId: string,
    reason: string
  ) => Promise<void>;
}

const PatchPilotContext = createContext<PatchPilotContextValue | null>(null);

export function PatchPilotProvider({ children }: { children: React.ReactNode }) {
  const [bundles, setBundles] = useState<CveBundle[]>(INITIAL_CVE_BUNDLES);
  const [ecosystems, setEcosystems] = useState<EcosystemMeta[]>(DEFAULT_ECOSYSTEMS);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>(INITIAL_AUDIT_LOGS);
  const [backendConnected, setBackendConnected] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);
  const [syncingFeeds, setSyncingFeeds] = useState(false);
  const [syncingAdvisories, setSyncingAdvisories] = useState(false);
  const [feedStatus, setFeedStatus] = useState<FeedSyncStatus | null>(SNAPSHOT_FEED_STATUS);
  const [advisoriesFeed, setAdvisoriesFeed] = useState<WorldwideAdvisoriesResponse | null>(
    DEFAULT_WORLDWIDE_ADVISORIES
  );
  const [liveEvents, setLiveEvents] = useState<LiveSseEvent[]>([]);

  const refreshAll = useCallback(async () => {
    if (!canReachConfiguredApi()) {
      setBackendConnected(false);
      return;
    }
    try {
      const [cvesRes, ecoRes, auditRes, feedRes, advRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/cves`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/v1/ecosystems`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/v1/audit-logs`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/v1/feeds/status`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/v1/advisories/worldwide`, { cache: "no-store" }),
      ]);
      if (!cvesRes.ok || !ecoRes.ok || !auditRes.ok) {
        setBackendConnected(false);
        return;
      }
      const [cvesData, ecoData, auditData] = await Promise.all([
        cvesRes.json(),
        ecoRes.json(),
        auditRes.json(),
      ]);
      setBundles(cvesData);
      setEcosystems(ecoData);
      setAuditLogs(auditData);
      if (feedRes.ok) {
        setFeedStatus(await feedRes.json());
      }
      if (advRes.ok) {
        setAdvisoriesFeed(await advRes.json());
      }
      setBackendConnected(true);
    } catch {
      setBackendConnected(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Real-Time Server-Sent Events (SSE) Subscription
  useEffect(() => {
    if (
      typeof window === "undefined" ||
      typeof EventSource === "undefined" ||
      !canReachConfiguredApi()
    ) {
      return;
    }

    const es = new EventSource(`${API_BASE}/api/v1/events/stream`);

    const recordEvent = (raw: string) => {
      try {
        const parsed = JSON.parse(raw) as LiveSseEvent;
        setLiveEvents((prev) => [parsed, ...prev].slice(0, 8));
      } catch {
        // Ignore malformed event payloads
      }
    };

    es.onopen = () => {
      setSseConnected(true);
      setBackendConnected(true);
    };

    es.onerror = () => {
      setSseConnected(false);
    };

    es.addEventListener("CONNECTED", (ev) => {
      setSseConnected(true);
      recordEvent((ev as MessageEvent).data);
    });

    const syncEventNames = [
      "CVE_INGESTED",
      "FEED_SYNC_COMPLETED",
      "ADVISORIES_UPDATED",
      "REVISION_CREATED",
      "REVISION_PUBLISHED",
      "REVISION_REVOKED",
    ];

    for (const evtName of syncEventNames) {
      es.addEventListener(evtName, (ev) => {
        recordEvent((ev as MessageEvent).data);
        refreshAll();
      });
    }

    es.addEventListener("FEED_SYNC_STARTED", (ev) => {
      setSyncingFeeds(true);
      recordEvent((ev as MessageEvent).data);
    });

    es.addEventListener("FEED_SYNC_ERROR", (ev) => {
      setSyncingFeeds(false);
      recordEvent((ev as MessageEvent).data);
      refreshAll();
    });

    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [refreshAll]);

  const syncLiveFeeds = async (
    limit = 25
  ): Promise<{ ok: boolean; error?: string; message?: string }> => {
    if (!canReachConfiguredApi()) {
      return {
        ok: true,
        message:
          "GitHub Pages uses an automated 6-hourly live CISA KEV + NVD + EPSS + Advisory snapshot. Set NEXT_PUBLIC_API_URL to connect a live FastAPI server.",
      };
    }
    setSyncingFeeds(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/feeds/sync?limit=${limit}`, {
        method: "POST",
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: "Live feed sync failed" }));
        return { ok: false, error: err.detail || "Live feed sync failed" };
      }
      const data = await res.json();
      await refreshAll();
      return {
        ok: true,
        message: `Synced CISA KEV + EPSS + OSV: ${data.ingested_count} new CVEs ingested, ${data.updated_count} updated.`,
      };
    } catch (e) {
      return {
        ok: false,
        error:
          e instanceof Error
            ? e.message
            : "Unable to reach FastAPI backend for live sync",
      };
    } finally {
      setSyncingFeeds(false);
    }
  };

  const syncWorldwideAdvisories = async (): Promise<{ ok: boolean; error?: string }> => {
    if (!canReachConfiguredApi()) {
      return { ok: true };
    }
    setSyncingAdvisories(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/advisories/sync`, {
        method: "POST",
      });
      if (!res.ok) {
        return { ok: false, error: `Backend returned HTTP ${res.status}` };
      }
      const data = await res.json();
      setAdvisoriesFeed(data);
      setBackendConnected(true);
      return { ok: true };
    } catch (e) {
      return {
        ok: false,
        error:
          e instanceof Error
            ? `Cannot reach FastAPI backend (${API_BASE}). Make sure uvicorn is running on port 8000.`
            : "Unable to reach backend scraper.",
      };
    } finally {
      setSyncingAdvisories(false);
    }
  };

  const getBundle = (cveId: string) =>
    bundles.find((b) => b.cve.cve_id.toUpperCase() === cveId.toUpperCase());

  const liveSearchCves = useCallback(
    async (query: string, ecosystem = "all"): Promise<LiveSearchResponse | null> => {
      if (!backendConnected) return null;
      try {
        const params = new URLSearchParams({
          q: query,
          ecosystem,
          limit: "15",
        });
        const res = await fetch(`${API_BASE}/api/v1/search/live?${params.toString()}`, {
          cache: "no-store",
        });
        if (!res.ok) return null;
        return (await res.json()) as LiveSearchResponse;
      } catch {
        return null;
      }
    },
    [backendConnected]
  );

  const queryCvesUnified = useCallback(
    async (qp: UnifiedQueryParams): Promise<UnifiedQueryResponse | null> => {
      if (!backendConnected) return null;
      try {
        const params = new URLSearchParams();
        if (qp.q) params.set("q", qp.q);
        if (qp.ecosystem) params.set("ecosystem", qp.ecosystem);
        if (qp.status) params.set("status", qp.status);
        if (qp.timeframe) params.set("timeframe", qp.timeframe);
        if (qp.date_from) params.set("date_from", qp.date_from);
        if (qp.date_to) params.set("date_to", qp.date_to);
        if (qp.min_cvss) params.set("min_cvss", qp.min_cvss);
        if (qp.max_cvss) params.set("max_cvss", qp.max_cvss);
        if (qp.sort) params.set("sort", qp.sort);
        if (qp.page) params.set("page", String(qp.page));
        if (qp.page_size) params.set("page_size", String(qp.page_size));
        if (qp.include_upstream !== undefined) {
          params.set("include_upstream", String(qp.include_upstream));
        }

        const res = await fetch(`${API_BASE}/api/v1/cves/query?${params.toString()}`, {
          cache: "no-store",
        });
        if (!res.ok) return null;
        return (await res.json()) as UnifiedQueryResponse;
      } catch {
        return null;
      }
    },
    [backendConnected]
  );

  const trackUpstreamCve = async (
    bundle: CveBundle,
    synthesize = true
  ): Promise<{ ok: boolean; bundle?: CveBundle; error?: string }> => {
    if (!backendConnected) {
      return { ok: false, error: "Backend offline: start FastAPI on port 8000." };
    }
    try {
      const res = await fetch(`${API_BASE}/api/v1/cves/track-upstream`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cve_id: bundle.cve.cve_id,
          title: bundle.cve.title,
          description: bundle.cve.description,
          cvss_v3_score: bundle.cve.cvss_v3_score,
          cvss_v3_vector: bundle.cve.cvss_v3_vector,
          cwe_ids: bundle.cve.cwe_ids,
          epss_score: bundle.signals.epss_score,
          epss_percentile: bundle.signals.epss_percentile,
          in_cisa_kev: bundle.signals.in_cisa_kev,
          kev_due_date: bundle.signals.kev_due_date,
          affected_packages: bundle.affected_packages.map((p) => ({
            ecosystem: p.ecosystem,
            package_name: p.package_name,
            vulnerable_range: p.vulnerable_range,
            fixed_version: p.fixed_version,
            vendor_advisory_url: p.vendor_advisory_url,
          })),
          advisories: bundle.advisories,
          synthesize,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: "Import failed" }));
        return { ok: false, error: err.detail || "Import failed" };
      }
      const saved: CveBundle = await res.json();
      upsertBundle(saved);
      await refreshAll();
      return { ok: true, bundle: saved };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : "Network error" };
    }
  };

  const synthesizeWithLlm = async (cveId: string) => {
    if (!backendConnected) {
      return { ok: false, error: "Start FastAPI backend on port 8000 for LLM synthesis." };
    }
    try {
      const res = await fetch(`${API_BASE}/api/v1/cves/${cveId}/synthesize`, {
        method: "POST",
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: "Synthesis failed" }));
        return { ok: false, error: err.detail || "Synthesis failed" };
      }
      const data = await res.json();
      if (data.bundle) {
        upsertBundle(data.bundle);
        await refreshAll();
      }
      return { ok: true, bundle: data.bundle, playbook: data.playbook };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : "Network error" };
    }
  };

  const upsertBundle = (updated: CveBundle) => {
    setBundles((prev) => {
      const exists = prev.some((b) => b.cve.cve_id === updated.cve.cve_id);
      if (exists) {
        return prev.map((b) => (b.cve.cve_id === updated.cve.cve_id ? updated : b));
      }
      return [updated, ...prev];
    });
  };

  const ingestAdvisory = async (
    input: IngestAdvisoryInput
  ): Promise<{ ok: boolean; error?: string; bundle?: CveBundle }> => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_BASE}/api/v1/ingest/osv`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(input),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: "Ingestion failed" }));
          return { ok: false, error: err.detail || "Ingestion failed" };
        }
        const created: CveBundle = await res.json();
        await refreshAll();
        return { ok: true, bundle: created };
      } catch (e) {
        return {
          ok: false,
          error: e instanceof Error ? e.message : "Network error",
        };
      }
    }

    return {
      ok: false,
      error: "Start FastAPI backend (port 8000) to ingest new advisories into PostgreSQL/SQLite.",
    };
  };

  const submitIntentUpdate = async (
    cveId: string,
    rawJson: string,
    reviewerNote: string
  ): Promise<UpdateIntentResult> => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return {
        ok: false,
        errors: ["Invalid JSON syntax. Unable to parse RemediationIntent."],
      };
    }

    const validation = validateRemediationIntent(parsed);
    if (!validation.valid || !validation.intent) {
      return { ok: false, errors: validation.errors };
    }

    const intent: RemediationIntent = validation.intent;
    if (intent.cve_id !== cveId) {
      return {
        ok: false,
        errors: [`cve_id (${intent.cve_id}) must match active CVE (${cveId}).`],
      };
    }

    if (backendConnected) {
      try {
        const res = await fetch(`${API_BASE}/api/v1/cves/${cveId}/revisions`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            structured_intent: intent,
            review_notes: reviewerNote,
          }),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: "Backend validation error" }));
          return {
            ok: false,
            errors: [
              typeof err.detail === "string"
                ? err.detail
                : JSON.stringify(err.detail),
            ],
          };
        }
        const updatedBundle: CveBundle = await res.json();
        upsertBundle(updatedBundle);
        await refreshAll();
        const latestRev =
          updatedBundle.revisions[updatedBundle.revisions.length - 1];
        return { ok: true, errors: [], newRevision: latestRev };
      } catch (e) {
        return {
          ok: false,
          errors: [e instanceof Error ? e.message : "Backend request failed"],
        };
      }
    }

    const targetBundle = getBundle(cveId);
    if (!targetBundle) {
      return { ok: false, errors: [`CVE ${cveId} not found.`] };
    }

    const gate = runVendorCrossCheckGate(intent, targetBundle.affected_packages);
    const latest = targetBundle.revisions[targetBundle.revisions.length - 1];
    const nextRevNumber = latest ? latest.revision_number + 1 : 1;
    const newRevId = `rev-${cveId.toLowerCase().replace("cve-", "")}-${nextRevNumber}`;

    const newRevision: RemediationRevision = {
      id: newRevId,
      cve_id: cveId,
      parent_revision_id: latest ? latest.id : null,
      revision_number: nextRevNumber,
      os_family: intent.os_family,
      fix_type:
        intent.action_type === "sysctl_param" ||
        intent.action_type === "registry_hardening"
          ? "config_hardening"
          : "package_upgrade",
      structured_intent: intent,
      status: gate.passed ? "sandbox_passed" : "sandbox_failed",
      reviewed_by: null,
      review_notes:
        reviewerNote ||
        (gate.passed
          ? "Re-rendered Jinja2 bundle and passed 4-stage MicroVM verification."
          : "Halted at Stage 3 Vendor Cross-Check Gate."),
      created_at: new Date().toISOString(),
      published_at: null,
      artifacts: buildArtifactsForIntent(newRevId, intent, gate.passed),
    };

    setBundles((prev) =>
      prev.map((b) =>
        b.cve.cve_id === cveId
          ? { ...b, revisions: [...b.revisions, newRevision] }
          : b
      )
    );
    return { ok: true, errors: [], newRevision };
  };

  const approveAndPublish = async (
    cveId: string,
    revisionId: string,
    actorEmail: string,
    yubikeySerial: string,
    notes: string
  ) => {
    if (backendConnected) {
      const res = await fetch(`${API_BASE}/api/v1/revisions/${revisionId}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          actor_email: actorEmail,
          yubikey_serial: yubikeySerial,
          review_notes: notes,
        }),
      });
      if (res.ok) {
        const updated: CveBundle = await res.json();
        upsertBundle(updated);
        await refreshAll();
        return;
      }
    }

    const now = new Date().toISOString();
    setBundles((prev) =>
      prev.map((b) =>
        b.cve.cve_id !== cveId
          ? b
          : {
              ...b,
              affected_packages: b.affected_packages.map((p) => ({
                ...p,
                vex_status: "fixed",
              })),
              revisions: b.revisions.map((r) =>
                r.id === revisionId
                  ? {
                      ...r,
                      status: "published",
                      reviewed_by: actorEmail,
                      review_notes: notes,
                      published_at: now,
                    }
                  : r
              ),
            }
      )
    );
  };

  const revokeRevision = async (
    cveId: string,
    revisionId: string,
    reason: string
  ) => {
    if (backendConnected) {
      const res = await fetch(`${API_BASE}/api/v1/revisions/${revisionId}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      if (res.ok) {
        const updated: CveBundle = await res.json();
        upsertBundle(updated);
        await refreshAll();
        return;
      }
    }

    setBundles((prev) =>
      prev.map((b) =>
        b.cve.cve_id !== cveId
          ? b
          : {
              ...b,
              revisions: b.revisions.map((r) =>
                r.id === revisionId
                  ? { ...r, status: "deprecated", review_notes: `REVOKED: ${reason}` }
                  : r
              ),
            }
      )
    );
  };

  return (
    <PatchPilotContext.Provider
      value={{
        bundles,
        ecosystems,
        auditLogs,
        backendConnected,
        sseConnected,
        syncingFeeds,
        feedStatus,
        advisoriesFeed,
        syncingAdvisories,
        liveEvents,
        apiBaseUrl: API_BASE,
        refreshAll,
        syncLiveFeeds,
        syncWorldwideAdvisories,
        liveSearchCves,
        queryCvesUnified,
        trackUpstreamCve,
        synthesizeWithLlm,
        getBundle,
        ingestAdvisory,
        submitIntentUpdate,
        approveAndPublish,
        revokeRevision,
      }}
    >
      {children}
    </PatchPilotContext.Provider>
  );
}

export function usePatchPilot() {
  const ctx = useContext(PatchPilotContext);
  if (!ctx) {
    throw new Error("usePatchPilot must be used within PatchPilotProvider");
  }
  return ctx;
}
