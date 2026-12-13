"use client";

import { Suspense, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  ExternalLink,
  Filter,
  Flame,
  KeyRound,
  Package,
  Plus,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { usePatchPilot } from "@/context/PatchPilotContext";
import { BauhausHero } from "@/components/BauhausHero";
import {
  PriorityScorePill,
  RevisionStatusBadge,
  VexStatusBadge,
} from "@/components/StatusBadges";
import { OsFamily } from "@/types/patchpilot";

type QuickFilter =
  | "all"
  | "kev"
  | "high_epss"
  | "unsolved"
  | "needs_review"
  | "failed"
  | "published";

type SortMode = "priority" | "cvss_desc" | "cve_desc" | "cve_asc" | "newest";
type TimeframeMode = "today" | "week" | "month" | "year" | "all" | "custom";

function parseCveNum(id: string): [number, number] {
  const m = /^CVE-(\d{4})-(\d+)$/i.exec(id.trim());
  return m ? [Number(m[1]), Number(m[2])] : [0, 0];
}

export default function HomePage() {
  return (
    <Suspense fallback={<div className="py-10 text-sm font-mono text-[#575752]">Loading PatchPilot CVE Intelligence...</div>}>
      <HomePageInner />
    </Suspense>
  );
}

function HomePageInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const initialUrlQuery = searchParams.get("q") ?? "";
  const {
    bundles,
    ecosystems,
    backendConnected,
    sseConnected,
    syncingFeeds,
    feedStatus,
    liveEvents,
    syncLiveFeeds,
    queryCvesUnified,
    trackUpstreamCve,
    ingestAdvisory,
  } = usePatchPilot();
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [query, setQuery] = useState(initialUrlQuery);

  useEffect(() => {
    if (initialUrlQuery) {
      setQuery(initialUrlQuery);
    }
  }, [initialUrlQuery]);
  const [quickFilter, setQuickFilter] = useState<QuickFilter>("all");
  const [ecosystemFilter, setEcosystemFilter] = useState("all");
  const [sortMode, setSortMode] = useState<SortMode>("priority");
  const [timeframe, setTimeframe] = useState<TimeframeMode>("month");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [cvssInput, setCvssInput] = useState("");
  const [cvssMatchMode, setCvssMatchMode] = useState<"gte" | "eq">("gte");
  const [page, setPage] = useState(1);
  const pageSize = 8;
  const [serverQueryData, setServerQueryData] = useState<{
    items: typeof bundles;
    total: number;
    totalPages: number;
    localMatched: number;
    upstreamMatched: number;
    globalNvdTotal: number;
    kevCatalogTotal: number;
  } | null>(null);
  const [searchingLive, setSearchingLive] = useState(false);
  const [trackingId, setTrackingId] = useState<string | null>(null);

  // Live Advisory Ingestion Modal State
  const [showIngest, setShowIngest] = useState(false);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [ingesting, setIngesting] = useState(false);
  const [formCveId, setFormCveId] = useState("CVE-2026-34110");
  const [formTitle, setFormTitle] = useState(
    "Microsoft WinHTTP TLS Certificate Parsing Heap Overflow"
  );
  const [formDesc, setFormDesc] = useState(
    "Remote heap overflow in Windows HTTP Services when parsing crafted TLS server responses."
  );
  const [formEcosystem, setFormEcosystem] = useState("Windows:11");
  const [formOsFamily, setFormOsFamily] = useState<OsFamily>("windows");
  const [formPkg, setFormPkg] = useState("Microsoft.Curl");
  const [formRange, setFormRange] = useState("< 8.11.1");
  const [formFixed, setFormFixed] = useState("8.11.1");
  const [formCvss, setFormCvss] = useState("8.6");
  const [formEpss, setFormEpss] = useState("0.74");
  const [formKev, setFormKev] = useState(true);

  const groupedEcosystems = useMemo(() => {
    return {
      linux: ecosystems.filter((e) => e.category === "linux"),
      windows: ecosystems.filter((e) => e.category === "windows"),
      macos: ecosystems.filter((e) => e.category === "macos"),
      package_registry: ecosystems.filter((e) => e.category === "package_registry"),
    };
  }, [ecosystems]);

  const metrics = useMemo(() => {
    const total = bundles.length;
    const kevCount = bundles.filter((b) => b.signals.in_cisa_kev).length;
    const awaitingReview = bundles.filter((b) => {
      const latest = b.revisions[b.revisions.length - 1];
      return latest?.status === "sandbox_passed" || latest?.status === "reviewed";
    }).length;
    const published = bundles.filter(
      (b) => b.revisions[b.revisions.length - 1]?.status === "published"
    ).length;
    const failed = bundles.filter(
      (b) => b.revisions[b.revisions.length - 1]?.status === "sandbox_failed"
    ).length;
    return { total, kevCount, awaitingReview, published, failed };
  }, [bundles]);

  const runUnifiedBackendQuery = async (
    targetPage = 1,
    overrides?: {
      q?: string;
      ecosystem?: string;
      status?: QuickFilter;
      timeframe?: TimeframeMode;
      dateFrom?: string;
      dateTo?: string;
      cvssInput?: string;
      cvssMatchMode?: "gte" | "eq";
      sortMode?: SortMode;
    }
  ) => {
    if (!backendConnected) return;
    setSearchingLive(true);
    const effQ = overrides?.q !== undefined ? overrides.q : query;
    const effEco = overrides?.ecosystem !== undefined ? overrides.ecosystem : ecosystemFilter;
    const effStatus = overrides?.status !== undefined ? overrides.status : quickFilter;
    const effTime = overrides?.timeframe !== undefined ? overrides.timeframe : timeframe;
    const effFrom = overrides?.dateFrom !== undefined ? overrides.dateFrom : dateFrom;
    const effTo = overrides?.dateTo !== undefined ? overrides.dateTo : dateTo;
    const effCvss = overrides?.cvssInput !== undefined ? overrides.cvssInput : cvssInput;
    const effCvssMode = overrides?.cvssMatchMode !== undefined ? overrides.cvssMatchMode : cvssMatchMode;
    const effSort = overrides?.sortMode !== undefined ? overrides.sortMode : sortMode;

    const parsedCvss = effCvss.trim() !== "" ? Number.parseFloat(effCvss) : NaN;
    const minCvssStr = !Number.isNaN(parsedCvss) ? parsedCvss.toFixed(1) : undefined;
    const maxCvssStr =
      !Number.isNaN(parsedCvss) && effCvssMode === "eq"
        ? parsedCvss.toFixed(1)
        : undefined;

    const res = await queryCvesUnified({
      q: effQ.trim(),
      ecosystem: effEco,
      status: effStatus,
      timeframe: effTime,
      date_from: effTime === "custom" ? effFrom : undefined,
      date_to: effTime === "custom" ? effTo : undefined,
      min_cvss: minCvssStr,
      max_cvss: maxCvssStr,
      sort: effSort,
      page: targetPage,
      page_size: pageSize,
      include_upstream: true,
    });
    setSearchingLive(false);
    if (res) {
      setPage(res.page);
      setServerQueryData({
        items: res.items,
        total: res.total,
        totalPages: res.total_pages,
        localMatched: res.local_matched,
        upstreamMatched: res.upstream_matched,
        globalNvdTotal: res.global_nvd_total ?? res.upstream_matched,
        kevCatalogTotal: res.kev_catalog_total ?? 0,
      });
    }
  };

  // Auto-query live backend when backend connects or URL ?q= arrives
  useEffect(() => {
    if (!backendConnected) {
      setServerQueryData(null);
      return;
    }
    runUnifiedBackendQuery(1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [backendConnected, initialUrlQuery]);

  const handleSearchFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runUnifiedBackendQuery(1);
  };

  const localFallbackFiltered = useMemo(() => {
    if (serverQueryData) return [];
    const q = query.trim().toLowerCase();
    const nowMs = Date.now();
    const parsedCvss = cvssInput.trim() !== "" ? Number.parseFloat(cvssInput) : NaN;

    let startMs: number | null = null;
    let endMs: number | null = null;
    if (timeframe === "custom") {
      if (dateFrom) startMs = Date.parse(`${dateFrom}T00:00:00Z`);
      if (dateTo) endMs = Date.parse(`${dateTo}T23:59:59Z`);
    } else if (timeframe === "today") {
      startMs = nowMs - 1 * 24 * 60 * 60 * 1000;
    } else if (timeframe === "week") {
      startMs = nowMs - 7 * 24 * 60 * 60 * 1000;
    } else if (timeframe === "month") {
      startMs = nowMs - 30 * 24 * 60 * 60 * 1000;
    } else if (timeframe === "year") {
      startMs = nowMs - 365 * 24 * 60 * 60 * 1000;
    }

    const list = bundles.filter((b) => {
      if ((startMs !== null || endMs !== null) && !q) {
        const pubMs = Date.parse(b.cve.published_at);
        if (!Number.isNaN(pubMs)) {
          if (startMs !== null && pubMs < startMs) return false;
          if (endMs !== null && pubMs > endMs) return false;
        }
      }
      if (!Number.isNaN(parsedCvss)) {
        const score = Number(b.cve.cvss_v3_score.toFixed(1));
        const target = Number(parsedCvss.toFixed(1));
        if (cvssMatchMode === "eq" ? score !== target : score < target) {
          return false;
        }
      }
      const latest = b.revisions[b.revisions.length - 1];
      if (quickFilter === "kev" && !b.signals.in_cisa_kev) return false;
      if (quickFilter === "high_epss" && b.signals.epss_score < 0.5) return false;
      if (quickFilter === "unsolved" && b.revisions.length > 0) return false;
      if (
        quickFilter === "needs_review" &&
        latest?.status !== "sandbox_passed" &&
        latest?.status !== "reviewed"
      ) {
        return false;
      }
      if (quickFilter === "failed" && latest?.status !== "sandbox_failed") {
        return false;
      }
      if (quickFilter === "published" && latest?.status !== "published") {
        return false;
      }
      if (
        ecosystemFilter !== "all" &&
        !b.affected_packages.some((p) => p.ecosystem === ecosystemFilter)
      ) {
        return false;
      }
      if (q) {
        const pkgText = b.affected_packages
          .map((p) => `${p.ecosystem} ${p.package_name}`)
          .join(" ")
          .toLowerCase();
        return (
          b.cve.cve_id.toLowerCase().includes(q) ||
          b.cve.title.toLowerCase().includes(q) ||
          b.cve.description.toLowerCase().includes(q) ||
          pkgText.includes(q)
        );
      }
      return true;
    });

    return list.sort((a, b) => {
      if (sortMode === "cvss_desc") {
        return b.cve.cvss_v3_score - a.cve.cvss_v3_score;
      }
      if (sortMode === "cve_desc" || sortMode === "cve_asc") {
        const [ay, an] = parseCveNum(a.cve.cve_id);
        const [by, bn] = parseCveNum(b.cve.cve_id);
        const cmp = ay !== by ? ay - by : an - bn;
        return sortMode === "cve_desc" ? -cmp : cmp;
      }
      if (sortMode === "newest") {
        return Date.parse(b.cve.published_at) - Date.parse(a.cve.published_at);
      }
      return b.signals.composite_priority_score - a.signals.composite_priority_score;
    });
  }, [
    serverQueryData,
    bundles,
    query,
    quickFilter,
    ecosystemFilter,
    sortMode,
    timeframe,
    dateFrom,
    dateTo,
    cvssInput,
    cvssMatchMode,
  ]);

  const totalCount = serverQueryData ? serverQueryData.total : localFallbackFiltered.length;
  const totalPages = serverQueryData
    ? serverQueryData.totalPages
    : Math.max(1, Math.ceil(localFallbackFiltered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedBundles = useMemo(() => {
    if (serverQueryData) return serverQueryData.items;
    const start = (safePage - 1) * pageSize;
    return localFallbackFiltered.slice(start, start + pageSize);
  }, [serverQueryData, localFallbackFiltered, safePage]);

  const handleSyncFeeds = async () => {
    setSyncNotice(null);
    const res = await syncLiveFeeds(25);
    setSyncNotice(res.ok ? res.message || "Synced live feeds." : res.error || "Sync failed.");
  };

  const handleIngestSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIngestError(null);
    setIngesting(true);
    const res = await ingestAdvisory({
      cve_id: formCveId.trim().toUpperCase(),
      title: formTitle.trim(),
      description: formDesc.trim(),
      cvss_v3_score: Number(formCvss) || 7.5,
      epss_score: Number(formEpss) || 0.5,
      in_cisa_kev: formKev,
      ecosystem: formEcosystem,
      package_name: formPkg.trim(),
      vulnerable_range: formRange.trim(),
      fixed_version: formFixed.trim(),
      os_family: formOsFamily,
      service_name: null,
    });
    setIngesting(false);
    if (!res.ok) {
      setIngestError(res.error || "Failed to ingest advisory");
      return;
    }
    setShowIngest(false);
  };

  return (
    <div className="space-y-8">
      <BauhausHero />

      {/* Live Threat Feed & SSE Stream Bar */}
      <section className="rounded-xl border border-[#d6d6d0] bg-white px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border font-semibold ${
              sseConnected
                ? "bg-[#22b565]/12 border-[#22b565]/40 text-[#0f6c39]"
                : "bg-[#f4b728]/20 border-[#f4b728]/50 text-[#8a5d03]"
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${sseConnected ? "animate-pulse" : ""}`} />
            {sseConnected
              ? "SSE LIVE"
              : backendConnected
                ? "API CONNECTED"
                : feedStatus?.last_sync_at
                  ? "6H AUTO-SYNC SNAPSHOT"
                  : "SSE STANDBY"}
          </span>

          <span className="text-[#575752]">
            Last KEV+EPSS+OSV Sync:{" "}
            <strong className="text-[#141413]">
              {feedStatus?.last_sync_at
                ? new Date(feedStatus.last_sync_at).toLocaleString()
                : "Pending"}
            </strong>
          </span>

          {liveEvents[0] && (
            <span className="text-[#575752] hidden sm:inline">
              • Latest Event:{" "}
              <code className="text-[#141413] font-semibold">
                {liveEvents[0].type}
              </code>
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {syncNotice && (
            <span className="text-xs font-mono text-[#1d4ed8]">{syncNotice}</span>
          )}
          <button
            onClick={handleSyncFeeds}
            disabled={syncingFeeds}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 bg-[#141413] hover:bg-[#3b82f6] text-white text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncingFeeds ? "animate-spin" : ""}`} />
            {syncingFeeds ? "Syncing KEV + NVD + OSV..." : "Sync Live Feeds"}
          </button>
        </div>
      </section>

      {!backendConnected && bundles.length <= 4 && (
        <div className="rounded-xl border border-[#f26430] bg-[#f26430]/10 px-4 py-3 text-xs font-mono text-[#b9380c]">
          Live API is not connected — displaying built-in baseline CVEs. Configure{" "}
          <code>NEXT_PUBLIC_API_URL</code> or run the FastAPI backend for live NVD/KEV streaming.
        </div>
      )}

      {/* Live Pipeline Telemetry Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="rounded-xl border border-[#d6d6d0] bg-white p-4">
          <div className="text-[11px] font-mono text-[#575752] uppercase">
            {serverQueryData?.globalNvdTotal
              ? `Global NVD (${timeframe})`
              : "Synced Local CVEs"}
          </div>
          <div
            className="text-3xl font-bold text-[#141413] mt-1"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {serverQueryData?.globalNvdTotal
              ? serverQueryData.globalNvdTotal.toLocaleString()
              : metrics.total}
          </div>
          <div className="text-[11px] font-mono text-[#787870] mt-0.5">
            {metrics.total} in Local DB • Linux/Win/Mac
          </div>
        </div>

        <div className="rounded-xl border border-[#f26430]/35 bg-[#f26430]/5 p-4">
          <div className="text-[11px] font-mono text-[#b9380c] uppercase flex items-center gap-1">
            <Flame className="w-3.5 h-3.5" /> CISA KEV Active
          </div>
          <div
            className="text-3xl font-bold text-[#141413] mt-1"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {serverQueryData?.kevCatalogTotal
              ? serverQueryData.kevCatalogTotal.toLocaleString()
              : metrics.kevCount}
          </div>
          <div className="text-[11px] font-mono text-[#b9380c]/80 mt-0.5">
            {metrics.kevCount} synced locally
          </div>
        </div>

        <div className="rounded-xl border border-[#3b82f6]/35 bg-[#3b82f6]/5 p-4">
          <div className="text-[11px] font-mono text-[#1d4ed8] uppercase flex items-center gap-1">
            <Cpu className="w-3.5 h-3.5" /> Awaiting Sign-Off
          </div>
          <div
            className="text-3xl font-bold text-[#141413] mt-1"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {metrics.awaitingReview}
          </div>
          <div className="text-[11px] font-mono text-[#1d4ed8]/80 mt-0.5">
            4-Stage Sandbox Passed
          </div>
        </div>

        <div className="rounded-xl border border-[#f4b728]/50 bg-[#f4b728]/10 p-4">
          <div className="text-[11px] font-mono text-[#8a5d03] uppercase flex items-center gap-1">
            <AlertTriangle className="w-3.5 h-3.5" /> Gate Halted
          </div>
          <div
            className="text-3xl font-bold text-[#141413] mt-1"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {metrics.failed}
          </div>
          <div className="text-[11px] font-mono text-[#8a5d03]/80 mt-0.5">
            Manual Triage Required
          </div>
        </div>

        <div className="rounded-xl border border-[#22b565]/40 bg-[#22b565]/8 p-4 col-span-2 lg:col-span-1">
          <div className="text-[11px] font-mono text-[#0f6c39] uppercase flex items-center gap-1">
            <KeyRound className="w-3.5 h-3.5" /> Signed Bundles
          </div>
          <div
            className="text-3xl font-bold text-[#141413] mt-1"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {metrics.published}
          </div>
          <div className="text-[11px] font-mono text-[#0f6c39]/80 mt-0.5">
            Ed25519 + SHA-256
          </div>
        </div>
      </section>

      {/* Search & Backend-Driven Ecosystem Filter Toolbar */}
      <form
        id="cve-search"
        onSubmit={handleSearchFormSubmit}
        className="rounded-xl border border-[#18181b] bg-white p-4 space-y-3"
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
          <div className="relative flex-1 min-w-[260px] flex items-center gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-[#575752] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search CVE-ID, package, or press Enter with filters..."
                className="w-full pl-9 pr-4 py-2 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-sm text-[#141413] placeholder:text-[#787870] focus:outline-none focus:border-[#141413]"
              />
            </div>

            <button
              type="submit"
              disabled={searchingLive}
              className="px-4 py-2 rounded-lg bg-[#141413] hover:bg-[#3b82f6] text-white text-xs font-mono font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
            >
              {searchingLive ? "Searching..." : "Search ↵"}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Backend-driven Ecosystem Dropdown */}
            <select
              value={ecosystemFilter}
              onChange={(e) => setEcosystemFilter(e.target.value)}
              aria-label="Filter by package ecosystem"
              className="px-3 py-2 rounded-lg text-xs font-mono bg-[#f5f5f2] text-[#141413] border border-[#18181b] focus:outline-none"
            >
              <option value="all">
                All Ecosystems ({bundles.length} tracked)
              </option>
              <optgroup label="Linux Distributions">
                {groupedEcosystems.linux.map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.label} ({e.cve_count})
                  </option>
                ))}
              </optgroup>
              <optgroup label="Windows (MSRC / winget)">
                {groupedEcosystems.windows.map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.label} ({e.cve_count})
                  </option>
                ))}
              </optgroup>
              <optgroup label="macOS / Homebrew">
                {groupedEcosystems.macos.map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.label} ({e.cve_count})
                  </option>
                ))}
              </optgroup>
              <optgroup label="Package Registries">
                {groupedEcosystems.package_registry.map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.label} ({e.cve_count})
                  </option>
                ))}
              </optgroup>
            </select>

            <button
              type="button"
              onClick={() => setShowIngest(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 bg-[#141413] hover:bg-[#f26430] text-[#fafaf7] text-xs font-semibold transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Ingest Advisory
            </button>
          </div>
        </div>

        {/* Staged Filter Chips inside Query Bar with × remove buttons */}
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
          <span className="text-[#575752]">Active Query Criteria:</span>

          {query.trim() !== "" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#ecece7] text-[#141413] border border-[#d6d6d0]">
              q:&ldquo;{query.trim()}&rdquo;
              <button
                type="button"
                aria-label="Remove search text"
                onClick={() => {
                  setQuery("");
                  runUnifiedBackendQuery(1, { q: "" });
                }}
                className="ml-0.5 hover:text-[#f26430] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {timeframe !== "all" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#3b82f6]/12 text-[#1d4ed8] border border-[#3b82f6]/35">
              time:{timeframe === "custom" ? `${dateFrom || "*"}..${dateTo || "*"}` : timeframe}
              <button
                type="button"
                aria-label="Remove timeframe filter"
                onClick={() => {
                  setTimeframe("all");
                  setDateFrom("");
                  setDateTo("");
                  runUnifiedBackendQuery(1, { timeframe: "all", dateFrom: "", dateTo: "" });
                }}
                className="ml-0.5 hover:text-[#f26430] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {cvssInput.trim() !== "" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#f26430]/12 text-[#b9380c] border border-[#f26430]/35">
              cvss:{cvssMatchMode === "eq" ? "=" : ">="}{cvssInput}
              <button
                type="button"
                aria-label="Remove CVSS filter"
                onClick={() => {
                  setCvssInput("");
                  runUnifiedBackendQuery(1, { cvssInput: "" });
                }}
                className="ml-0.5 hover:text-[#141413] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {ecosystemFilter !== "all" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#ecece7] text-[#141413] border border-[#d6d6d0]">
              eco:{ecosystemFilter}
              <button
                type="button"
                aria-label="Remove ecosystem filter"
                onClick={() => {
                  setEcosystemFilter("all");
                  runUnifiedBackendQuery(1, { ecosystem: "all" });
                }}
                className="ml-0.5 hover:text-[#f26430] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {quickFilter !== "all" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#ecece7] text-[#141413] border border-[#d6d6d0]">
              signal:{quickFilter}
              <button
                type="button"
                aria-label="Remove signal filter"
                onClick={() => {
                  setQuickFilter("all");
                  runUnifiedBackendQuery(1, { status: "all" });
                }}
                className="ml-0.5 hover:text-[#f26430] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {sortMode !== "priority" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#f4b728]/20 text-[#8a5d03] border border-[#f4b728]/45">
              sort:{sortMode}
              <button
                type="button"
                aria-label="Reset sort order"
                onClick={() => {
                  setSortMode("priority");
                  runUnifiedBackendQuery(1, { sortMode: "priority" });
                }}
                className="ml-0.5 hover:text-[#141413] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {(query.trim() !== "" ||
            timeframe !== "all" ||
            cvssInput.trim() !== "" ||
            ecosystemFilter !== "all" ||
            quickFilter !== "all" ||
            sortMode !== "priority") && (
            <button
              type="button"
              onClick={() => {
                setQuery("");
                setTimeframe("all");
                setDateFrom("");
                setDateTo("");
                setCvssInput("");
                setEcosystemFilter("all");
                setQuickFilter("all");
                setSortMode("priority");
                runUnifiedBackendQuery(1, {
                  q: "",
                  timeframe: "all",
                  dateFrom: "",
                  dateTo: "",
                  cvssInput: "",
                  ecosystem: "all",
                  status: "all",
                  sortMode: "priority",
                });
              }}
              className="px-2 py-0.5 rounded text-[#b9380c] hover:underline cursor-pointer"
            >
              Clear all ×
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="inline-flex items-center gap-1 text-xs font-mono text-[#575752] mr-1">
              <Filter className="w-3.5 h-3.5" />
              <span>Signal:</span>
            </div>
            {(
              [
                ["all", "All"],
                ["unsolved", "Unsolved"],
                ["kev", "CISA KEV"],
                ["high_epss", "EPSS ≥ 0.50"],
                ["needs_review", "Awaiting Sign-Off"],
                ["failed", "Gate Halted"],
                ["published", "Published"],
              ] as const
            ).map(([id, label]) => (
              <button
                type="button"
                key={id}
                onClick={() => setQuickFilter(id)}
                className={`px-3 py-1 rounded-full text-xs font-medium border transition-colors cursor-pointer ${
                  quickFilter === id
                    ? "bg-[#141413] text-[#fafaf7] border-[#141413]"
                    : "bg-[#f5f5f2] text-[#575752] border-[#d6d6d0] hover:text-[#141413]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Explicit CVSS Decimal Score Filter */}
            <div className="inline-flex items-center rounded-md border border-[#d6d6d0] bg-[#f5f5f2] overflow-hidden text-xs font-mono">
              <span className="px-2 py-1 text-[#575752] border-r border-[#d6d6d0]">
                CVSS
              </span>
              <button
                type="button"
                onClick={() => setCvssMatchMode((m) => (m === "gte" ? "eq" : "gte"))}
                title="Toggle >= or exact = CVSS match"
                className="px-2 py-1 font-bold text-[#141413] hover:bg-[#ecece7] border-r border-[#d6d6d0] cursor-pointer"
              >
                {cvssMatchMode === "gte" ? "≥" : "="}
              </button>
              <input
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={cvssInput}
                onChange={(e) => setCvssInput(e.target.value)}
                placeholder="9.8"
                aria-label="Filter by CVSS score"
                className="w-16 px-2 py-1 bg-white text-[#141413] placeholder:text-[#9a9a92] focus:outline-none"
              />
            </div>

            {/* Today / Week / Month / Year / All Time / Custom Calendar */}
            <select
              value={timeframe}
              onChange={(e) => setTimeframe(e.target.value as TimeframeMode)}
              aria-label="Filter by timeframe"
              className="px-2.5 py-1 rounded-md text-xs font-mono bg-[#f5f5f2] text-[#141413] border border-[#d6d6d0]"
            >
              <option value="today">Time: Today</option>
              <option value="week">Time: This Week</option>
              <option value="month">Time: This Month</option>
              <option value="year">Time: This Year</option>
              <option value="all">Time: All Time</option>
              <option value="custom">Time: Calendar Range...</option>
            </select>

            {timeframe === "custom" && (
              <div className="inline-flex flex-wrap items-center gap-1.5 text-xs font-mono">
                <input
                  type="date"
                  value={dateFrom}
                  onChange={(e) => setDateFrom(e.target.value)}
                  aria-label="From date"
                  className="px-2 py-1 rounded-md bg-white border border-[#d6d6d0] text-[#141413]"
                />
                <span className="text-[#575752]">to</span>
                <input
                  type="date"
                  value={dateTo}
                  onChange={(e) => setDateTo(e.target.value)}
                  aria-label="To date"
                  className="px-2 py-1 rounded-md bg-white border border-[#d6d6d0] text-[#141413]"
                />
              </div>
            )}

            <select
              value={sortMode}
              onChange={(e) => setSortMode(e.target.value as SortMode)}
              aria-label="Sort CVEs"
              className="px-2.5 py-1 rounded-md text-xs font-mono bg-[#f5f5f2] text-[#141413] border border-[#d6d6d0]"
            >
              <option value="priority">Sort: Highest Risk Score</option>
              <option value="cvss_desc">Sort: Criticality (CVSS)</option>
              <option value="cve_desc">Sort: CVE Number (Newest)</option>
              <option value="cve_asc">Sort: CVE Number (Oldest)</option>
              <option value="newest">Sort: Published Date</option>
            </select>
          </div>
        </div>

        {(searchingLive || serverQueryData) && (
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-mono text-[#575752] border-t border-[#e4e4de]">
            {searchingLive ? (
              <span className="text-[#1d4ed8]">
                Querying Local DB + Live Upstream (NVD 2.0 + OSV.dev + CISA KEV + FIRST EPSS)...
              </span>
            ) : serverQueryData ? (
              <span>
                Query Results: <strong className="text-[#141413]">{serverQueryData.localMatched}</strong> in local DB +{" "}
                <strong className="text-[#f26430]">
                  {serverQueryData.globalNvdTotal.toLocaleString()}
                </strong>{" "}
                total global NVD matches ({serverQueryData.upstreamMatched} fetched on this page slice)
              </span>
            ) : null}
          </div>
        )}
      </form>

      {/* CVE Queue */}
      <section className="space-y-4">
        {pagedBundles.length === 0 ? (
          <div className="rounded-xl border border-[#d6d6d0] bg-white p-10 text-center text-[#575752]">
            No CVEs matched your filter criteria. Try selecting &ldquo;Time: All Time&rdquo;, adjusting the CVSS threshold, or clicking &ldquo;Sync Live Feeds&rdquo;.
          </div>
        ) : (
          pagedBundles.map((bundle) => {
            const latestRev = bundle.revisions[bundle.revisions.length - 1];
            const firstArtifact = latestRev?.artifacts[0];
            const codes = firstArtifact?.sandbox_exit_codes;

            return (
              <article
                key={bundle.cve.cve_id}
                className="rounded-xl border border-[#d6d6d0] hover:border-[#141413] bg-white transition-colors p-5 sm:p-6 space-y-4"
              >
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        href={`/review/${bundle.cve.cve_id}`}
                        className="text-lg font-mono font-bold text-[#141413] underline decoration-[#f26430] decoration-2 underline-offset-4 hover:text-[#f26430]"
                      >
                        {bundle.cve.cve_id}
                      </Link>
                      <PriorityScorePill score={bundle.signals.composite_priority_score} />
                      {bundle.signals.in_cisa_kev && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#f26430]/12 text-[#b9380c] border border-[#f26430]/35 text-[11px] font-mono font-semibold">
                          <ShieldAlert className="w-3 h-3" />
                          CISA KEV (Due {bundle.signals.kev_due_date ?? "Immediate"})
                        </span>
                      )}
                      {bundle.signals.has_public_poc && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#f4b728]/20 text-[#8a5d03] border border-[#f4b728]/45 text-[11px] font-mono">
                          PoC Refs ({bundle.signals.poc_references.length})
                        </span>
                      )}
                      {latestRev ? (
                        <RevisionStatusBadge status={latestRev.status} />
                      ) : (
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold border bg-[#ecece7] text-[#575752] border-[#18181b]/30">
                          {bundle.in_local_db === false
                            ? "UPSTREAM LIVE • UNSOLVED"
                            : "UNSOLVED • NO FIX YET"}
                        </span>
                      )}
                    </div>

                    <h2
                      className="text-lg font-semibold text-[#141413]"
                      style={{ fontFamily: "var(--font-display)" }}
                    >
                      {bundle.cve.title}
                    </h2>
                    <p className="text-sm text-[#575752] leading-relaxed max-w-4xl">
                      {bundle.cve.description}
                    </p>
                  </div>

                  <div className="flex flex-row lg:flex-col items-center lg:items-end justify-between gap-3 shrink-0">
                    <div className="flex items-center gap-2 text-xs font-mono">
                      <div className="px-2.5 py-1.5 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-center">
                        <div className="text-[10px] text-[#787870]">CVSS</div>
                        <div className="text-sm font-bold text-[#141413]">
                          {bundle.cve.cvss_v3_score.toFixed(1)}
                        </div>
                      </div>
                      <div className="px-2.5 py-1.5 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-center">
                        <div className="text-[10px] text-[#787870]">EPSS</div>
                        <div className="text-sm font-bold text-[#3b82f6]">
                          {(bundle.signals.epss_score * 100).toFixed(1)}%
                        </div>
                      </div>
                      <div className="px-2.5 py-1.5 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-center hidden sm:block">
                        <div className="text-[10px] text-[#787870]">REV</div>
                        <div className="text-sm font-bold text-[#141413]">
                          v{latestRev?.revision_number ?? 1}
                        </div>
                      </div>
                    </div>

                    {bundle.in_local_db === false ? (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          disabled={trackingId === bundle.cve.cve_id}
                          onClick={async () => {
                            setTrackingId(bundle.cve.cve_id);
                            await trackUpstreamCve(bundle, false);
                            setTrackingId(null);
                          }}
                          className="px-3 py-2 border border-[#141413] text-[#141413] hover:bg-[#ecece7] text-xs font-semibold cursor-pointer disabled:opacity-50"
                        >
                          Track Unsolved
                        </button>
                        <button
                          disabled={trackingId === bundle.cve.cve_id}
                          onClick={async () => {
                            setTrackingId(bundle.cve.cve_id);
                            const res = await trackUpstreamCve(bundle, true);
                            setTrackingId(null);
                            if (res.ok) {
                              router.push(`/review/${bundle.cve.cve_id}`);
                            }
                          }}
                          className="inline-flex items-center gap-1.5 px-3.5 py-2 bg-[#141413] hover:bg-[#f26430] text-[#fafaf7] text-xs font-semibold transition-colors cursor-pointer disabled:opacity-50"
                        >
                          {trackingId === bundle.cve.cve_id
                            ? "Synthesizing..."
                            : "Synthesize Fix"}
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ) : (
                      <Link
                        href={`/review/${bundle.cve.cve_id}`}
                        className="inline-flex items-center gap-1.5 px-4 py-2.5 bg-[#141413] hover:bg-[#f26430] text-[#fafaf7] text-xs font-semibold transition-colors"
                      >
                        {latestRev ? "4-Pane Review & Sign" : "Create Remediation"}
                        <ArrowRight className="w-3.5 h-3.5" />
                      </Link>
                    )}
                  </div>
                </div>

                {/* Package-First Affected Software Table */}
                <div className="rounded-lg border border-[#d6d6d0] bg-[#fafaf7] overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#d6d6d0] text-[#575752] font-mono bg-[#f0f0eb]">
                        <th className="py-2 px-3 font-medium">Ecosystem</th>
                        <th className="py-2 px-3 font-medium">Package</th>
                        <th className="py-2 px-3 font-medium">Vulnerable Range</th>
                        <th className="py-2 px-3 font-medium">Fixed Version</th>
                        <th className="py-2 px-3 font-medium">VEX Status</th>
                        <th className="py-2 px-3 font-medium">Vendor Tracker</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#e4e4de] font-mono">
                      {bundle.affected_packages.map((pkg) => (
                        <tr key={pkg.id} className="text-[#141413]">
                          <td className="py-2 px-3 text-[#1d4ed8] font-medium">
                            {pkg.ecosystem}
                          </td>
                          <td className="py-2 px-3 flex items-center gap-1.5 font-semibold">
                            <Package className="w-3.5 h-3.5 text-[#575752]" />
                            {pkg.package_name}
                          </td>
                          <td className="py-2 px-3 text-[#b9380c]">
                            {pkg.vulnerable_range}
                          </td>
                          <td className="py-2 px-3 text-[#0f6c39] font-semibold">
                            {pkg.fixed_version ?? "Pending upstream"}
                          </td>
                          <td className="py-2 px-3">
                            <VexStatusBadge status={pkg.vex_status} />
                          </td>
                          <td className="py-2 px-3">
                            <a
                              href={pkg.vendor_advisory_url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-[#575752] hover:text-[#141413] underline"
                            >
                              Advisory <ExternalLink className="w-3 h-3" />
                            </a>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Sandbox Summary */}
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#575752] pt-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span>4-Stage Sandbox:</span>
                    {codes && (
                      <>
                        <span className="px-2 py-0.5 rounded bg-[#f5f5f2] border border-[#d6d6d0]">
                          1.Pre={codes.detect_before}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-[#f5f5f2] border border-[#d6d6d0]">
                          2.Fix={codes.fix}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-[#f5f5f2] border border-[#d6d6d0]">
                          3.Post={codes.detect_after}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-[#f5f5f2] border border-[#d6d6d0]">
                          4.Idemp={codes.idempotent}
                        </span>
                      </>
                    )}
                  </div>
                  {latestRev?.status === "published" && firstArtifact ? (
                    <span className="inline-flex items-center gap-1.5 text-[#0f6c39] font-semibold">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      SHA-256 {firstArtifact.sha256_checksum.slice(0, 14)}... (Ed25519 Signed)
                    </span>
                  ) : (
                    <span>
                      Intent: {latestRev?.structured_intent.action_type} ({latestRev?.os_family} /{" "}
                      {firstArtifact?.language})
                    </span>
                  )}
                </div>
              </article>
            );
          })
        )}

        {/* Pagination Controls */}
        {totalCount > 0 && (
          <div className="rounded-xl border border-[#d6d6d0] bg-white px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
            <span className="text-[#575752]">
              Showing{" "}
              <strong className="text-[#141413]">
                {(safePage - 1) * pageSize + 1}–
                {Math.min(safePage * pageSize, totalCount)}
              </strong>{" "}
              of <strong className="text-[#141413]">{totalCount}</strong> CVEs (Page{" "}
              {safePage} of {totalPages})
            </span>

            <div className="flex items-center gap-1.5">
              <button
                disabled={safePage <= 1 || searchingLive}
                onClick={() => {
                  const next = Math.max(1, safePage - 1);
                  setPage(next);
                  if (backendConnected) runUnifiedBackendQuery(next);
                }}
                className="px-3 py-1.5 rounded border border-[#d6d6d0] bg-[#f5f5f2] text-[#141413] disabled:opacity-40 cursor-pointer"
              >
                ← Prev
              </button>
              {Array.from({ length: totalPages }, (_, i) => i + 1)
                .slice(Math.max(0, safePage - 3), Math.min(totalPages, safePage + 2))
                .map((pNum) => (
                  <button
                    key={pNum}
                    disabled={searchingLive}
                    onClick={() => {
                      setPage(pNum);
                      if (backendConnected) runUnifiedBackendQuery(pNum);
                    }}
                    className={`px-3 py-1.5 rounded border cursor-pointer ${
                      pNum === safePage
                        ? "bg-[#141413] text-white border-[#141413] font-bold"
                        : "bg-[#f5f5f2] text-[#141413] border-[#d6d6d0]"
                    }`}
                  >
                    {pNum}
                  </button>
                ))}
              <button
                disabled={safePage >= totalPages || searchingLive}
                onClick={() => {
                  const next = Math.min(totalPages, safePage + 1);
                  setPage(next);
                  if (backendConnected) runUnifiedBackendQuery(next);
                }}
                className="px-3 py-1.5 rounded border border-[#d6d6d0] bg-[#f5f5f2] text-[#141413] disabled:opacity-40 cursor-pointer"
              >
                Next →
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Live Advisory Ingestion Modal */}
      {showIngest && (
        <div className="fixed inset-0 z-50 bg-black/55 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleIngestSubmit}
            className="w-full max-w-lg rounded-xl border border-[#18181b] bg-[#fafaf7] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <div>
                <h3
                  className="text-lg font-bold text-[#141413]"
                  style={{ fontFamily: "var(--font-display)" }}
                >
                  Ingest OSV / Vendor Advisory
                </h3>
                <p className="text-xs text-[#575752]">
                  {backendConnected
                    ? "Normalizes package metadata, synthesizes Jinja2 intent & runs 4-stage verification in backend DB."
                    : "Snapshot mode: changes apply in your browser session until a FastAPI backend is connected."}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowIngest(false)}
                className="p-1.5 rounded-full hover:bg-[#ecece7] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block font-mono text-[#575752] mb-1">CVE ID</label>
                <input
                  required
                  value={formCveId}
                  onChange={(e) => setFormCveId(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                />
              </div>
              <div>
                <label className="block font-mono text-[#575752] mb-1">Ecosystem</label>
                <select
                  value={formEcosystem}
                  onChange={(e) => {
                    const ecoId = e.target.value;
                    setFormEcosystem(ecoId);
                    const match = ecosystems.find((x) => x.id === ecoId);
                    if (match?.os_family) setFormOsFamily(match.os_family);
                  }}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                >
                  {ecosystems.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.id} ({e.package_manager})
                    </option>
                  ))}
                </select>
              </div>

              <div className="sm:col-span-2">
                <label className="block font-mono text-[#575752] mb-1">Title</label>
                <input
                  required
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0]"
                />
              </div>

              <div className="sm:col-span-2">
                <label className="block font-mono text-[#575752] mb-1">Description</label>
                <textarea
                  required
                  rows={2}
                  value={formDesc}
                  onChange={(e) => setFormDesc(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0]"
                />
              </div>

              <div>
                <label className="block font-mono text-[#575752] mb-1">Package Name</label>
                <input
                  required
                  value={formPkg}
                  onChange={(e) => setFormPkg(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                />
              </div>
              <div>
                <label className="block font-mono text-[#575752] mb-1">Fixed Version</label>
                <input
                  required
                  value={formFixed}
                  onChange={(e) => setFormFixed(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                />
              </div>

              <div>
                <label className="block font-mono text-[#575752] mb-1">OS Family</label>
                <select
                  value={formOsFamily}
                  onChange={(e) => setFormOsFamily(e.target.value as OsFamily)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                >
                  <option value="ubuntu">ubuntu (bash)</option>
                  <option value="debian">debian (bash)</option>
                  <option value="rhel">rhel (bash)</option>
                  <option value="alpine">alpine (sh)</option>
                  <option value="windows">windows (powershell)</option>
                  <option value="macos">macos (bash/brew)</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-mono text-[#575752] mb-1">CVSS</label>
                  <input
                    value={formCvss}
                    onChange={(e) => setFormCvss(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                  />
                </div>
                <div>
                  <label className="block font-mono text-[#575752] mb-1">EPSS</label>
                  <input
                    value={formEpss}
                    onChange={(e) => setFormEpss(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono"
                  />
                </div>
              </div>
            </div>

            <label className="inline-flex items-center gap-2 text-xs font-mono text-[#141413]">
              <input
                type="checkbox"
                checked={formKev}
                onChange={(e) => setFormKev(e.target.checked)}
              />
              In CISA KEV Catalog
            </label>

            {ingestError && (
              <div className="rounded-lg border border-[#f26430] bg-[#f26430]/10 p-2.5 text-xs font-mono text-[#b9380c]">
                {ingestError}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowIngest(false)}
                className="px-4 py-2 rounded-lg bg-[#ecece7] text-xs font-medium cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={ingesting}
                className="px-4 py-2 bg-[#141413] hover:bg-[#22b565] hover:text-[#141413] text-white text-xs font-semibold cursor-pointer transition-colors"
              >
                {ingesting ? "Ingesting & Synthesizing..." : "Ingest & Synthesize"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
