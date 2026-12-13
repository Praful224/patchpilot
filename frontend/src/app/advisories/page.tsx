"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Clock,
  ExternalLink,
  Flame,
  Newspaper,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { usePatchPilot } from "@/context/PatchPilotContext";
import { CveBundle } from "@/types/patchpilot";

type TierFilter = "all" | "PATCH IMMEDIATELY" | "HIGH PRIORITY" | "with_cve" | "multi_source";

export default function AdvisoriesPage() {
  const router = useRouter();
  const {
    advisoriesFeed,
    syncingAdvisories,
    syncWorldwideAdvisories,
    liveSearchCves,
    trackUpstreamCve,
    bundles,
    apiBaseUrl,
  } = usePatchPilot();

  const [query, setQuery] = useState("");
  const [tierFilter, setTierFilter] = useState<TierFilter>("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [solvingCve, setSolvingCve] = useState<string | null>(null);
  const [relatedByAdv, setRelatedByAdv] = useState<Record<string, CveBundle[]>>({});
  const [loadingRelatedId, setLoadingRelatedId] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const handleRefreshAdvisories = async () => {
    setSyncError(null);
    const res = await syncWorldwideAdvisories();
    if (!res.ok) {
      setSyncError(res.error || "Failed to refresh worldwide feeds.");
    }
  };

  const items = advisoriesFeed?.items ?? [];
  const sourceEntries = useMemo(() => {
    const raw = advisoriesFeed?.sources ?? {};
    return Object.entries(raw).map(([id, meta]) => ({ id, ...meta }));
  }, [advisoriesFeed?.sources]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (tierFilter === "PATCH IMMEDIATELY" && item.urgency_tier !== "PATCH IMMEDIATELY") {
        return false;
      }
      if (
        tierFilter === "HIGH PRIORITY" &&
        item.urgency_tier !== "PATCH IMMEDIATELY" &&
        item.urgency_tier !== "HIGH PRIORITY"
      ) {
        return false;
      }
      if (tierFilter === "with_cve" && item.cve_ids.length === 0) {
        return false;
      }
      if (tierFilter === "multi_source" && (item.corroboration_count ?? 1) < 2) {
        return false;
      }
      if (sourceFilter !== "all") {
        const ids = item.source_ids ?? [item.source_id];
        if (!ids.includes(sourceFilter)) return false;
      }
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.cve_ids.some((c) => c.toLowerCase().includes(q)) ||
        item.source_name.toLowerCase().includes(q) ||
        (item.corroborated_links ?? []).some((l) =>
          l.source_name.toLowerCase().includes(q)
        )
      );
    });
  }, [items, query, tierFilter, sourceFilter]);

  const handleOpenOrSynthesizeCve = async (cveId: string) => {
    const localMatch = bundles.find(
      (b) => b.cve.cve_id.toUpperCase() === cveId.toUpperCase()
    );
    if (localMatch) {
      router.push(`/review/${cveId}`);
      return;
    }

    setSolvingCve(cveId);
    const searchRes = await liveSearchCves(cveId, "all");
    const hit = searchRes?.results.find(
      (r) => r.cve.cve_id.toUpperCase() === cveId.toUpperCase()
    );
    if (hit) {
      const tracked = await trackUpstreamCve(hit, true);
      setSolvingCve(null);
      if (tracked.ok) {
        router.push(`/review/${cveId}`);
        return;
      }
    }
    setSolvingCve(null);
    router.push(`/?q=${encodeURIComponent(cveId)}#cve-search`);
  };

  const handleLoadRelatedCves = async (advId: string, fallbackQuery: string) => {
    setLoadingRelatedId(advId);
    try {
      const res = await fetch(`${apiBaseUrl}/api/v1/advisories/${advId}/related-cves`, {
        cache: "no-store",
      });
      if (res.ok) {
        const data = await res.json();
        setRelatedByAdv((prev) => ({ ...prev, [advId]: data.results || [] }));
      } else {
        const live = await liveSearchCves(fallbackQuery, "all");
        setRelatedByAdv((prev) => ({ ...prev, [advId]: live?.results || [] }));
      }
    } catch {
      const live = await liveSearchCves(fallbackQuery, "all");
      setRelatedByAdv((prev) => ({ ...prev, [advId]: live?.results || [] }));
    } finally {
      setLoadingRelatedId(null);
    }
  };

  const tierStyle = (tier: string) => {
    if (tier === "PATCH IMMEDIATELY") {
      return "bg-[#f26430] text-white border-[#f26430]";
    }
    if (tier === "HIGH PRIORITY") {
      return "bg-[#f4b728] text-[#141413] border-[#e0a419]";
    }
    if (tier === "ELEVATED") {
      return "bg-[#3b82f6]/15 text-[#1d4ed8] border-[#3b82f6]/40";
    }
    return "bg-[#ecece7] text-[#575752] border-[#d6d6d0]";
  };

  return (
    <div className="space-y-6">
      {/* Editorial Newsroom Header */}
      <section className="border-b border-[#d6d6d0] pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-2 max-w-3xl">
          <div className="inline-flex items-center gap-2 text-xs font-mono text-[#f26430] font-semibold uppercase tracking-wider">
            <Newspaper className="w-4 h-4" />
            Worldwide Security Intelligence Aggregator
          </div>
          <h1
            className="text-3xl sm:text-4xl font-bold text-[#141413] tracking-tight"
            style={{ fontFamily: "var(--font-display)" }}
          >
            Global Advisories &amp; Cross-Platform Urgency
          </h1>
          <p className="text-sm text-[#575752]">
            Aggregated global vulnerability dispatches and security advisories—automatically
            scored by active exploitation, CISA KEV, and EPSS so your team knows what to patch first.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            onClick={handleRefreshAdvisories}
            disabled={syncingAdvisories}
            className="inline-flex items-center gap-2 px-4 py-2.5 bg-[#141413] hover:bg-[#f26430] text-[#fafaf7] text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${syncingAdvisories ? "animate-spin" : ""}`}
            />
            {syncingAdvisories ? "Refreshing Advisories..." : "Refresh Advisories"}
          </button>
        </div>
      </section>

      {syncError && (
        <div className="rounded-lg border border-[#f26430] bg-[#f26430]/10 px-4 py-2.5 text-xs font-mono text-[#b9380c]">
          {syncError}
        </div>
      )}

      {/* Search + Filter Toolbar */}
      <section className="rounded-xl border border-[#18181b] bg-white p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-[#575752] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search worldwide headlines, zero-days, vendors, or CVE-2026-..."
              className="w-full pl-9 pr-4 py-2 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-sm text-[#141413] placeholder:text-[#787870] focus:outline-none focus:border-[#141413]"
            />
          </div>

          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            aria-label="Filter by advisory platform"
            className="px-3 py-2 rounded-lg text-xs font-mono bg-[#f5f5f2] text-[#141413] border border-[#d6d6d0]"
          >
            <option value="all">All Platforms ({items.length} clusters)</option>
            {sourceEntries.map((src) => (
              <option key={src.id} value={src.id}>
                {src.name} [{src.category}] ({src.count})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          {(
            [
              ["all", "All Dispatches"],
              ["PATCH IMMEDIATELY", "Patch Immediately (< 24h)"],
              ["HIGH PRIORITY", "High & Critical"],
              ["multi_source", "Multi-Platform Corroborated"],
              ["with_cve", "Mentions CVE IDs"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTierFilter(id)}
              className={`px-3 py-1 rounded-full text-xs font-medium border transition-colors cursor-pointer ${
                tierFilter === id
                  ? "bg-[#141413] text-[#fafaf7] border-[#141413]"
                  : "bg-[#f5f5f2] text-[#575752] border-[#d6d6d0] hover:text-[#141413]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </section>

      {/* Aggregated Advisory Cards */}
      <section className="space-y-4">
        {filtered.length === 0 ? (
          <div className="rounded-xl border border-[#d6d6d0] bg-white p-10 text-center text-[#575752]">
            No worldwide advisories matched your current filters.
          </div>
        ) : (
          filtered.map((item) => {
            const links = item.corroborated_links ?? [
              {
                source_id: item.source_id,
                source_name: item.source_name,
                category: item.category,
                url: item.url,
              },
            ];

            return (
              <article
                key={item.id}
                className="rounded-xl border border-[#d6d6d0] hover:border-[#141413] bg-white transition-colors p-5 sm:p-6 space-y-3"
              >
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                      <span
                        className={`px-2.5 py-0.5 rounded border font-bold ${tierStyle(
                          item.urgency_tier
                        )}`}
                      >
                        SCORE {item.urgency_score.toFixed(1)} • {item.urgency_tier}
                      </span>
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#f5f5f2] border border-[#d6d6d0] text-[#141413]">
                        <Clock className="w-3 h-3 text-[#f26430]" />
                        SLA: {item.patch_sla}
                      </span>
                      {(item.corroboration_count ?? 1) > 1 && (
                        <span className="px-2 py-0.5 rounded bg-[#3b82f6]/15 text-[#1d4ed8] border border-[#3b82f6]/40 font-semibold">
                          {item.corroboration_count} PLATFORMS CORROBORATED
                        </span>
                      )}
                      {item.in_cisa_kev && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#f26430]/12 text-[#b9380c] border border-[#f26430]/35 font-semibold">
                          <Flame className="w-3 h-3" /> CISA KEV
                        </span>
                      )}
                      <span className="text-[#787870]">
                        {new Date(item.published_at).toLocaleString()}
                      </span>
                    </div>

                    <h2
                      className="text-lg sm:text-xl font-bold text-[#141413] leading-snug"
                      style={{ fontFamily: "var(--font-display)" }}
                    >
                      <a
                        href={item.url}
                        target="_blank"
                        rel="noreferrer"
                        className="hover:text-[#f26430] inline-flex items-start gap-1.5"
                      >
                        <span>{item.title}</span>
                        <ExternalLink className="w-4 h-4 shrink-0 mt-1 text-[#787870]" />
                      </a>
                    </h2>

                    <p className="text-sm text-[#575752] leading-relaxed max-w-4xl">
                      {item.summary}
                    </p>

                    {/* Reporting Platform Links */}
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      <span className="text-[11px] font-mono text-[#787870]">
                        Reported by:
                      </span>
                      {links.map((lnk) => (
                        <a
                          key={`${item.id}-${lnk.source_id}`}
                          href={lnk.url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#ecece7] hover:bg-[#141413] text-[#141413] hover:text-white text-[11px] font-mono font-semibold transition-colors"
                        >
                          {lnk.source_name}
                          <ExternalLink className="w-2.5 h-2.5" />
                        </a>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-[#e4e4de] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {item.reasons.map((r) => (
                      <span
                        key={r}
                        className="px-2 py-0.5 rounded bg-[#fafaf7] border border-[#d6d6d0] text-[11px] font-mono text-[#575752]"
                      >
                        {r}
                      </span>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {item.cve_ids.length > 0 ? (
                      item.cve_ids.map((cveId) => {
                        const st = item.local_remediation_status[cveId] || "unsolved";
                        const isSolved = st === "published" || st === "sandbox_passed";
                        return (
                          <button
                            key={cveId}
                            disabled={solvingCve === cveId}
                            onClick={() => handleOpenOrSynthesizeCve(cveId)}
                            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-semibold transition-colors cursor-pointer ${
                              isSolved
                                ? "bg-[#22b565]/15 text-[#0f6c39] border border-[#22b565]/40 hover:bg-[#22b565] hover:text-white"
                                : "bg-[#141413] text-white hover:bg-[#f26430]"
                            }`}
                          >
                            <ShieldAlert className="w-3.5 h-3.5" />
                            {solvingCve === cveId
                              ? `Synthesizing ${cveId}...`
                              : isSolved
                                ? `${cveId} (${st}) →`
                                : `Synthesize ${cveId} →`}
                          </button>
                        );
                      })
                    ) : (
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          onClick={() =>
                            handleLoadRelatedCves(
                              item.id,
                              item.related_search_query || item.title
                            )
                          }
                          disabled={loadingRelatedId === item.id}
                          className="inline-flex items-center gap-1 px-3 py-1.5 border border-[#141413] text-xs font-mono font-semibold text-[#141413] hover:bg-[#ecece7] transition-colors cursor-pointer disabled:opacity-50"
                        >
                          <Search className="w-3 h-3" />
                          {loadingRelatedId === item.id
                            ? "Querying NVD/OSV..."
                            : `Match CVEs (${item.related_search_query || "keyword"})`}
                        </button>
                        <Link
                          href={`/?q=${encodeURIComponent(
                            item.related_search_query || item.title.split(" ").slice(0, 2).join(" ")
                          )}#cve-search`}
                          className="inline-flex items-center gap-1 px-3 py-1.5 bg-[#141413] text-xs font-semibold text-white hover:bg-[#f26430] transition-colors"
                        >
                          Search in CVE Feed
                          <ArrowRight className="w-3.5 h-3.5" />
                        </Link>
                      </div>
                    )}
                  </div>
                </div>

                {relatedByAdv[item.id] && (
                  <div className="mt-2 rounded-lg border border-[#d6d6d0] bg-[#fafaf7] p-3 space-y-2">
                    <div className="text-[11px] font-mono text-[#575752]">
                      Live Matched CVEs for &ldquo;{item.related_search_query}&rdquo; (NVD 2.0 + OSV.dev + Local DB):{" "}
                      <strong className="text-[#141413]">
                        {relatedByAdv[item.id].length} found
                      </strong>
                    </div>
                    {relatedByAdv[item.id].length === 0 ? (
                      <div className="text-xs text-[#575752]">
                        No direct CVE matches returned for &ldquo;{item.related_search_query}&rdquo;. Try refining in{" "}
                        <Link
                          href={`/?q=${encodeURIComponent(item.related_search_query || "")}#cve-search`}
                          className="underline font-semibold text-[#141413]"
                        >
                          CVE Feed Search
                        </Link>
                        .
                      </div>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        {relatedByAdv[item.id].slice(0, 5).map((m) => (
                          <button
                            key={m.cve.cve_id}
                            onClick={async () => {
                              if (m.in_local_db === false) {
                                await trackUpstreamCve(m, true);
                              }
                              router.push(`/review/${m.cve.cve_id}`);
                            }}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-white border border-[#d6d6d0] hover:border-[#141413] text-xs font-mono text-[#141413] cursor-pointer"
                          >
                            <span className="font-bold text-[#f26430]">{m.cve.cve_id}</span>
                            <span className="text-[#575752]">
                              CVSS {m.cve.cvss_v3_score.toFixed(1)}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })
        )}
      </section>
    </div>
  );
}
