"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Search, Menu, X } from "lucide-react";
import { useState } from "react";
import { usePatchPilot } from "@/context/PatchPilotContext";
import { PatchPilotLogo } from "@/components/PatchPilotLogo";

const NAV_ITEMS = [
  { href: "/", label: "CVE Feed" },
  { href: "/advisories", label: "Advisories" },
  { href: "/review", label: "4-Pane Review" },
  { href: "/architecture", label: "Trust Zones" },
  { href: "/audit", label: "Audit & VEX" },
];

export function Navbar() {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const { backendConnected, sseConnected, feedStatus } = usePatchPilot();

  return (
    <header className="px-5 sm:px-10 pt-5">
      <div className="flex items-center justify-between gap-4 pb-4">
        <div className="flex items-center gap-3">
          <Link
            href="/"
            className="text-xl sm:text-2xl font-bold tracking-tight text-[#141413] flex items-center gap-2.5"
            style={{ fontFamily: "var(--font-display)" }}
          >
            <PatchPilotLogo className="w-8 h-8 shrink-0 shadow-sm rounded-[9px]" />
            <span>
              PatchPilot<span className="text-[#f26430]">.</span>
            </span>
          </Link>

          <span
            className={`hidden lg:inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-[11px] font-mono ${
              backendConnected
                ? "bg-[#22b565]/12 border-[#22b565]/40 text-[#0f6c39]"
                : "bg-[#f4b728]/20 border-[#f4b728]/50 text-[#8a5d03]"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                sseConnected
                  ? "bg-[#22b565] animate-pulse"
                  : backendConnected
                    ? "bg-[#22b565]"
                    : "bg-[#f4b728]"
              }`}
            />
            {sseConnected
              ? "Live SSE Stream • FastAPI"
              : backendConnected
                ? "FastAPI Connected"
                : feedStatus?.last_sync_at
                  ? "Live Snapshot (6h Auto-Sync)"
                  : "Offline Fallback Mode"}
          </span>
        </div>

        <nav className="hidden md:flex items-center gap-1.5">
          {NAV_ITEMS.map((item) => {
            const active =
              item.href === "/"
                ? pathname === "/"
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`px-3 py-1.5 rounded-full text-xs font-medium transition-all ${
                  active
                    ? "bg-[#141413] text-[#fafaf7]"
                    : "text-[#575752] hover:text-[#141413] hover:bg-[#ecece7]"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="flex items-center gap-2">
          <Link
            href="/#cve-search"
            aria-label="Jump to CVE Search"
            className="p-2 rounded-full text-[#141413] hover:bg-[#ecece7] transition-colors"
          >
            <Search className="w-4 h-4" />
          </Link>
          <button
            onClick={() => setMobileOpen((v) => !v)}
            aria-label="Toggle Navigation"
            className="p-2 rounded-full text-[#141413] hover:bg-[#ecece7] transition-colors md:hidden cursor-pointer"
          >
            {mobileOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
          <Link
            href="/review"
            className="hidden md:inline-flex items-center px-3 py-1.5 rounded-md border border-[#141413] text-xs font-mono font-semibold text-[#141413] hover:bg-[#141413] hover:text-[#fafaf7] transition-colors"
          >
            OIDC + FIDO2
          </Link>
        </div>
      </div>

      {mobileOpen && (
        <div className="md:hidden pb-4 flex flex-wrap gap-1.5">
          {NAV_ITEMS.map((item) => {
            const active =
              item.href === "/"
                ? pathname === "/"
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={`px-3 py-1.5 rounded-full text-xs font-medium ${
                  active
                    ? "bg-[#141413] text-[#fafaf7]"
                    : "bg-[#ecece7] text-[#575752]"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </div>
      )}

      <div className="h-[1px] w-full bg-[#18181b]" />
    </header>
  );
}
