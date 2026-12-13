"use client";

import Link from "next/link";
import { ArrowDown, ArrowRight } from "lucide-react";

export function BauhausHero() {
  const scrollToFeed = () => {
    const el = document.getElementById("cve-search");
    el?.scrollIntoView({ behavior: "smooth" });
  };

  return (
    <section className="pt-4 pb-10 border-b border-[#d6d6d0]">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-end">
        {/* Bottom-left editorial caption & primary CTA (mirrors template left column) */}
        <div className="lg:col-span-4 order-2 lg:order-1 space-y-5 pb-2">
          <p className="text-sm sm:text-[15px] leading-relaxed text-[#575752] max-w-[260px]">
            PatchPilot is a{" "}
            <span className="font-mono text-[#22b565] font-medium">
              &#123; zero-trust &#125;
            </span>{" "}
            remediation engine that verifies every CVE fix inside isolated
            MicroVMs *
          </p>

          <div className="flex flex-wrap items-center gap-3">
            <button
              onClick={scrollToFeed}
              className="inline-flex items-center gap-2.5 px-5 py-3 bg-[#141413] hover:bg-[#2a2a28] text-[#fafaf7] text-xs font-medium tracking-wide transition-colors cursor-pointer"
            >
              <span>Explore CVEs</span>
              <ArrowDown className="w-3.5 h-3.5" />
            </button>
            <Link
              href="/review"
              className="inline-flex items-center gap-1.5 px-4 py-3 border border-[#141413] text-[#141413] hover:bg-[#141413] hover:text-[#fafaf7] text-xs font-medium transition-colors"
            >
              <span>4-Pane Review</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>

        {/* Geometric Risograph + Typographic Hero Composition */}
        <div
          className="lg:col-span-8 order-1 lg:order-2 select-none"
          style={{ fontFamily: "var(--font-display)" }}
        >
          {/* Line 1: [o--->] (orange circle) patch [↗_] (blue dot) × (green dot) */}
          <div className="flex flex-wrap items-center gap-2 sm:gap-4 leading-none">
            <div className="relative flex items-center">
              <div className="w-12 h-12 sm:w-16 sm:h-16 rounded-full bg-[#f26430] riso-grain ml-7 sm:ml-10" />
              <svg
                viewBox="0 0 110 44"
                className="w-20 sm:w-28 h-8 sm:h-11 -ml-16 sm:-ml-22 text-[#141413]"
                fill="none"
              >
                <circle cx="14" cy="22" r="9" stroke="currentColor" strokeWidth="4.5" />
                <line x1="23" y1="22" x2="94" y2="22" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" />
                <polyline points="82,11 95,22 82,33" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>

            <span className="text-5xl sm:text-7xl font-bold tracking-tight text-[#141413]">
              patch
            </span>

            {/* Diagonal arrow with underline */}
            <svg
              viewBox="0 0 40 44"
              className="w-7 h-8 sm:w-10 sm:h-11 text-[#141413]"
              fill="none"
            >
              <line x1="9" y1="27" x2="31" y2="7" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" />
              <polyline points="17,7 31,7 31,21" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round" />
              <line x1="6" y1="38" x2="34" y2="38" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" />
            </svg>

            <div className="hidden sm:flex items-center gap-2">
              <span className="w-9 h-9 rounded-full bg-[#3b82f6] riso-grain" />
              <span className="text-2xl font-bold text-[#141413]">×</span>
              <span className="w-9 h-9 rounded-full bg-[#22b565] riso-grain" />
            </div>
          </div>

          {/* Line 2: verified + [yellow speech-pill with o---] */}
          <div className="flex flex-wrap items-center gap-3 sm:gap-5 mt-1 sm:mt-2 leading-none">
            <span className="text-5xl sm:text-7xl font-bold tracking-tight text-[#141413]">
              verified
            </span>

            <div className="relative inline-flex items-center px-5 py-3 sm:px-7 sm:py-4 rounded-full rounded-bl-sm bg-[#f4b728] riso-grain">
              <span className="w-7 h-7 sm:w-9 sm:h-9 rounded-full bg-[#f26430] opacity-85 -mr-3" />
              <svg
                viewBox="0 0 110 36"
                className="w-20 sm:w-28 h-7 text-[#141413] relative z-10"
                fill="none"
              >
                <line x1="4" y1="18" x2="12" y2="18" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" />
                <line x1="22" y1="18" x2="78" y2="18" stroke="currentColor" strokeWidth="4.5" strokeLinecap="round" />
                <circle cx="90" cy="18" r="9" fill="#fafaf7" stroke="currentColor" strokeWidth="4.5" />
              </svg>
            </div>
          </div>

          {/* Line 3: (purple/green split semicircle) systems */}
          <div className="flex flex-wrap items-center gap-3 sm:gap-5 mt-2 sm:mt-3 leading-none sm:pl-16">
            <div className="flex items-center gap-1.5">
              <div className="w-7 h-14 sm:w-9 sm:h-16 rounded-r-full bg-[#b565d9] riso-grain" />
              <div className="w-7 h-14 sm:w-9 sm:h-16 rounded-r-full bg-[#22b565] riso-grain" />
            </div>

            <span className="text-5xl sm:text-7xl font-bold tracking-tight text-[#141413]">
              systems
            </span>
          </div>

          {/* Line 4: faster.* (underlined) + orange & blue right triangles */}
          <div className="flex flex-wrap items-start gap-3 sm:gap-5 mt-1 sm:mt-2 leading-none sm:pl-16">
            <div className="inline-flex flex-col">
              <div className="flex items-baseline gap-2">
                <span className="text-5xl sm:text-7xl font-bold tracking-tight text-[#141413]">
                  faster.
                </span>
                <span className="text-xl sm:text-2xl text-[#141413]" aria-hidden="true">
                  ✻
                </span>
              </div>
              <div className="h-1.5 w-full bg-[#141413] rounded-full mt-1.5" />
            </div>

            {/* Orange & Blue right triangles */}
            <div className="flex items-center gap-1 pt-2">
              <svg viewBox="0 0 50 50" className="w-11 h-11 sm:w-14 sm:h-14">
                <polygon points="0,0 50,0 50,50" fill="#f26430" />
              </svg>
              <svg viewBox="0 0 50 50" className="w-11 h-11 sm:w-14 sm:h-14">
                <polygon points="0,0 50,0 50,50" fill="#3b82f6" />
              </svg>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
