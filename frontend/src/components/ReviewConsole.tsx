"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertOctagon,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileCode2,
  FileJson,
  FileText,
  Fingerprint,
  History,
  KeyRound,
  Lock,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";
import { usePatchPilot } from "@/context/PatchPilotContext";
import {
  runVendorCrossCheckGate,
  validateRemediationIntent,
} from "@/lib/remediation-engine";
import { RevisionStatusBadge, VexStatusBadge } from "@/components/StatusBadges";
import { ScriptRole } from "@/types/patchpilot";

export function ReviewConsole({ initialCveId }: { initialCveId?: string }) {
  const router = useRouter();
  const {
    bundles,
    submitIntentUpdate,
    approveAndPublish,
    revokeRevision,
    synthesizeWithLlm,
  } = usePatchPilot();
  const [synthesizingLlm, setSynthesizingLlm] = useState(false);

  const activeBundle = useMemo(() => {
    if (initialCveId) {
      const found = bundles.find(
        (b) => b.cve.cve_id.toUpperCase() === initialCveId.toUpperCase()
      );
      if (found) return found;
    }
    return bundles[0];
  }, [bundles, initialCveId]);

  const [selectedRevId, setSelectedRevId] = useState<string>("");
  const activeRevision = useMemo(() => {
    const revs = activeBundle.revisions;
    if (revs.length === 0) return undefined;
    return revs.find((r) => r.id === selectedRevId) ?? revs[revs.length - 1];
  }, [activeBundle, selectedRevId]);

  const [advisoryTab, setAdvisoryTab] = useState<"raw" | "json">("raw");
  const [selectedAdvisoryIdx, setSelectedAdvisoryIdx] = useState(0);
  const [scriptRole, setScriptRole] = useState<ScriptRole>("fix");
  const [intentText, setIntentText] = useState("");
  const [reviewNote, setReviewNote] = useState("");
  const [submitErrors, setSubmitErrors] = useState<string[]>([]);
  const [submitBanner, setSubmitBanner] = useState<string | null>(null);
  const [isSimulatingVm, setIsSimulatingVm] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [showMfaModal, setShowMfaModal] = useState(false);
  const [mfaStep, setMfaStep] = useState<"prompt" | "verifying" | "signed">("prompt");
  const [actorEmail, setActorEmail] = useState("elena.vance@patchpilot.io");
  const [yubikeySerial, setYubikeySerial] = useState("YubiKey 5C #44B1");
  const [approvalNotes, setApprovalNotes] = useState(
    "Verified vendor advisory, Pydantic bounds, and 4-stage MicroVM pass."
  );

  useEffect(() => {
    if (activeRevision) {
      setIntentText(JSON.stringify(activeRevision.structured_intent, null, 2));
      setSelectedRevId(activeRevision.id);
    } else {
      const pkg = activeBundle.affected_packages[0];
      const ecoLow = (pkg?.ecosystem || "").toLowerCase();
      const osFamily = ecoLow.includes("windows")
        ? "windows"
        : ecoLow.includes("macos") || ecoLow.includes("homebrew")
          ? "macos"
          : ecoLow.includes("redhat") || ecoLow.includes("rhel")
            ? "rhel"
            : ecoLow.includes("debian")
              ? "debian"
              : ecoLow.includes("alpine")
                ? "alpine"
                : "ubuntu";
      setIntentText(
        JSON.stringify(
          {
            cve_id: activeBundle.cve.cve_id,
            os_family: osFamily,
            action_type: "package_upgrade",
            package_name: pkg?.package_name || "target-package",
            min_fixed_version: pkg?.fixed_version || "1.0.0",
            service_name: null,
            requires_reboot: false,
          },
          null,
          2
        )
      );
      setSelectedRevId("");
    }
    setSubmitErrors([]);
    setSubmitBanner(null);
  }, [activeBundle.cve.cve_id, activeRevision?.id]);

  const liveAnalysis = useMemo(() => {
    try {
      const parsed = JSON.parse(intentText);
      const validation = validateRemediationIntent(parsed);
      if (!validation.valid || !validation.intent) {
        return {
          parseError: null as string | null,
          validation,
          gate: null,
        };
      }
      const gate = runVendorCrossCheckGate(
        validation.intent,
        activeBundle.affected_packages
      );
      return { parseError: null, validation, gate };
    } catch (e) {
      return {
        parseError: e instanceof Error ? e.message : "Invalid JSON",
        validation: null,
        gate: null,
      };
    }
  }, [intentText, activeBundle.affected_packages]);

  const activeArtifact = activeRevision
    ? activeRevision.artifacts.find((a) => a.script_role === scriptRole) ??
      activeRevision.artifacts[0]
    : undefined;

  const scriptExt = activeArtifact?.language === "powershell" ? "ps1" : "sh";

  const activeAdvisory =
    activeBundle.advisories[selectedAdvisoryIdx] ?? activeBundle.advisories[0];

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const handleLlmSynthesize = async () => {
    setSubmitErrors([]);
    setSubmitBanner(null);
    setSynthesizingLlm(true);
    const res = await synthesizeWithLlm(activeBundle.cve.cve_id);
    setSynthesizingLlm(false);
    if (!res.ok) {
      setSubmitErrors([res.error || "LLM synthesis failed"]);
    } else if (res.bundle) {
      const latest = res.bundle.revisions[res.bundle.revisions.length - 1];
      if (latest) setSelectedRevId(latest.id);
      setSubmitBanner(
        res.playbook?.summary ||
          "LLM Solution Aggregator generated RemediationIntent + Playbook + Sandbox verification."
      );
    }
  };

  const handleRerenderAndTest = async () => {
    setSubmitErrors([]);
    setSubmitBanner(null);
    setIsSimulatingVm(true);

    const res = await submitIntentUpdate(
      activeBundle.cve.cve_id,
      intentText,
      reviewNote
    );
    setIsSimulatingVm(false);
    if (!res.ok) {
      setSubmitErrors(res.errors);
    } else if (res.newRevision) {
      setSelectedRevId(res.newRevision.id);
      setReviewNote("");
      setSubmitBanner(
        res.newRevision.status === "sandbox_passed"
          ? `Created Revision v${res.newRevision.revision_number}: Jinja2 rendered & 4-Stage Sandbox passed.`
          : `Created Revision v${res.newRevision.revision_number}: Halted at Stage 3 Cross-Check or Sandbox.`
      );
    }
  };

  const handleWebAuthnSign = async () => {
    if (!activeRevision) return;
    setMfaStep("verifying");
    await approveAndPublish(
      activeBundle.cve.cve_id,
      activeRevision.id,
      actorEmail,
      yubikeySerial,
      approvalNotes
    );
    setMfaStep("signed");
    setTimeout(() => {
      setShowMfaModal(false);
      setMfaStep("prompt");
    }, 800);
  };

  const canApprove =
    Boolean(activeRevision) &&
    (activeRevision?.status === "sandbox_passed" ||
      activeRevision?.status === "reviewed");

  const exitCodes = activeArtifact?.sandbox_exit_codes ?? {
    detect_before: -1,
    fix: -1,
    detect_after: -1,
    idempotent: -1,
  };
  const stageMatrix = [
    {
      stage: "1. Pre-Check",
      cmd: `./detect.${scriptExt} (unpatched)`,
      expected: 1,
      actual: exitCodes.detect_before,
      ok: exitCodes.detect_before === 1,
    },
    {
      stage: "2. Apply Fix",
      cmd: `./fix.${scriptExt} (unpatched)`,
      expected: 0,
      actual: exitCodes.fix,
      ok: exitCodes.fix === 0,
    },
    {
      stage: "3. Post-Check",
      cmd: `./detect.${scriptExt} (patched)`,
      expected: 0,
      actual: exitCodes.detect_after,
      ok: exitCodes.detect_after === 0,
    },
    {
      stage: "4. Idempotency",
      cmd: `./fix.${scriptExt} (2nd run)`,
      expected: 0,
      actual: exitCodes.idempotent,
      ok: exitCodes.idempotent === 0,
    },
  ];

  return (
    <div className="space-y-5">
      {/* Header Control Strip */}
      <section className="rounded-xl border border-[#18181b] bg-white p-4 sm:p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <label className="block text-[10px] font-mono uppercase text-[#575752] mb-1">
              Active Vulnerability
            </label>
            <select
              value={activeBundle.cve.cve_id}
              onChange={(e) => {
                setSelectedAdvisoryIdx(0);
                router.push(`/review/${e.target.value}`);
              }}
              className="px-3 py-1.5 rounded-lg bg-[#f5f5f2] border border-[#18181b] text-sm font-mono font-semibold text-[#141413] focus:outline-none"
            >
              {bundles.map((b) => {
                const latest = b.revisions[b.revisions.length - 1];
                return (
                  <option key={b.cve.cve_id} value={b.cve.cve_id}>
                    {b.cve.cve_id} — {latest?.status.toUpperCase()} ({b.affected_packages[0]?.ecosystem} /{" "}
                    {b.affected_packages[0]?.package_name})
                  </option>
                );
              })}
            </select>
          </div>

          <div>
            <label className="block text-[10px] font-mono uppercase text-[#575752] mb-1">
              Immutable Revision
            </label>
            <div className="flex items-center gap-1.5">
              <History className="w-3.5 h-3.5 text-[#575752]" />
              <select
                value={activeRevision?.id ?? ""}
                onChange={(e) => setSelectedRevId(e.target.value)}
                disabled={activeBundle.revisions.length === 0}
                className="px-2.5 py-1.5 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-xs font-mono text-[#141413] focus:outline-none focus:border-[#141413]"
              >
                {activeBundle.revisions.length === 0 ? (
                  <option value="">No revision yet (Unsolved)</option>
                ) : (
                  activeBundle.revisions.map((r) => (
                    <option key={r.id} value={r.id}>
                      v{r.revision_number} ({r.status})
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>

          <div className="pt-4">
            {activeRevision ? (
              <RevisionStatusBadge status={activeRevision.status} />
            ) : (
              <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold border bg-[#ecece7] text-[#575752] border-[#d6d6d0]">
                UNSOLVED • DRAFT INTENT
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={handleLlmSynthesize}
            disabled={synthesizingLlm}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 border border-[#141413] bg-[#f4b728]/30 hover:bg-[#f4b728] text-[#141413] text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
          >
            {synthesizingLlm ? "Aggregating Solution..." : "Synthesize Solution (LLM)"}
          </button>

          {activeRevision?.status === "published" ? (
            <>
              <span className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#22b565]/12 border border-[#22b565]/40 text-xs font-mono text-[#0f6c39] font-semibold">
                <ShieldCheck className="w-4 h-4" />
                Signed by {activeRevision.reviewed_by ?? "KMS"}
              </span>
              <button
                onClick={() =>
                  revokeRevision(
                    activeBundle.cve.cve_id,
                    activeRevision.id,
                    "Superseded during security review"
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#f26430]/12 hover:bg-[#f26430]/20 text-[#b9380c] border border-[#f26430]/40 text-xs font-semibold cursor-pointer"
              >
                <AlertOctagon className="w-3.5 h-3.5" />
                Revoke Artifact
              </button>
            </>
          ) : (
            <button
              disabled={!canApprove}
              onClick={() => setShowMfaModal(true)}
              className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs sm:text-sm font-semibold transition-colors ${canApprove
                ? "bg-[#141413] hover:bg-[#22b565] hover:text-[#141413] text-[#fafaf7] cursor-pointer"
                : "bg-[#ecece7] text-[#8a8a82] border border-[#d6d6d0] cursor-not-allowed"
                }`}
            >
              <Fingerprint className="w-4 h-4" />
              Approve &amp; Sign (WebAuthn MFA)
            </button>
          )}
        </div>
      </section>

      {submitBanner && (
        <div className="rounded-lg border border-[#3b82f6]/50 bg-[#3b82f6]/10 px-4 py-2.5 text-xs font-mono text-[#1d4ed8] flex items-center justify-between">
          <span>{submitBanner}</span>
          <button
            onClick={() => setSubmitBanner(null)}
            className="underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-PANE REVIEW WORKSPACE */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* PANE 1 */}
        <section className="rounded-xl border border-[#d6d6d0] bg-white flex flex-col min-h-[430px] overflow-hidden">
          <div className="px-4 py-3 border-b border-[#d6d6d0] flex flex-wrap items-center justify-between gap-2 bg-[#f5f5f2]">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-[#f26430] text-[10px] font-mono font-bold text-white">
                PANE 1
              </span>
              <FileText className="w-4 h-4 text-[#575752]" />
              <h2 className="text-sm font-semibold text-[#141413]">
                Raw Vendor Advisory &amp; Affected Packages
              </h2>
            </div>

            <div className="flex items-center gap-1">
              <button
                onClick={() => setAdvisoryTab("raw")}
                className={`px-2.5 py-1 rounded-full text-[11px] font-mono cursor-pointer ${advisoryTab === "raw"
                  ? "bg-[#141413] text-white"
                  : "text-[#575752] hover:text-[#141413]"
                  }`}
              >
                Advisory Text
              </button>
              <button
                onClick={() => setAdvisoryTab("json")}
                className={`px-2.5 py-1 rounded-full text-[11px] font-mono cursor-pointer ${advisoryTab === "json"
                  ? "bg-[#141413] text-white"
                  : "text-[#575752] hover:text-[#141413]"
                  }`}
              >
                Vendor JSON
              </button>
            </div>
          </div>

          <div className="p-4 space-y-3 flex-1 overflow-y-auto max-h-[500px]">
            {activeBundle.advisories.length > 1 && (
              <div className="flex flex-wrap gap-1.5">
                {activeBundle.advisories.map((adv, idx) => (
                  <button
                    key={adv.advisory_id}
                    onClick={() => setSelectedAdvisoryIdx(idx)}
                    className={`px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer ${selectedAdvisoryIdx === idx
                      ? "bg-[#141413] border-[#141413] text-white"
                      : "bg-[#f5f5f2] border-[#d6d6d0] text-[#575752]"
                      }`}
                  >
                    {adv.source}
                  </button>
                ))}
              </div>
            )}

            <div className="rounded-lg border border-[#d6d6d0] bg-[#fafaf7] p-3 space-y-2">
              <div className="text-[11px] font-mono text-[#575752] uppercase">
                Ground-Truth DB: affected_packages
              </div>
              {activeBundle.affected_packages.map((pkg) => (
                <div
                  key={pkg.id}
                  className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono border-t border-[#e4e4de] pt-2 first:border-t-0 first:pt-0"
                >
                  <div>
                    <span className="text-[#1d4ed8] font-semibold">
                      {pkg.ecosystem}
                    </span>{" "}
                    /{" "}
                    <span className="text-[#141413] font-bold">
                      {pkg.package_name}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[#0f6c39] font-semibold">
                      fixed: {pkg.fixed_version ?? "N/A"}
                    </span>
                    <VexStatusBadge status={pkg.vex_status} />
                  </div>
                </div>
              ))}
            </div>

            {activeAdvisory && (
              <pre className="rounded-lg border border-[#d6d6d0] bg-[#f5f5f2] p-3.5 text-xs font-mono text-[#141413] whitespace-pre-wrap overflow-x-auto leading-relaxed">
                {advisoryTab === "raw"
                  ? activeAdvisory.raw_text
                  : JSON.stringify(activeAdvisory.structured_json, null, 2)}
              </pre>
            )}
          </div>
        </section>

        {/* PANE 2 */}
        <section className="rounded-xl border border-[#d6d6d0] bg-white flex flex-col min-h-[430px] overflow-hidden">
          <div className="px-4 py-3 border-b border-[#d6d6d0] flex flex-wrap items-center justify-between gap-2 bg-[#f5f5f2]">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-[#f4b728] text-[10px] font-mono font-bold text-[#141413]">
                PANE 2
              </span>
              <FileJson className="w-4 h-4 text-[#575752]" />
              <h2 className="text-sm font-semibold text-[#141413]">
                Validated RemediationIntent (Pydantic)
              </h2>
            </div>

            <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#b9380c] font-semibold">
              <Lock className="w-3 h-3" />
              Raw Script Editing Disabled
            </span>
          </div>

          <div className="p-4 space-y-3 flex-1 flex flex-col">
            <textarea
              value={intentText}
              onChange={(e) => setIntentText(e.target.value)}
              spellCheck={false}
              aria-label="RemediationIntent JSON Editor"
              className="w-full h-52 rounded-lg border border-[#18181b] bg-[#141413] p-3 text-xs font-mono text-[#f5f5f2] focus:outline-none resize-y leading-relaxed"
            />

            <div className="rounded-lg border border-[#d6d6d0] bg-[#fafaf7] p-3 space-y-2">
              <div className="text-[11px] font-mono uppercase text-[#575752] flex items-center justify-between">
                <span>Stage 2 Pydantic &amp; Stage 3 Vendor Cross-Check Gate</span>
                {liveAnalysis.parseError || !liveAnalysis.validation?.valid ? (
                  <span className="text-[#b9380c] font-bold">SCHEMA REJECTED</span>
                ) : liveAnalysis.gate?.passed ? (
                  <span className="text-[#0f6c39] font-bold">ALL GATES PASSED</span>
                ) : (
                  <span className="text-[#8a5d03] font-bold">GATE HALTED</span>
                )}
              </div>

              {liveAnalysis.parseError && (
                <div className="text-xs font-mono text-[#b9380c]">
                  JSON Syntax Error: {liveAnalysis.parseError}
                </div>
              )}

              {liveAnalysis.validation && !liveAnalysis.validation.valid && (
                <ul className="space-y-1 text-xs font-mono text-[#b9380c]">
                  {liveAnalysis.validation.errors.map((err) => (
                    <li key={err} className="flex items-start gap-1.5">
                      <XCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      {err}
                    </li>
                  ))}
                </ul>
              )}

              {liveAnalysis.gate && (
                <ul className="space-y-1.5 text-xs font-mono">
                  {liveAnalysis.gate.checks.map((c) => (
                    <li
                      key={c.id}
                      className={`flex items-start gap-2 ${c.passed ? "text-[#0f6c39]" : "text-[#b9380c]"
                        }`}
                    >
                      {c.passed ? (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      ) : (
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      )}
                      <div>
                        <span className="font-semibold">{c.label}:</span>{" "}
                        <span className="text-[#575752]">{c.detail}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {submitErrors.length > 0 && (
              <div className="rounded-lg border border-[#f26430] bg-[#f26430]/10 p-2.5 text-xs font-mono text-[#b9380c]">
                {submitErrors.join(" ")}
              </div>
            )}

            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 pt-1 mt-auto">
              <input
                type="text"
                value={reviewNote}
                onChange={(e) => setReviewNote(e.target.value)}
                placeholder="Optional audit note for this intent edit..."
                className="flex-1 px-3 py-2 rounded-lg bg-[#f5f5f2] border border-[#d6d6d0] text-xs text-[#141413] placeholder:text-[#787870] focus:outline-none focus:border-[#141413]"
              />
              <button
                onClick={handleRerenderAndTest}
                disabled={isSimulatingVm}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 bg-[#141413] hover:bg-[#3b82f6] text-[#fafaf7] text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
              >
                {isSimulatingVm ? (
                  <>
                    <RotateCcw className="w-3.5 h-3.5 animate-spin" />
                    Running Sandbox...
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5" />
                    Re-render &amp; Test Sandbox
                  </>
                )}
              </button>
            </div>
          </div>
        </section>

        {/* PANE 3 */}
        <section className="rounded-xl border border-[#d6d6d0] bg-white flex flex-col min-h-[430px] overflow-hidden">
          <div className="px-4 py-3 border-b border-[#d6d6d0] flex flex-wrap items-center justify-between gap-2 bg-[#f5f5f2]">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-[#22b565] text-[10px] font-mono font-bold text-white">
                PANE 3
              </span>
              <FileCode2 className="w-4 h-4 text-[#575752]" />
              <h2 className="text-sm font-semibold text-[#141413]">
                Rendered Jinja2 Script ({activeArtifact?.language ?? "pending"})
              </h2>
            </div>

            <div className="flex items-center gap-1">
              {(["detect", "fix", "verify", "rollback"] as ScriptRole[]).map((role) => (
                <button
                  key={role}
                  onClick={() => setScriptRole(role)}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-mono cursor-pointer ${scriptRole === role
                    ? "bg-[#141413] text-white"
                    : "text-[#575752] hover:text-[#141413]"
                    }`}
                >
                  {role}.{scriptExt}
                </button>
              ))}
            </div>
          </div>

          <div className="p-4 space-y-3 flex-1 flex flex-col">
            <div className="relative flex-1">
              {activeArtifact && (
                <button
                  onClick={() => handleCopy("script", activeArtifact.content)}
                  className="absolute right-2.5 top-2.5 inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white/10 hover:bg-white/20 text-[11px] font-mono text-white border border-white/15 cursor-pointer"
                >
                  {copiedId === "script" ? (
                    <>
                      <Check className="w-3 h-3 text-[#22b565]" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" /> Copy
                    </>
                  )}
                </button>
              )}
              <pre className="rounded-lg bg-[#141413] p-4 text-xs font-mono text-[#a7f3d0] overflow-x-auto max-h-[300px] leading-relaxed">
                {activeArtifact?.content ??
                  "# No script rendered yet.\n# Edit RemediationIntent JSON in Pane 2 and click 'Re-render & Test Sandbox' to generate Revision v1."}
              </pre>
            </div>

            <div className="rounded-lg border border-[#d6d6d0] bg-[#fafaf7] p-3 space-y-1.5 text-[11px] font-mono">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[#575752]">SHA-256 Digest:</span>
                <span className="text-[#141413] break-all font-semibold">
                  {activeArtifact?.sha256_checksum ?? "(Pending synthesis)"}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[#575752] flex items-center gap-1">
                  <KeyRound className="w-3 h-3 text-[#22b565]" />
                  X-PatchPilot-Signature:
                </span>
                <span className="text-[#0f6c39] break-all font-semibold">
                  {activeRevision?.status === "published" && activeArtifact?.cosign_signature
                    ? activeArtifact.cosign_signature
                    : "(Pending WebAuthn Approval & KMS Sign)"}
                </span>
              </div>
            </div>
          </div>
        </section>

        {/* PANE 4 */}
        <section className="rounded-xl border border-[#d6d6d0] bg-white flex flex-col min-h-[430px] overflow-hidden">
          <div className="px-4 py-3 border-b border-[#d6d6d0] flex flex-wrap items-center justify-between gap-2 bg-[#f5f5f2]">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-[#3b82f6] text-[10px] font-mono font-bold text-white">
                PANE 4
              </span>
              <Cpu className="w-4 h-4 text-[#575752]" />
              <h2 className="text-sm font-semibold text-[#141413]">
                Ephemeral VM 4-Stage Sandbox Output
              </h2>
            </div>

            <span className="text-[11px] font-mono text-[#0f6c39] font-semibold">
              Squid Allowlist: 0 Violations
            </span>
          </div>

          <div className="p-4 space-y-3 flex-1 flex flex-col">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {stageMatrix.map((st) => (
                <div
                  key={st.stage}
                  className={`rounded-lg border p-2.5 text-xs font-mono ${st.ok
                    ? "bg-[#22b565]/10 border-[#22b565]/40"
                    : "bg-[#f26430]/12 border-[#f26430]/45"
                    }`}
                >
                  <div className="font-semibold text-[#141413]">{st.stage}</div>
                  <div className="text-[10px] text-[#575752] mt-0.5">{st.cmd}</div>
                  <div
                    className={`mt-1.5 font-bold ${st.ok ? "text-[#0f6c39]" : "text-[#b9380c]"
                      }`}
                  >
                    Exit {st.actual} (Exp {st.expected})
                  </div>
                </div>
              ))}
            </div>

            <div className="flex-1 flex flex-col rounded-lg border border-[#18181b] bg-[#141413] overflow-hidden">
              <div className="px-3 py-1.5 border-b border-white/10 bg-[#1f1f1d] flex items-center gap-2 text-[11px] font-mono text-[#d6d6d0]">
                <Terminal className="w-3.5 h-3.5 text-[#f4b728]" />
                <span>zone2-runner-ax52.wg0 — ephemeral serial console</span>
              </div>
              <pre className="p-3.5 text-xs font-mono text-[#e5e5e0] overflow-auto max-h-[260px] whitespace-pre-wrap leading-relaxed">
                {activeArtifact?.sandbox_execution_log ??
                  "No MicroVM execution log yet. Submit RemediationIntent in Pane 2 to run the 4-stage sandbox."}
              </pre>
            </div>
          </div>
        </section>
      </div>

      {/* Hardware WebAuthn / FIDO2 Signing Modal */}
      {showMfaModal && (
        <div className="fixed inset-0 z-50 bg-black/55 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl border border-[#18181b] bg-[#fafaf7] p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-full bg-[#22b565]/15 border border-[#22b565]/40 flex items-center justify-center">
                <Fingerprint className="w-5 h-5 text-[#0f6c39]" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-[#141413]">
                  Hardware WebAuthn / FIDO2 Sign-Off
                </h3>
                <p className="text-xs text-[#575752]">
                  Vault Transit Ed25519 signature for {activeBundle.cve.cve_id} (v
                  {activeRevision?.revision_number ?? 1})
                </p>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block font-mono text-[#575752] mb-1">
                  OIDC Authenticated Reviewer
                </label>
                <input
                  type="text"
                  value={actorEmail}
                  onChange={(e) => setActorEmail(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono text-[#141413]"
                />
              </div>
              <div>
                <label className="block font-mono text-[#575752] mb-1">
                  FIDO2 Hardware Token
                </label>
                <input
                  type="text"
                  value={yubikeySerial}
                  onChange={(e) => setYubikeySerial(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] font-mono text-[#141413]"
                />
              </div>
              <div>
                <label className="block font-mono text-[#575752] mb-1">
                  Review Attestation Notes
                </label>
                <textarea
                  value={approvalNotes}
                  onChange={(e) => setApprovalNotes(e.target.value)}
                  rows={2}
                  className="w-full px-3 py-2 rounded-lg bg-white border border-[#d6d6d0] text-[#141413]"
                />
              </div>
            </div>

            {mfaStep === "verifying" && (
              <div className="rounded-lg bg-[#3b82f6]/12 border border-[#3b82f6]/40 p-3 text-xs font-mono text-[#1d4ed8] flex items-center gap-2">
                <RotateCcw className="w-4 h-4 animate-spin" />
                Waiting for FIDO2 touch assertion &amp; Vault Transit KMS Ed25519 sign...
              </div>
            )}

            {mfaStep === "signed" && (
              <div className="rounded-lg bg-[#22b565]/15 border border-[#22b565]/40 p-3 text-xs font-mono text-[#0f6c39] flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4" />
                Published! Detached Cosign signature &amp; audit log recorded.
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                onClick={() => setShowMfaModal(false)}
                disabled={mfaStep !== "prompt"}
                className="px-3.5 py-2 rounded-lg bg-[#ecece7] text-[#141413] text-xs font-medium cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleWebAuthnSign}
                disabled={mfaStep !== "prompt"}
                className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#141413] hover:bg-[#22b565] hover:text-[#141413] text-[#fafaf7] text-xs font-semibold cursor-pointer transition-colors"
              >
                <KeyRound className="w-3.5 h-3.5" />
                Touch Key &amp; Publish
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
