import { RevisionStatus, VexStatus } from "@/types/patchpilot";

export function RevisionStatusBadge({ status }: { status: RevisionStatus }) {
  const styles: Record<RevisionStatus, string> = {
    published: "bg-[#22b565]/15 text-[#0f6c39] border-[#22b565]/40",
    sandbox_passed: "bg-[#3b82f6]/15 text-[#1d4ed8] border-[#3b82f6]/40",
    reviewed: "bg-[#b565d9]/15 text-[#7e22ce] border-[#b565d9]/40",
    sandbox_failed: "bg-[#f26430]/15 text-[#b9380c] border-[#f26430]/45",
    draft: "bg-[#ecece7] text-[#575752] border-[#d6d6d0]",
    deprecated: "bg-[#f4b728]/20 text-[#926204] border-[#f4b728]/50 line-through",
  };

  const labels: Record<RevisionStatus, string> = {
    published: "SIGNED & PUBLISHED",
    sandbox_passed: "MICROVM PASSED",
    reviewed: "PEER REVIEWED",
    sandbox_failed: "SANDBOX FAILED",
    draft: "DRAFT",
    deprecated: "REVOKED",
  };

  const dots: Record<RevisionStatus, string> = {
    published: "bg-[#22b565]",
    sandbox_passed: "bg-[#3b82f6]",
    reviewed: "bg-[#b565d9]",
    sandbox_failed: "bg-[#f26430]",
    draft: "bg-[#8a8a82]",
    deprecated: "bg-[#f4b728]",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold border tracking-wide ${styles[status]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dots[status]}`} />
      {labels[status]}
    </span>
  );
}

export function VexStatusBadge({ status }: { status: VexStatus }) {
  const map: Record<VexStatus, { cls: string; text: string }> = {
    affected: {
      cls: "bg-[#f26430]/12 text-[#b9380c] border-[#f26430]/35",
      text: "VEX: affected",
    },
    fixed: {
      cls: "bg-[#22b565]/12 text-[#0f6c39] border-[#22b565]/35",
      text: "VEX: fixed",
    },
    not_affected: {
      cls: "bg-[#ecece7] text-[#575752] border-[#d6d6d0]",
      text: "VEX: not_affected",
    },
    under_investigation: {
      cls: "bg-[#f4b728]/20 text-[#8a5d03] border-[#f4b728]/45",
      text: "VEX: under_investigation",
    },
  };

  const entry = map[status];
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono border ${entry.cls}`}
    >
      {entry.text}
    </span>
  );
}

export function PriorityScorePill({ score }: { score: number }) {
  const color =
    score >= 90
      ? "bg-[#f26430] text-white border-[#f26430]"
      : score >= 75
        ? "bg-[#f4b728] text-[#141413] border-[#e0a419]"
        : "bg-[#3b82f6] text-white border-[#3b82f6]";

  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono font-bold ${color}`}
    >
      RISK {score.toFixed(1)}
    </span>
  );
}
