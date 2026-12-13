"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Copy,
  Check,
  FileCheck2,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { usePatchPilot } from "@/context/PatchPilotContext";

export default function AuditAndVexPage() {
  const { auditLogs, bundles } = usePatchPilot();
  const [selectedVexCve, setSelectedVexCve] = useState(bundles[0].cve.cve_id);
  const [copiedVex, setCopiedVex] = useState(false);

  const openVexDoc = useMemo(() => {
    const b = bundles.find((x) => x.cve.cve_id === selectedVexCve) ?? bundles[0];
    return {
      "@context": "https://openvex.dev/ns/v0.2.0",
      "@id": `https://api.patchpilot.io/v1/vex/${b.cve.cve_id}`,
      author: "PatchPilot Zero-Trust Remediation Authority",
      timestamp: b.signals.updated_at,
      version: b.revisions.length,
      statements: b.affected_packages.map((pkg) => ({
        vulnerability: {
          name: b.cve.cve_id,
          description: b.cve.title,
        },
        products: [
          {
            "@id": `pkg:deb/${pkg.ecosystem.split(":")[0].toLowerCase()}/${pkg.package_name}`,
            identifiers: {
              purl: `pkg:generic/${pkg.ecosystem.toLowerCase()}/${pkg.package_name}`,
            },
          },
        ],
        status: pkg.vex_status,
        action_statement:
          pkg.vex_status === "fixed"
            ? `Remediated via signed PatchPilot bundle (>= ${pkg.fixed_version}).`
            : `Upgrade ${pkg.package_name} to >= ${pkg.fixed_version ?? "upstream release"}.`,
      })),
    };
  }, [bundles, selectedVexCve]);

  const handleCopyVex = () => {
    navigator.clipboard?.writeText(JSON.stringify(openVexDoc, null, 2));
    setCopiedVex(true);
    setTimeout(() => setCopiedVex(false), 1500);
  };

  return (
    <div className="space-y-6">
      <div className="space-y-2 border-b border-[#d6d6d0] pb-6">
        <span className="text-xs font-mono text-[#22b565] uppercase tracking-wider font-semibold">
          Immutable Transparency &amp; Compliance
        </span>
        <h1
          className="text-3xl sm:text-4xl font-bold text-[#141413] tracking-tight"
          style={{ fontFamily: "var(--font-display)" }}
        >
          Tamper-Evident Audit Ledger &amp; OpenVEX Export
        </h1>
        <p className="text-sm text-[#575752] max-w-3xl">
          Every intent JSON edit, MicroVM security halt, hardware WebAuthn approval, and artifact
          revocation is recorded in append-only{" "}
          <code className="font-mono text-[#141413] font-semibold">audit_logs</code> and exposed
          as machine-readable OpenVEX v0.2.0 statements.
        </p>
      </div>

      {/* Audit Logs Table */}
      <section className="rounded-xl border border-[#18181b] bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#d6d6d0] flex items-center justify-between bg-[#f5f5f2]">
          <div className="flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-[#141413]" />
            <h2 className="text-sm font-semibold text-[#141413]">
              PostgreSQL audit_logs Stream ({auditLogs.length} entries)
            </h2>
          </div>
          <span className="text-[11px] font-mono text-[#575752]">
            Append-Only • BIGSERIAL Sequence
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#d6d6d0] text-[#575752] font-mono bg-[#fafaf7]">
                <th className="py-2.5 px-4">ID</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">CVE / Target</th>
                <th className="py-2.5 px-4">Actor &amp; IP</th>
                <th className="py-2.5 px-4">Diff Payload</th>
                <th className="py-2.5 px-4">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e4e4de] font-mono">
              {auditLogs.map((log) => {
                const isHalt =
                  log.action === "SANDBOX_VIOLATION_HALT" ||
                  log.action === "REVOKE_ARTIFACT";
                return (
                  <tr key={log.id} className="hover:bg-[#f5f5f2]/60">
                    <td className="py-3 px-4 text-[#575752]">#{log.id}</td>
                    <td className="py-3 px-4">
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-semibold ${
                          isHalt
                            ? "bg-[#f26430]/12 text-[#b9380c] border-[#f26430]/40"
                            : log.action === "APPROVE_REMEDIATION"
                              ? "bg-[#22b565]/12 text-[#0f6c39] border-[#22b565]/40"
                              : "bg-[#3b82f6]/12 text-[#1d4ed8] border-[#3b82f6]/40"
                        }`}
                      >
                        {isHalt ? (
                          <ShieldAlert className="w-3 h-3" />
                        ) : (
                          <CheckCircle2 className="w-3 h-3" />
                        )}
                        {log.action}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <Link
                        href={`/review/${log.cve_id}`}
                        className="text-[#141413] underline decoration-[#f26430] font-semibold"
                      >
                        {log.cve_id}
                      </Link>
                      <div className="text-[11px] text-[#787870]">{log.target_id}</div>
                    </td>
                    <td className="py-3 px-4 text-[#141413]">
                      <div>{log.actor_label}</div>
                      <div className="text-[11px] text-[#787870]">IP: {log.actor_ip}</div>
                    </td>
                    <td className="py-3 px-4 text-[#575752] max-w-xs">
                      <code className="text-[11px] text-[#141413] break-all">
                        {JSON.stringify(log.diff_payload)}
                      </code>
                    </td>
                    <td className="py-3 px-4 text-[#575752] whitespace-nowrap">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* OpenVEX & Cosign Verification */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-[#d6d6d0] bg-white p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[#141413]">
              OpenVEX v0.2.0 Feed Preview (/api/v1/vex)
            </h2>
            <div className="flex items-center gap-2">
              <select
                value={selectedVexCve}
                onChange={(e) => setSelectedVexCve(e.target.value)}
                className="px-2.5 py-1 rounded bg-[#f5f5f2] border border-[#d6d6d0] text-xs font-mono text-[#141413]"
              >
                {bundles.map((b) => (
                  <option key={b.cve.cve_id} value={b.cve.cve_id}>
                    {b.cve.cve_id}
                  </option>
                ))}
              </select>
              <button
                onClick={handleCopyVex}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#141413] hover:bg-[#3b82f6] text-xs font-mono text-white cursor-pointer transition-colors"
              >
                {copiedVex ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-[#22b565]" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" /> Copy JSON
                  </>
                )}
              </button>
            </div>
          </div>

          <pre className="rounded-lg bg-[#141413] p-4 text-xs font-mono text-[#e5e5e0] overflow-auto max-h-[340px]">
            {JSON.stringify(openVexDoc, null, 2)}
          </pre>
        </div>

        <div className="rounded-xl border border-[#d6d6d0] bg-white p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-[#22b565]" />
            <h2 className="text-sm font-semibold text-[#141413]">
              CI/CD Client-Side Signature Verification
            </h2>
          </div>
          <p className="text-xs text-[#575752] leading-relaxed">
            Enterprise fleets verify every downloaded script against its detached{" "}
            <code className="font-mono text-[#141413] font-semibold">
              X-PatchPilot-Signature
            </code>{" "}
            header and SHA-256 checksum before execution—zero implicit trust in transport or CDN edge caches.
          </p>
          <pre className="rounded-lg bg-[#141413] p-4 text-xs font-mono text-[#a7f3d0] overflow-x-auto leading-relaxed">
{`# 1. Fetch signed remediation artifact & detached signature
curl -fsSL -D headers.txt \\
  https://edge.patchpilot.io/api/v1/cves/${selectedVexCve}/fix.sh \\
  -o fix.sh

# 2. Extract X-PatchPilot-Signature (Ed25519 / Vault Transit)
SIG=$(grep -i '^x-patchpilot-signature:' headers.txt | awk '{print $2}')

# 3. Verify cryptographic integrity prior to execution
cosign verify-blob \\
  --key https://edge.patchpilot.io/.well-known/patchpilot-kms.pub \\
  --signature "$SIG" \\
  fix.sh && bash fix.sh`}
          </pre>
        </div>
      </section>
    </div>
  );
}
