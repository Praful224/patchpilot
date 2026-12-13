import type { Metadata } from "next";
import "./globals.css";
import { PatchPilotProvider } from "@/context/PatchPilotContext";
import { Navbar } from "@/components/Navbar";

export const metadata: Metadata = {
  title: "PatchPilot. | Zero-Trust Vulnerability Intelligence & Verified Remediation",
  description:
    "Package-first vulnerability prioritization, deterministic Jinja2 remediation synthesis, Firecracker MicroVM 4-stage verification, and Cosign KMS signing.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[#f5f5f2] text-[#141413] antialiased font-sans selection:bg-[#f4b728]/40 selection:text-[#141413] relative overflow-x-hidden">
        {/* Ambient top-left gradient wash inspired by editorial risograph poster */}
        <div
          aria-hidden="true"
          className="pointer-events-none fixed -top-40 -left-40 w-[560px] h-[560px] rounded-full opacity-55 blur-3xl z-0"
          style={{
            background:
              "radial-gradient(circle at 45% 45%, #d96aa7 0%, #f26430 42%, #f4b728 76%, transparent 100%)",
          }}
        />
        <PatchPilotProvider>
          <div className="relative z-10 max-w-[1400px] mx-auto px-4 sm:px-8 pt-4 pb-12">
            <div className="bg-[#fafaf7]/90 backdrop-blur-sm border border-[#d6d6d0] shadow-[0_12px_40px_rgba(20,20,19,0.06)] rounded-2xl overflow-hidden">
              <Navbar />
              <main className="px-5 sm:px-10 py-8">{children}</main>
            </div>
          </div>
        </PatchPilotProvider>
      </body>
    </html>
  );
}
