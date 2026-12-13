"use client";

import { useId } from "react";

interface PatchPilotLogoProps {
  className?: string;
}

/** Frosted Prism emblem: outer frosted Zero ring + Dual-Tone MicroVM Check Shield. */
export function PatchPilotLogo({ className = "w-8 h-8" }: PatchPilotLogoProps) {
  const uid = useId().replace(/:/g, "");
  const auraId = `pp-aura-${uid}`;
  const ringId = `pp-ring-${uid}`;
  const orangeId = `pp-orange-${uid}`;

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-hidden="true"
      xmlns="http://www.w3.org/2000/svg"
    >
      <defs>
        <radialGradient id={auraId} cx="68%" cy="32%" r="65%">
          <stop offset="0%" stopColor="#f26430" stopOpacity="0.52" />
          <stop offset="50%" stopColor="#f4b728" stopOpacity="0.18" />
          <stop offset="100%" stopColor="#141413" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={ringId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.98" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0.52" />
        </linearGradient>
        <linearGradient id={orangeId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#ff8b59" />
          <stop offset="100%" stopColor="#f26430" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="15" fill="#141413" />
      <rect width="64" height="64" rx="15" fill={`url(#${auraId})`} />
      <rect
        x="1.2"
        y="1.2"
        width="61.6"
        height="61.6"
        rx="14"
        stroke="#ffffff"
        strokeOpacity="0.2"
        strokeWidth="1.2"
      />
      <ellipse
        cx="32"
        cy="32"
        rx="20"
        ry="22"
        fill="#ffffff"
        fillOpacity="0.06"
        stroke={`url(#${ringId})`}
        strokeWidth="5"
      />
      <path
        d="M32 18 L43.5 22 V31 C43.5 38.2 38.5 43.2 32 45.5 C25.5 43.2 20.5 38.2 20.5 31 V22 Z"
        fill="#fafaf7"
        fillOpacity="0.88"
      />
      <path
        d="M32 18 L43.5 22 V31 C43.5 38.2 38.5 43.2 32 45.5 Z"
        fill={`url(#${orangeId})`}
        fillOpacity="0.92"
      />
      <path
        d="M22 23.5 Q32 27 42 22.5"
        stroke="#ffffff"
        strokeOpacity="0.65"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <polyline
        points="26.5,32 30.5,36 38.5,27"
        stroke="#141413"
        strokeWidth="3.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="38.5" cy="27" r="2.4" fill="#22b565" />
    </svg>
  );
}
