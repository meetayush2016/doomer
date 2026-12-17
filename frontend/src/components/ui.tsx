"use client";

import { useEffect, useState } from "react";
import type { Severity } from "@/lib/types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-red-500/15 text-red-300 ring-1 ring-red-500/40",
  medium: "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/40",
  info: "bg-zinc-500/15 text-zinc-400 ring-1 ring-zinc-500/30",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-block rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${SEVERITY_STYLE[severity]}`}>
      {severity}
    </span>
  );
}

/** Tailwind text/stroke colour for a grade. */
export function gradeColor(grade: string): { text: string; stroke: string } {
  switch (grade) {
    case "A":
      return { text: "text-emerald-400", stroke: "#34d399" };
    case "B":
      return { text: "text-lime-400", stroke: "#a3e635" };
    case "C":
      return { text: "text-amber-400", stroke: "#fbbf24" };
    case "D":
      return { text: "text-orange-400", stroke: "#fb923c" };
    default:
      return { text: "text-red-400", stroke: "#f87171" };
  }
}

/** Animates from 0 (or `from`) to `to` once on mount / change. */
export function useCountUp(to: number, ms = 1400, from = 0): number {
  const [value, setValue] = useState(from);
  useEffect(() => {
    const duration = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : ms;
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const t = duration === 0 ? 1 : Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setValue(Math.round(from + (to - from) * eased));
      if (t < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [to, ms, from]);
  return value;
}

export function RiskGauge({ risk, grade }: { risk: number; grade: string }) {
  const shown = useCountUp(risk, 1200);
  const r = 70;
  const circumference = Math.PI * r;
  const { stroke, text } = gradeColor(grade);
  return (
    <div className="relative w-48" role="img" aria-label={`Risk ${risk} out of 100, grade ${grade}`}>
      <svg viewBox="0 0 180 100" className="w-full">
        <path d="M 20 90 A 70 70 0 0 1 160 90" fill="none" stroke="#27272a" strokeWidth="14" strokeLinecap="round" />
        <path
          d="M 20 90 A 70 70 0 0 1 160 90"
          fill="none"
          stroke={stroke}
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - shown / 100)}
        />
      </svg>
      <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
        <span className={`text-4xl font-bold ${text}`}>{grade}</span>
        <span className="text-xs text-zinc-400">risk {shown}/100</span>
      </div>
    </div>
  );
}
