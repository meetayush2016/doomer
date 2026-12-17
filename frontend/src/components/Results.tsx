"use client";

import { useState } from "react";
import type { AIResult, Finding, ScanReport } from "@/lib/types";
import { MODULE_LABELS } from "@/lib/types";
import { RiskGauge, SEVERITY_ORDER, SeverityBadge, gradeColor, useCountUp } from "./ui";

export function ResultHero({ report }: { report: ScanReport }) {
  const s = report.score;
  const days = useCountUp(s.days_estimate, 1600, Math.max(s.days_estimate, 730));
  const { text } = gradeColor(s.grade);
  return (
    <section className="rounded-2xl border border-zinc-800 bg-zinc-900/60 p-6 sm:p-8">
      <p className="text-sm text-zinc-400">
        {report.host}
        <span className="text-zinc-600"> · {(report.duration_ms / 1000).toFixed(1)}s · {report.requests_made} requests</span>
      </p>
      <div className="mt-4 flex flex-col gap-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-sm uppercase tracking-widest text-zinc-500">Estimated time until an AI gets in</p>
          <p className="mt-1 font-mono text-6xl font-bold tabular-nums sm:text-7xl">
            <span className={text}>~{days}</span>
            <span className="ml-3 text-3xl text-zinc-400">days</span>
          </p>
          <p className="mt-2 text-sm text-zinc-400">
            Range {s.days_low}–{s.days_high} days · {s.confidence} confidence
          </p>
          <p className="mt-4 text-lg">{s.tagline}</p>
          {s.capped_by && <p className="mt-1 text-sm text-red-300">Capped by: {s.capped_by}</p>}
        </div>
        <RiskGauge risk={s.risk} grade={s.grade} />
      </div>
      {s.top_contributors.length > 0 && (
        <div className="mt-6 border-t border-zinc-800 pt-4">
          <p className="text-xs uppercase tracking-widest text-zinc-500">Biggest factors</p>
          <ul className="mt-2 space-y-1 text-sm text-zinc-300">
            {s.top_contributors.map((c) => (
              <li key={c}>• {c}</li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

function FindingRow({ f }: { f: Finding }) {
  const [open, setOpen] = useState(f.severity === "critical" || f.severity === "high");
  return (
    <li className="rounded-lg border border-zinc-800 bg-zinc-900/40">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-zinc-800/40"
      >
        <SeverityBadge severity={f.severity} />
        <span className="flex-1 text-sm font-medium">{f.title}</span>
        {f.kev && <span className="text-[11px] font-semibold text-red-400">ACTIVELY EXPLOITED</span>}
        <span className="text-zinc-500" aria-hidden>{open ? "−" : "+"}</span>
      </button>
      {open && (
        <div className="space-y-2 border-t border-zinc-800 px-4 py-3 text-sm text-zinc-300">
          <p>{f.description}</p>
          {f.evidence && (
            <p className="break-words font-mono text-xs text-zinc-400">
              <span className="text-zinc-500">evidence: </span>
              {f.evidence}
            </p>
          )}
          {f.cves.length > 0 && (
            <p className="text-xs text-zinc-400">
              {f.cves.length} CVE{f.cves.length > 1 ? "s" : ""}: {f.cves.slice(0, 6).join(", ")}
              {f.cves.length > 6 ? "…" : ""}
              {f.epss != null && ` · max exploit probability ${(f.epss * 100).toFixed(1)}%`}
            </p>
          )}
          {f.fix && (
            <p className="rounded bg-emerald-500/10 px-3 py-2 text-emerald-200">
              <span className="font-semibold">Fix: </span>
              {f.fix}
            </p>
          )}
        </div>
      )}
    </li>
  );
}

export function FindingsList({ report }: { report: ScanReport }) {
  const findings = report.modules
    .flatMap((m) => m.findings)
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  const failed = report.modules.filter((m) => !m.ok);
  return (
    <section>
      <h2 className="mb-3 text-lg font-semibold">Findings ({findings.length})</h2>
      {findings.length === 0 ? (
        <p className="text-zinc-400">Nothing found. Nice.</p>
      ) : (
        <ul className="space-y-2">
          {findings.map((f) => (
            <FindingRow key={f.id} f={f} />
          ))}
        </ul>
      )}
      {failed.length > 0 && (
        <p className="mt-3 text-sm text-amber-300">
          Couldn&apos;t complete: {failed.map((m) => MODULE_LABELS[m.module] ?? m.module).join(", ")}. The
          estimate is less certain.
        </p>
      )}
    </section>
  );
}

export function AIPanel({ ai, waiting }: { ai: AIResult | null; waiting: boolean }) {
  if (waiting && !ai) {
    return (
      <section className="rounded-2xl border border-violet-500/30 bg-violet-500/5 p-6" aria-live="polite">
        <p className="animate-pulse text-violet-200">Claude is reading the findings and thinking like an attacker…</p>
      </section>
    );
  }
  if (!ai) return null;
  if (ai.error || !ai.explanation) {
    return (
      <section className="rounded-2xl border border-zinc-800 p-6 text-sm text-zinc-400">
        AI explanation unavailable: {ai.error}
      </section>
    );
  }
  const e = ai.explanation;
  return (
    <section className="space-y-6 rounded-2xl border border-violet-500/30 bg-violet-500/5 p-6 sm:p-8">
      <div>
        <p className="text-xs uppercase tracking-widest text-violet-300">Claude&apos;s take</p>
        <h2 className="mt-1 text-2xl font-bold">{e.headline}</h2>
        <p className="mt-3 text-zinc-300">{e.summary}</p>
      </div>
      <div>
        <h3 className="font-semibold">What an AI attacker notices first</h3>
        <p className="mt-1 text-zinc-300">{e.attacker_view}</p>
      </div>
      {e.attack_chains.length > 0 && (
        <div>
          <h3 className="font-semibold">Likely attack paths</h3>
          <ul className="mt-2 space-y-3">
            {e.attack_chains.map((c) => (
              <li key={c.title} className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-4">
                <p className="font-medium">
                  {c.title} <span className="text-xs text-zinc-400">· {c.likelihood} likelihood</span>
                </p>
                <p className="mt-1 text-sm text-zinc-300">{c.narrative}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
      {e.fixes.length > 0 && (
        <div>
          <h3 className="font-semibold">Fix in this order</h3>
          <ol className="mt-2 space-y-3">
            {e.fixes.map((f) => (
              <li key={f.priority} className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-4">
                <p className="font-medium">
                  {f.priority}. {f.title} <span className="text-xs text-zinc-400">· {f.effort}</span>
                </p>
                <p className="mt-1 text-sm text-zinc-300">{f.why}</p>
                <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded bg-black/50 p-3 font-mono text-xs text-emerald-200">
                  {f.how}
                </pre>
              </li>
            ))}
          </ol>
        </div>
      )}
      {e.good_news.length > 0 && (
        <div>
          <h3 className="font-semibold">Good news</h3>
          <ul className="mt-2 space-y-1 text-sm text-emerald-300">
            {e.good_news.map((g) => (
              <li key={g}>✓ {g}</li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-xs text-zinc-500">
        Written by {ai.model}
        {ai.fell_back ? " (via fallback model)" : ""}. The AI explains the score; it doesn&apos;t change it.
      </p>
    </section>
  );
}
