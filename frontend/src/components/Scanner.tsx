"use client";

import { useRef, useState } from "react";
import { streamScan } from "@/lib/stream";
import type { AIResult, ModuleResult, ScanReport } from "@/lib/types";
import { MODULE_LABELS } from "@/lib/types";
import { AIPanel, FindingsList, ResultHero } from "./Results";

type Phase = "idle" | "scanning" | "done" | "error";

export default function Scanner() {
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [useAI, setUseAI] = useState(true);
  const [phase, setPhase] = useState<Phase>("idle");
  const [modules, setModules] = useState<string[]>([]);
  const [finished, setFinished] = useState<Record<string, ModuleResult>>({});
  const [report, setReport] = useState<ScanReport | null>(null);
  const [ai, setAI] = useState<AIResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    if (!url.trim() || !authorized || phase === "scanning") return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setPhase("scanning");
    setModules([]);
    setFinished({});
    setReport(null);
    setAI(null);
    setError(null);
    try {
      for await (const ev of streamScan(url.trim(), useAI, ctrl.signal)) {
        switch (ev.event) {
          case "start":
            setModules(ev.data.modules);
            break;
          case "module":
            setFinished((prev) => ({ ...prev, [ev.data.module]: ev.data }));
            break;
          case "report":
            setReport(ev.data);
            break;
          case "ai":
            setAI(ev.data);
            break;
          case "error":
            setError(ev.data.detail);
            setPhase("error");
            return;
          case "done":
            setPhase("done");
            return;
        }
      }
      setPhase("done");
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      setError("Could not reach the scanner backend. Is it running on port 8000?");
      setPhase("error");
    }
  }

  const scanning = phase === "scanning";
  const aiPending = scanning && useAI && !!report && !ai;

  return (
    <div className="space-y-8">
      <form onSubmit={run} className="space-y-3">
        <label htmlFor="url" className="sr-only">Website URL</label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            id="url"
            type="text"
            inputMode="url"
            autoComplete="url"
            placeholder="yourwebsite.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={scanning}
            className="flex-1 rounded-xl border border-zinc-700 bg-zinc-900 px-4 py-3 text-lg outline-none placeholder:text-zinc-600 focus:border-violet-500 focus:ring-2 focus:ring-violet-500/30 disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={scanning || !authorized || !url.trim()}
            className="rounded-xl bg-violet-600 px-6 py-3 text-lg font-semibold text-white transition hover:bg-violet-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {scanning ? "Scanning…" : "Scan"}
          </button>
        </div>
        <div className="flex flex-col gap-2 text-sm text-zinc-400 sm:flex-row sm:gap-6">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)}
              disabled={scanning} className="accent-violet-500" />
            I own this site or am allowed to test it
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={useAI} onChange={(e) => setUseAI(e.target.checked)}
              disabled={scanning} className="accent-violet-500" />
            Add Claude&apos;s explanation
          </label>
        </div>
      </form>

      {scanning && modules.length > 0 && !report && (
        <section aria-live="polite" className="rounded-2xl border border-zinc-800 bg-zinc-900/60 p-6">
          <p className="mb-4 text-sm text-zinc-400">Running passive checks…</p>
          <ul className="space-y-2">
            {modules.map((m) => {
              const r = finished[m];
              return (
                <li key={m} className="flex items-center gap-3 text-sm">
                  <span className="w-5 text-center" aria-hidden>
                    {!r ? <span className="inline-block h-3 w-3 animate-spin rounded-full border-2 border-zinc-600 border-t-violet-400" />
                      : r.ok ? "✓" : "!"}
                  </span>
                  <span className={r ? "text-zinc-200" : "text-zinc-500"}>{MODULE_LABELS[m] ?? m}</span>
                  {r && (
                    <span className="ml-auto text-xs text-zinc-500">
                      {r.ok ? `${r.findings.length} finding${r.findings.length === 1 ? "" : "s"}` : "couldn't complete"}
                    </span>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {error && (
        <p role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-red-200">{error}</p>
      )}

      {report && (
        <>
          <ResultHero report={report} />
          <AIPanel ai={ai} waiting={aiPending} />
          <FindingsList report={report} />
          <p className="text-xs text-zinc-500">{report.disclaimer}</p>
        </>
      )}
    </div>
  );
}
