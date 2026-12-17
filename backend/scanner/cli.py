"""Command line: python -m scanner scan https://example.com [--json] [--allow-private]"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap

from .ai import AIResult, explain
from .engine import ScanFailed, scan
from .models import ModuleResult, ScanReport, Severity
from .safety import UnsafeTarget

COLORS = {
    Severity.critical: "\033[1;97;41m", Severity.high: "\033[1;31m", Severity.medium: "\033[33m",
    Severity.low: "\033[36m", Severity.info: "\033[2m",
}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
ORDER = [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info]


def _c(text: str, code: str, on: bool) -> str:
    return f"{code}{text}{RESET}" if on else text


def render(report: ScanReport, color: bool) -> str:
    s = report.score
    lines = [
        "",
        _c(f"  {report.host}", BOLD, color) + _c(f"  ({report.final_url or report.target})", DIM, color),
        "",
        _c(f"  ~{s.days_estimate} days until an AI could likely get in", BOLD, color)
        + f"   (range {s.days_low}-{s.days_high}, {s.confidence} confidence)",
        f"  Risk {s.risk}/100   Grade {_c(s.grade, BOLD, color)}",
        f"  {s.tagline}",
    ]
    if s.capped_by:
        lines.append(f"  Capped by: {s.capped_by}")
    if s.top_contributors:
        lines.append(_c("  Biggest factors: ", DIM, color) + "; ".join(s.top_contributors))
    lines.append("")

    findings = sorted((f for m in report.modules for f in m.findings), key=lambda f: ORDER.index(f.severity))
    for f in findings:
        tag = _c(f" {f.severity.value.upper():8}", COLORS[f.severity], color)
        lines.append(f" {tag} {f.title}")
        if f.severity != Severity.info:
            if f.evidence:
                lines.append(_c(f"            evidence: {f.evidence[:160]}", DIM, color))
            if f.fix:
                lines.append(f"            fix: {f.fix}")
    if not findings:
        lines.append("  No findings.")

    lines.append("")
    for m in report.modules:
        status = "ok" if m.ok else f"FAILED ({m.error})"
        lines.append(_c(f"  [{m.module}] {status}, {m.duration_ms} ms", DIM, color))
    lines.append(_c(f"  {report.requests_made} requests to the target, {report.duration_ms / 1000:.1f}s total", DIM, color))
    lines.append(_c(f"  {report.disclaimer}", DIM, color))
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dayshacked", description="Passive website risk scan")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a URL")
    s.add_argument("url")
    s.add_argument("--json", action="store_true", help="Print the full report as JSON")
    s.add_argument("--allow-private", action="store_true",
                   help="Allow localhost/private targets (for your own local test apps only)")
    s.add_argument("--ai", action="store_true",
                   help="Add a Claude-written explanation (needs `ant auth login` or ANTHROPIC_API_KEY)")
    args = p.parse_args(argv)

    color = sys.stdout.isatty() and not args.json

    def progress(m: ModuleResult) -> None:
        mark = "done" if m.ok else "failed"
        print(f"  {m.module:<11} {mark} ({len(m.findings)} findings)", file=sys.stderr)

    try:
        print(f"Scanning {args.url} ...", file=sys.stderr)
        report = scan(args.url, allow_private=args.allow_private, progress=progress)
    except UnsafeTarget as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    except ScanFailed as e:
        print(f"Scan failed: {e}", file=sys.stderr)
        return 3
    ai_result = None
    if args.ai:
        print("  asking Claude for the explanation ...", file=sys.stderr)
        ai_result = explain(report)
    if args.json:
        out = report.model_dump(mode="json")
        if ai_result:
            out["ai"] = ai_result.model_dump(mode="json")
        print(json.dumps(out, indent=2))
    else:
        print(render(report, color))
        if ai_result:
            print(render_ai(ai_result, color))
    return 0


def render_ai(result: AIResult, color: bool) -> str:
    if result.error or not result.explanation:
        return _c(f"  AI explanation unavailable: {result.error}", DIM, color) + "\n"
    e = result.explanation
    lines = [_c("  ── Claude's take " + "─" * 50, BOLD, color), "", _c(f"  {e.headline}", BOLD, color), "",
             *_wrap(e.summary), "", _c("  What an AI attacker notices first", BOLD, color), *_wrap(e.attacker_view)]
    if e.attack_chains:
        lines += ["", _c("  Likely attack paths", BOLD, color)]
        for c in e.attack_chains:
            lines.append(f"  • {c.title} ({c.likelihood} likelihood)")
            lines += _wrap(c.narrative, indent=4)
    if e.fixes:
        lines += ["", _c("  Fix in this order", BOLD, color)]
        for fx in e.fixes:
            lines.append(f"  {fx.priority}. {fx.title}  [{fx.effort}]")
            lines += _wrap(fx.why, indent=5)
            lines += ["     " + ln for ln in fx.how.splitlines()]
    if e.good_news:
        lines += ["", _c("  Good news", BOLD, color)] + [f"  ✓ {g}" for g in e.good_news]
    note = f"  Written by {result.model}" + (" (via fallback model)" if result.fell_back else "")
    lines += ["", _c(note + ". AI text explains the score; it does not change it.", DIM, color), ""]
    return "\n".join(lines)


def _wrap(text: str, indent: int = 2) -> list[str]:
    return textwrap.wrap(text, width=96, initial_indent=" " * indent, subsequent_indent=" " * indent)


if __name__ == "__main__":
    raise SystemExit(main())
