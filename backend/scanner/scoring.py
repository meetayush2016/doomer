"""Deterministic scoring: findings -> risk 0-100 -> estimated days until compromise.

The days number is a heuristic for awareness, not a prediction. Tune the constants in
one place here, then re-run the calibration sites.
"""

from __future__ import annotations

import math

from .models import Finding, ModuleResult, Score, Severity

SEVERITY_POINTS = {
    Severity.info: 0.0,
    Severity.low: 2.0,
    Severity.medium: 6.0,
    Severity.high: 15.0,
    Severity.critical: 30.0,
}
SATURATION = 60.0      # points at which risk reaches ~63
MAX_DAYS = 730.0       # a clean site: "2 years+"
DECAY = 0.045          # days = MAX_DAYS * e^(-DECAY * risk)
CAPPED_MIN_RISK = 85   # a capping finding (KEV, exposed secrets) forces at least this risk

TAGLINES = [
    (365, "Fort Knox vibes. An AI attacker would get bored and go somewhere else."),
    (120, "Solid-ish. A patient bot might find a crack eventually."),
    (45, "A few doors are unlocked, and bots check those doors every day."),
    (14, "Yikes. This is on an AI's weekend to-do list."),
    (0, "Already on the menu. Fix the critical items today."),
]


def finding_points(f: Finding) -> float:
    p = SEVERITY_POINTS[f.severity]
    if f.kev:
        return p * 2.0
    if f.epss is not None:
        return p * (1.0 + min(max(f.epss, 0.0), 1.0))
    return p


def grade_for(risk: int) -> str:
    for limit, g in ((10, "A"), (25, "B"), (45, "C"), (65, "D")):
        if risk < limit:
            return g
    return "F"


def compute(modules: list[ModuleResult]) -> Score:
    findings = [f for m in modules for f in m.findings]
    pts = [(finding_points(f), f) for f in findings]
    total = sum(p for p, _ in pts)
    risk = round(100 * (1 - math.exp(-total / SATURATION)))

    caps = [f for f in findings if f.cap_days is not None]
    capper = min(caps, key=lambda f: f.cap_days) if caps else None
    if capper:
        risk = max(risk, CAPPED_MIN_RISK)

    days = MAX_DAYS * math.exp(-DECAY * risk)
    if capper:
        days = min(days, float(capper.cap_days))
    days_est = max(1, round(days))

    failed = [m for m in modules if not m.ok]
    if len(failed) >= 2 or any(m.module in ("headers", "components") for m in failed):
        confidence = "low"
    else:
        confidence = "medium"  # passive scans never earn "high"

    top = sorted((p for p in pts if p[0] > 0), key=lambda p: -p[0])[:3]
    return Score(
        risk=risk,
        grade=grade_for(risk),
        days_estimate=days_est,
        days_low=max(1, round(days_est * 0.6)),
        days_high=max(2, round(days_est * 1.5)),
        confidence=confidence,
        capped_by=capper.title if capper else None,
        tagline=next(t for limit, t in TAGLINES if days_est >= limit),
        top_contributors=[f"{f.title} (+{p:.0f} pts)" for p, f in top],
    )
