// Mirrors backend/scanner/models.py and backend/scanner/ai.py

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  id: string;
  module: string;
  title: string;
  severity: Severity;
  description: string;
  evidence: string | null;
  fix: string | null;
  cves: string[];
  epss: number | null;
  kev: boolean;
  cap_days: number | null;
}

export interface ModuleResult {
  module: string;
  ok: boolean;
  error: string | null;
  duration_ms: number;
  findings: Finding[];
  facts: Record<string, unknown>;
}

export interface Score {
  risk: number;
  grade: string;
  days_estimate: number;
  days_low: number;
  days_high: number;
  confidence: string;
  capped_by: string | null;
  tagline: string;
  top_contributors: string[];
}

export interface ScanReport {
  target: string;
  final_url: string | null;
  host: string;
  ip_addresses: string[];
  started_at: string;
  duration_ms: number;
  mode: string;
  requests_made: number;
  modules: ModuleResult[];
  score: Score;
  disclaimer: string;
}

export interface AttackChain {
  title: string;
  likelihood: "low" | "medium" | "high";
  narrative: string;
  finding_ids: string[];
}

export interface Fix {
  priority: number;
  title: string;
  why: string;
  how: string;
  effort: "minutes" | "hours" | "days";
  finding_ids: string[];
}

export interface AIExplanation {
  headline: string;
  summary: string;
  attacker_view: string;
  attack_chains: AttackChain[];
  fixes: Fix[];
  good_news: string[];
}

export interface AIResult {
  model: string;
  explanation: AIExplanation | null;
  error: string | null;
  fell_back: boolean;
}

export type StreamEvent =
  | { event: "start"; data: { url: string; modules: string[] } }
  | { event: "module"; data: ModuleResult }
  | { event: "report"; data: ScanReport }
  | { event: "ai"; data: AIResult }
  | { event: "error"; data: { kind: string; detail: string } }
  | { event: "done"; data: Record<string, never> };

export const MODULE_LABELS: Record<string, string> = {
  tls: "Encryption (TLS)",
  headers: "Security headers & cookies",
  components: "Software versions & known CVEs",
  exposure: "Exposed files",
  email_dns: "Email spoofing protection",
  intel: "Internet exposure (Shodan)",
};
