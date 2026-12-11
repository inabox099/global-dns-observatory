export type HealthStatus = "pass" | "warning" | "fail" | "inconclusive" | "not_tested";
export interface HealthCheck {
  id: string; title: string; group: string; status: HealthStatus; reason: string; evidence: string[];
}
export const HEALTH_LABELS: Record<HealthStatus, string> = {
  pass: "Observed pass", warning: "Warning", fail: "Failed", inconclusive: "Inconclusive", not_tested: "Not tested",
};
const PLANS: Record<string, string> = {
  BASIC: "Basic", DELEGATION: "Delegation", CONNECTIVITY: "Connectivity", CONSISTENCY: "Consistency",
  NAMESERVER: "Nameserver", ADDRESS: "Address", DNSSEC: "DNSSEC",
};
export const GROUPS = Object.values(PLANS);

export type ScoreLevel = "good" | "fair" | "poor" | "bad" | "unknown";
export interface HealthScore {
  score: number | null; grade: string; level: ScoreLevel;
  pass: number; warning: number; fail: number; inconclusive: number; notTested: number;
  /** Share of applicable (not "not tested") checks that reached a pass, warning or fail verdict. */
  coverage: number | null;
}
/** Failed checks weigh three times a pass, warnings earn half a point; inconclusive and not tested are excluded. */
export const SCORE_FORMULA = "100 × (passes + ½ × warnings) ÷ (passes + warnings + 3 × failures)";

export function specification(id: string) {
  const prefix = id.replace(/\d+$/, "");
  return `https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/${PLANS[prefix]}-TP/${id.toLowerCase()}.md`;
}

/** Zone health as computed by the explorer API (apps/explorer_api/health.py is the source of truth). */
export interface ZoneHealth {
  checks: HealthCheck[]; counts: Record<HealthStatus, number>; headline: string;
  severity: "fail" | "warning" | "neutral"; score: HealthScore;
  groups: ({group: string} & HealthScore)[]; bogus: boolean; endpoints: number; sampled: number;
}
