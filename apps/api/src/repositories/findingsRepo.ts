import type { QueryExecutor } from "../db/pool.js";
import type { AuditVerdict } from "./auditRunsRepo.js";

export type FindingCategory =
  "secrets" | "auth" | "database" | "config" | "dependencies" | "architecture";

export type FindingSeverity = "critical" | "high" | "medium" | "low";

export type FindingStatus = "open" | "acknowledged" | "fixed" | "false_positive";

export interface FindingRecord {
  id: string;
  auditRunId: string;
  ruleId: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  description: string;
  filePath: string;
  lineNumber: number | null;
  evidenceRedacted: string | null;
  remediation: string;
  status: FindingStatus;
  createdAt: Date;
}

export interface CreateFindingInput {
  ruleId: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  description: string;
  filePath: string;
  lineNumber: number | null;
  evidenceRedacted: string | null;
  remediation: string;
}

export interface FindingSeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export type CategoryScoreStatus = "pass" | "warn" | "fail";

export interface CategoryScoreRecord {
  category: FindingCategory;
  findingCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  weightedPoints: number;
  riskScore: number;
  status: CategoryScoreStatus;
}

export interface AuditScoreProjection {
  activeRiskScore: number;
  projectedVerdict: AuditVerdict;
  openFindingCount: number;
  resolvedFindingCount: number;
  verdictRationale: string[];
}

interface FindingRow {
  id: string;
  audit_run_id: string;
  rule_id: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  description: string;
  file_path: string;
  line_number: number | null;
  evidence_redacted: string | null;
  remediation: string;
  status: FindingStatus;
  created_at: Date;
}

const FINDING_COLUMNS =
  "id, audit_run_id, rule_id, category, severity, title, description, file_path, line_number, evidence_redacted, remediation, status, created_at";

const FINDING_JOIN_COLUMNS =
  "f.id, f.audit_run_id, f.rule_id, f.category, f.severity, f.title, f.description, f.file_path, f.line_number, f.evidence_redacted, f.remediation, f.status, f.created_at";

const INSERT_BATCH_SIZE = 200;

function toFindingRecord(row: FindingRow): FindingRecord {
  return {
    id: row.id,
    auditRunId: row.audit_run_id,
    ruleId: row.rule_id,
    category: row.category,
    severity: row.severity,
    title: row.title,
    description: row.description,
    filePath: row.file_path,
    lineNumber: row.line_number === null ? null : Number(row.line_number),
    evidenceRedacted: row.evidence_redacted,
    remediation: row.remediation,
    status: row.status,
    createdAt: row.created_at,
  };
}

/**
 * Persist findings for an audit run in bounded parameterized batches.
 */
export async function insertFindingsForAuditRun(
  db: QueryExecutor,
  auditRunId: string,
  findings: readonly CreateFindingInput[],
): Promise<FindingRecord[]> {
  if (findings.length === 0) {
    return [];
  }

  const inserted: FindingRecord[] = [];
  for (let offset = 0; offset < findings.length; offset += INSERT_BATCH_SIZE) {
    const chunk = findings.slice(offset, offset + INSERT_BATCH_SIZE);
    const valuesClauses: string[] = [];
    const params: unknown[] = [];

    for (const item of chunk) {
      const base = params.length;
      valuesClauses.push(
        `($${base + 1}, $${base + 2}, $${base + 3}, $${base + 4}, $${base + 5}, $${base + 6}, $${base + 7}, $${base + 8}, $${base + 9}, $${base + 10})`,
      );
      params.push(
        auditRunId,
        item.ruleId,
        item.category,
        item.severity,
        item.title,
        item.description,
        item.filePath,
        item.lineNumber,
        item.evidenceRedacted,
        item.remediation,
      );
    }

    const result = await db.query<FindingRow>(
      `INSERT INTO findings (
         audit_run_id,
         rule_id,
         category,
         severity,
         title,
         description,
         file_path,
         line_number,
         evidence_redacted,
         remediation
       )
       VALUES ${valuesClauses.join(", ")}
       RETURNING ${FINDING_COLUMNS}`,
      params,
    );

    inserted.push(...result.rows.map(toFindingRecord));
  }

  return inserted;
}

/**
 * List findings for an audit run owned by the specified user, ordered by severity.
 */
export async function listFindingsByAuditRunForUser(
  db: QueryExecutor,
  auditRunId: string,
  userId: string,
): Promise<FindingRecord[]> {
  const result = await db.query<FindingRow>(
    `SELECT ${FINDING_JOIN_COLUMNS}
     FROM findings f
     INNER JOIN audit_runs ar ON ar.id = f.audit_run_id
     INNER JOIN repositories r ON r.id = ar.repository_id
     WHERE f.audit_run_id = $1 AND r.user_id = $2
     ORDER BY
       CASE f.severity
         WHEN 'critical' THEN 1
         WHEN 'high' THEN 2
         WHEN 'medium' THEN 3
         ELSE 4
       END ASC,
       f.file_path ASC,
       f.line_number ASC NULLS LAST,
       f.created_at ASC,
       f.id ASC`,
    [auditRunId, userId],
  );
  return result.rows.map(toFindingRecord);
}

/**
 * Update triage status of a finding only when owned by the specified user.
 */
export async function updateFindingStatusForUser(
  db: QueryExecutor,
  findingId: string,
  userId: string,
  status: FindingStatus,
): Promise<FindingRecord | null> {
  const result = await db.query<FindingRow>(
    `UPDATE findings f
     SET status = $3
     FROM audit_runs ar
     INNER JOIN repositories r ON r.id = ar.repository_id
     WHERE f.id = $1
       AND f.audit_run_id = ar.id
       AND r.user_id = $2
     RETURNING ${FINDING_JOIN_COLUMNS}`,
    [findingId, userId, status],
  );
  return result.rows[0] ? toFindingRecord(result.rows[0]) : null;
}

/**
 * Aggregate finding counts by severity.
 */
export function summarizeFindingSeverities(
  findings: readonly Pick<FindingRecord, "severity">[],
): FindingSeverityBreakdown {
  const breakdown: FindingSeverityBreakdown = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: findings.length,
  };

  for (const finding of findings) {
    breakdown[finding.severity] += 1;
  }

  return breakdown;
}

const CATEGORY_ORDER: readonly FindingCategory[] = [
  "secrets",
  "auth",
  "database",
  "config",
  "dependencies",
  "architecture",
];

const SEVERITY_WEIGHTS: Record<FindingSeverity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
};

const CATEGORY_MULTIPLIER_BPS: Record<FindingCategory, number> = {
  secrets: 135,
  auth: 125,
  database: 125,
  architecture: 110,
  config: 100,
  dependencies: 90,
};

function roundHalfUpHundredths(scaledPoints: number): number {
  return Math.floor((scaledPoints + 50) / 100);
}

const REBUILD_RISK_SCORE_THRESHOLD = 60;
const REBUILD_CRITICAL_COUNT_THRESHOLD = 2;
const MULTI_DOMAIN_PENALTY_MIN_CATEGORIES = 3;
const MULTI_DOMAIN_PENALTY_POINTS = 10;

/**
 * Compute per-category weighted scores matching the Python scanner scoring rubric.
 */
export function summarizeFindingsByCategory(
  findings: readonly Pick<FindingRecord, "category" | "severity">[],
): CategoryScoreRecord[] {
  const buckets = new Map<
    FindingCategory,
    Array<Pick<FindingRecord, "category" | "severity">>
  >();
  for (const category of CATEGORY_ORDER) {
    buckets.set(category, []);
  }
  for (const finding of findings) {
    buckets.get(finding.category)?.push(finding);
  }

  return CATEGORY_ORDER.map((category) => {
    const items = buckets.get(category) ?? [];
    const counts = summarizeFindingSeverities(items);
    const multiplierBps = CATEGORY_MULTIPLIER_BPS[category];
    const weightedPoints = roundHalfUpHundredths(
      items.reduce(
        (total, item) => total + SEVERITY_WEIGHTS[item.severity] * multiplierBps,
        0,
      ),
    );
    const riskScore = Math.min(100, weightedPoints);

    let status: CategoryScoreStatus = "pass";
    if (counts.critical > 0 || riskScore >= 40) {
      status = "fail";
    } else if (items.length > 0) {
      status = "warn";
    }

    return {
      category,
      findingCount: items.length,
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      weightedPoints,
      riskScore,
      status,
    };
  });
}

/**
 * Compute live Fix-or-Rebuild projection across unresolved (`open` / `acknowledged`) findings.
 */
export function computeAuditScoreProjection(
  findings: readonly Pick<FindingRecord, "category" | "severity" | "status">[],
): AuditScoreProjection {
  const activeFindings = findings.filter(
    (item) => item.status === "open" || item.status === "acknowledged",
  );
  const resolvedFindingCount = findings.length - activeFindings.length;

  if (activeFindings.length === 0) {
    return {
      activeRiskScore: 0,
      projectedVerdict: "production_ready",
      openFindingCount: 0,
      resolvedFindingCount,
      verdictRationale:
        resolvedFindingCount > 0
          ? [
              `All ${resolvedFindingCount} reported findings have been marked fixed or false positive.`,
            ]
          : ["No security or configuration findings were detected across scanned files."],
    };
  }

  const counts = summarizeFindingSeverities(activeFindings);
  const categories = summarizeFindingsByCategory(activeFindings);
  const failingCategories = categories.filter((c) => c.findingCount > 0).length;

  const rawScaled = activeFindings.reduce(
    (sum, item) =>
      sum + SEVERITY_WEIGHTS[item.severity] * CATEGORY_MULTIPLIER_BPS[item.category],
    0,
  );
  const hasSevere = counts.critical > 0 || counts.high > 0;
  const systemicPenalty =
    failingCategories >= MULTI_DOMAIN_PENALTY_MIN_CATEGORIES && hasSevere
      ? MULTI_DOMAIN_PENALTY_POINTS
      : 0;

  const activeRiskScore = Math.min(
    100,
    roundHalfUpHundredths(rawScaled + systemicPenalty * 100),
  );

  let projectedVerdict: AuditVerdict = "fix_required";
  if (
    activeRiskScore >= REBUILD_RISK_SCORE_THRESHOLD ||
    counts.critical >= REBUILD_CRITICAL_COUNT_THRESHOLD ||
    (counts.critical >= 1 && failingCategories >= MULTI_DOMAIN_PENALTY_MIN_CATEGORIES)
  ) {
    projectedVerdict = "rebuild_recommended";
  }

  const verdictRationale: string[] = [
    `${activeFindings.length} active findings across ${failingCategories} security domains (active risk score ${activeRiskScore}/100).`,
  ];

  if (counts.critical >= REBUILD_CRITICAL_COUNT_THRESHOLD) {
    verdictRationale.push(
      `${counts.critical} critical-severity findings meet or exceed the critical rebuild limit (${REBUILD_CRITICAL_COUNT_THRESHOLD}).`,
    );
  } else if (activeRiskScore >= REBUILD_RISK_SCORE_THRESHOLD) {
    verdictRationale.push(
      `Weighted risk score (${activeRiskScore}/100) meets or exceeds the rebuild threshold (${REBUILD_RISK_SCORE_THRESHOLD}).`,
    );
  } else if (
    counts.critical >= 1 &&
    failingCategories >= MULTI_DOMAIN_PENALTY_MIN_CATEGORIES
  ) {
    verdictRationale.push(
      `Critical finding compounded by multi-domain exposure across ${failingCategories} categories triggers rebuild recommendation.`,
    );
  } else {
    verdictRationale.push(
      "Active risk remains below rebuild thresholds; resolve remaining findings before production deployment.",
    );
  }

  const topCategories = categories
    .filter((cat) => cat.findingCount > 0)
    .sort(
      (a, b) =>
        b.riskScore - a.riskScore ||
        b.findingCount - a.findingCount ||
        a.category.localeCompare(b.category),
    )
    .slice(0, 2);

  for (const cat of topCategories) {
    verdictRationale.push(
      `Elevated risk in ${cat.category} (${cat.riskScore}/100: ${cat.critical} critical, ${cat.high} high, ${cat.medium} medium, ${cat.low} low).`,
    );
  }

  return {
    activeRiskScore,
    projectedVerdict,
    openFindingCount: activeFindings.length,
    resolvedFindingCount,
    verdictRationale,
  };
}
