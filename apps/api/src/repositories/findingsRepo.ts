import type { QueryExecutor } from "../db/pool.js";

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
       f.created_at ASC`,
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
