import type { QueryExecutor } from "../db/pool.js";

export type AuditRunStatus = "queued" | "running" | "completed" | "failed";
export type AuditVerdict = "production_ready" | "fix_required" | "rebuild_recommended";

export interface AuditRunRecord {
  id: string;
  repositoryId: string;
  triggeredBy: string | null;
  commitSha: string | null;
  status: AuditRunStatus;
  riskScore: number | null;
  verdict: AuditVerdict | null;
  summary: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
}

export interface AuditRunWithRepository extends AuditRunRecord {
  repositoryOwner: string;
  repositoryName: string;
  repositoryUrl: string;
  repositoryDefaultBranch: string;
}

export interface CreateAuditRunInput {
  repositoryId: string;
  triggeredBy: string | null;
}

export interface CompleteAuditRunInput {
  commitSha: string | null;
  riskScore: number;
  verdict: AuditVerdict;
  summary: string;
}

interface AuditRunRow {
  id: string;
  repository_id: string;
  triggered_by: string | null;
  commit_sha: string | null;
  status: AuditRunStatus;
  risk_score: number | null;
  verdict: AuditVerdict | null;
  summary: string | null;
  started_at: Date | null;
  completed_at: Date | null;
  created_at: Date;
}

interface AuditRunWithRepoRow extends AuditRunRow {
  repository_owner: string;
  repository_name: string;
  repository_url: string;
  repository_default_branch: string;
}

const AUDIT_RUN_COLUMNS =
  "id, repository_id, triggered_by, commit_sha, status, risk_score, verdict, summary, started_at, completed_at, created_at";

const AUDIT_RUN_JOIN_COLUMNS =
  "ar.id, ar.repository_id, ar.triggered_by, ar.commit_sha, ar.status, ar.risk_score, ar.verdict, ar.summary, ar.started_at, ar.completed_at, ar.created_at";

function toAuditRunRecord(row: AuditRunRow): AuditRunRecord {
  return {
    id: row.id,
    repositoryId: row.repository_id,
    triggeredBy: row.triggered_by,
    commitSha: row.commit_sha,
    status: row.status,
    riskScore: row.risk_score === null ? null : Number(row.risk_score),
    verdict: row.verdict,
    summary: row.summary,
    startedAt: row.started_at,
    completedAt: row.completed_at,
    createdAt: row.created_at,
  };
}

function toAuditRunWithRepository(row: AuditRunWithRepoRow): AuditRunWithRepository {
  return {
    ...toAuditRunRecord(row),
    repositoryOwner: row.repository_owner,
    repositoryName: row.repository_name,
    repositoryUrl: row.repository_url,
    repositoryDefaultBranch: row.repository_default_branch,
  };
}

/**
 * Create a newly queued audit run for a repository.
 */
export async function createQueuedAuditRun(
  db: QueryExecutor,
  input: CreateAuditRunInput,
): Promise<AuditRunRecord> {
  const result = await db.query<AuditRunRow>(
    `INSERT INTO audit_runs (repository_id, triggered_by, status)
     VALUES ($1, $2, 'queued')
     RETURNING ${AUDIT_RUN_COLUMNS}`,
    [input.repositoryId, input.triggeredBy],
  );
  return toAuditRunRecord(result.rows[0]);
}

/**
 * Claim a queued audit run and transition it to running.
 */
export async function markAuditRunRunning(
  db: QueryExecutor,
  auditRunId: string,
): Promise<AuditRunRecord | null> {
  const result = await db.query<AuditRunRow>(
    `UPDATE audit_runs
     SET status = 'running',
         started_at = COALESCE(started_at, NOW())
     WHERE id = $1 AND status = 'queued'
     RETURNING ${AUDIT_RUN_COLUMNS}`,
    [auditRunId],
  );
  return result.rows[0] ? toAuditRunRecord(result.rows[0]) : null;
}

/**
 * Persist terminal completed state and scoring summary on an audit run.
 */
export async function markAuditRunCompleted(
  db: QueryExecutor,
  auditRunId: string,
  input: CompleteAuditRunInput,
): Promise<AuditRunRecord | null> {
  const clampedScore = Math.max(0, Math.min(100, Math.round(input.riskScore)));
  const result = await db.query<AuditRunRow>(
    `UPDATE audit_runs
     SET status = 'completed',
         commit_sha = $2,
         risk_score = $3,
         verdict = $4,
         summary = $5,
         completed_at = NOW()
     WHERE id = $1
     RETURNING ${AUDIT_RUN_COLUMNS}`,
    [auditRunId, input.commitSha, clampedScore, input.verdict, input.summary],
  );
  return result.rows[0] ? toAuditRunRecord(result.rows[0]) : null;
}

/**
 * Mark an audit run as failed with a non-sensitive diagnostic summary.
 */
export async function markAuditRunFailed(
  db: QueryExecutor,
  auditRunId: string,
  errorSummary: string,
): Promise<AuditRunRecord | null> {
  const result = await db.query<AuditRunRow>(
    `UPDATE audit_runs
     SET status = 'failed',
         summary = $2,
         completed_at = NOW()
     WHERE id = $1
     RETURNING ${AUDIT_RUN_COLUMNS}`,
    [auditRunId, errorSummary.slice(0, 1000)],
  );
  return result.rows[0] ? toAuditRunRecord(result.rows[0]) : null;
}

/**
 * List audit runs for a repository owned by the specified user, newest first.
 */
export async function listAuditRunsByRepositoryForUser(
  db: QueryExecutor,
  repositoryId: string,
  userId: string,
  limit: number = 25,
): Promise<AuditRunRecord[]> {
  const clampedLimit = Math.max(1, Math.min(100, Math.trunc(limit)));
  const result = await db.query<AuditRunRow>(
    `SELECT ${AUDIT_RUN_JOIN_COLUMNS}
     FROM audit_runs ar
     INNER JOIN repositories r ON r.id = ar.repository_id
     WHERE ar.repository_id = $1 AND r.user_id = $2
     ORDER BY ar.created_at DESC
     LIMIT $3`,
    [repositoryId, userId, clampedLimit],
  );
  return result.rows.map(toAuditRunRecord);
}

/**
 * Fetch an audit run with repository details only if owned by the specified user.
 */
export async function findAuditRunByIdForUser(
  db: QueryExecutor,
  auditRunId: string,
  userId: string,
): Promise<AuditRunWithRepository | null> {
  const result = await db.query<AuditRunWithRepoRow>(
    `SELECT ${AUDIT_RUN_JOIN_COLUMNS},
            r.owner AS repository_owner,
            r.name AS repository_name,
            r.github_repo_url AS repository_url,
            r.default_branch AS repository_default_branch
     FROM audit_runs ar
     INNER JOIN repositories r ON r.id = ar.repository_id
     WHERE ar.id = $1 AND r.user_id = $2`,
    [auditRunId, userId],
  );
  return result.rows[0] ? toAuditRunWithRepository(result.rows[0]) : null;
}
