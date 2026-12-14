import type { QueryExecutor } from "../db/pool.js";

export interface AuditLogRecord {
  id: string;
  actorUserId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  createdAt: Date;
}

export interface RecordAuditLogInput {
  actorUserId: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
}

interface AuditLogRow {
  id: string;
  actor_user_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  metadata: Record<string, unknown>;
  created_at: Date;
}

const AUDIT_LOG_COLUMNS =
  "id, actor_user_id, action, resource_type, resource_id, metadata, created_at";

function toAuditLogRecord(row: AuditLogRow): AuditLogRecord {
  return {
    id: row.id,
    actorUserId: row.actor_user_id,
    action: row.action,
    resourceType: row.resource_type,
    resourceId: row.resource_id,
    metadata: row.metadata ?? {},
    createdAt: row.created_at,
  };
}

/**
 * Append an immutable security or operational audit event.
 */
export async function recordAuditLog(
  db: QueryExecutor,
  input: RecordAuditLogInput,
): Promise<AuditLogRecord> {
  const result = await db.query<AuditLogRow>(
    `INSERT INTO audit_logs (actor_user_id, action, resource_type, resource_id, metadata)
     VALUES ($1, $2, $3, $4, $5::jsonb)
     RETURNING ${AUDIT_LOG_COLUMNS}`,
    [
      input.actorUserId,
      input.action,
      input.resourceType,
      input.resourceId ?? null,
      JSON.stringify(input.metadata ?? {}),
    ],
  );
  return toAuditLogRecord(result.rows[0]);
}

/**
 * Retrieve recent audit log entries for a specific actor.
 */
export async function listAuditLogsByActor(
  db: QueryExecutor,
  actorUserId: string,
  limit: number = 50,
): Promise<AuditLogRecord[]> {
  const clampedLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
  const result = await db.query<AuditLogRow>(
    `SELECT ${AUDIT_LOG_COLUMNS}
     FROM audit_logs
     WHERE actor_user_id = $1
     ORDER BY created_at DESC
     LIMIT $2`,
    [actorUserId, clampedLimit],
  );
  return result.rows.map(toAuditLogRecord);
}
