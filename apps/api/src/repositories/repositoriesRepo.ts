import type { QueryExecutor } from "../db/pool.js";

export interface RepositoryRecord {
  id: string;
  userId: string;
  githubRepoUrl: string;
  owner: string;
  name: string;
  defaultBranch: string;
  createdAt: Date;
}

export interface UpsertRepositoryInput {
  userId: string;
  githubRepoUrl: string;
  owner: string;
  name: string;
  defaultBranch?: string;
}

interface RepositoryRow {
  id: string;
  user_id: string;
  github_repo_url: string;
  owner: string;
  name: string;
  default_branch: string;
  created_at: Date;
}

const REPO_COLUMNS =
  "id, user_id, github_repo_url, owner, name, default_branch, created_at";

function toRepositoryRecord(row: RepositoryRow): RepositoryRecord {
  return {
    id: row.id,
    userId: row.user_id,
    githubRepoUrl: row.github_repo_url,
    owner: row.owner,
    name: row.name,
    defaultBranch: row.default_branch,
    createdAt: row.created_at,
  };
}

/**
 * Register or update a GitHub repository owned by a user.
 */
export async function upsertRepository(
  db: QueryExecutor,
  input: UpsertRepositoryInput,
): Promise<RepositoryRecord> {
  const explicitBranch = input.defaultBranch ?? null;
  const result = await db.query<RepositoryRow>(
    `INSERT INTO repositories (user_id, github_repo_url, owner, name, default_branch)
     VALUES ($1, $2, $3, $4, COALESCE($5, 'main'))
     ON CONFLICT (user_id, owner, name) DO UPDATE SET
       github_repo_url = EXCLUDED.github_repo_url,
       default_branch = COALESCE($5, repositories.default_branch)
     RETURNING ${REPO_COLUMNS}`,
    [input.userId, input.githubRepoUrl, input.owner, input.name, explicitBranch],
  );
  return toRepositoryRecord(result.rows[0]);
}

/**
 * List repositories registered by the given user, newest first.
 */
export async function listRepositoriesByUser(
  db: QueryExecutor,
  userId: string,
): Promise<RepositoryRecord[]> {
  const result = await db.query<RepositoryRow>(
    `SELECT ${REPO_COLUMNS}
     FROM repositories
     WHERE user_id = $1
     ORDER BY created_at DESC`,
    [userId],
  );
  return result.rows.map(toRepositoryRecord);
}

/**
 * Fetch a repository only if it belongs to the specified user.
 */
export async function findRepositoryByIdForUser(
  db: QueryExecutor,
  repositoryId: string,
  userId: string,
): Promise<RepositoryRecord | null> {
  const result = await db.query<RepositoryRow>(
    `SELECT ${REPO_COLUMNS}
     FROM repositories
     WHERE id = $1 AND user_id = $2`,
    [repositoryId, userId],
  );
  return result.rows[0] ? toRepositoryRecord(result.rows[0]) : null;
}

/**
 * Find all connected repository registrations matching an owner/name pair.
 */
export async function listRepositoriesByOwnerAndName(
  db: QueryExecutor,
  owner: string,
  name: string,
): Promise<RepositoryRecord[]> {
  const result = await db.query<RepositoryRow>(
    `SELECT ${REPO_COLUMNS}
     FROM repositories
     WHERE LOWER(owner) = LOWER($1) AND LOWER(name) = LOWER($2)
     ORDER BY created_at DESC`,
    [owner, name],
  );
  return result.rows.map(toRepositoryRecord);
}
