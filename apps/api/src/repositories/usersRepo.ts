import type { QueryExecutor } from "../db/pool.js";

export interface UserRecord {
  id: string;
  githubId: number | null;
  username: string;
  email: string | null;
  avatarUrl: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface UpsertGitHubUserInput {
  githubId: number;
  username: string;
  email: string | null;
  avatarUrl: string | null;
}

interface UserRow {
  id: string;
  github_id: string | number | null;
  username: string;
  email: string | null;
  avatar_url: string | null;
  created_at: Date;
  updated_at: Date;
}

const USER_COLUMNS =
  "id, github_id, username, email, avatar_url, created_at, updated_at";

function toUserRecord(row: UserRow): UserRecord {
  return {
    id: row.id,
    githubId: row.github_id === null ? null : Number(row.github_id),
    username: row.username,
    email: row.email,
    avatarUrl: row.avatar_url,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Create or update a user record from a GitHub OAuth profile.
 */
export async function upsertGitHubUser(
  db: QueryExecutor,
  input: UpsertGitHubUserInput,
): Promise<UserRecord> {
  const result = await db.query<UserRow>(
    `INSERT INTO users (github_id, username, email, avatar_url)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (github_id) DO UPDATE SET
       username = EXCLUDED.username,
       email = EXCLUDED.email,
       avatar_url = EXCLUDED.avatar_url,
       updated_at = NOW()
     RETURNING ${USER_COLUMNS}`,
    [input.githubId, input.username, input.email, input.avatarUrl],
  );
  return toUserRecord(result.rows[0]);
}

/**
 * Fetch a user by internal UUID, or null when not found.
 */
export async function findUserById(
  db: QueryExecutor,
  userId: string,
): Promise<UserRecord | null> {
  const result = await db.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users WHERE id = $1`,
    [userId],
  );
  return result.rows[0] ? toUserRecord(result.rows[0]) : null;
}
