import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadEnv } from "../config/env.js";
import { closePool, createPool, type QueryExecutor } from "./pool.js";

const DEFAULT_MIGRATIONS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../../db/migrations",
);

/**
 * Ensure the schema_migrations tracking table exists.
 */
async function ensureMigrationsTable(db: QueryExecutor): Promise<void> {
  await db.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

/**
 * Return filenames of already-applied SQL migrations.
 */
async function getAppliedMigrations(db: QueryExecutor): Promise<Set<string>> {
  const result = await db.query<{ filename: string }>(
    "SELECT filename FROM schema_migrations ORDER BY filename ASC",
  );
  return new Set(result.rows.map((row) => row.filename));
}

/**
 * Apply pending `.sql` migrations in lexicographical order inside per-file transactions.
 */
export async function runMigrations(
  db: QueryExecutor,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR,
): Promise<string[]> {
  await ensureMigrationsTable(db);

  const entries = await fs.readdir(migrationsDir, { withFileTypes: true });
  const sqlFiles = entries
    .filter((entry) => entry.isFile() && entry.name.endsWith(".sql"))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b));

  const applied = await getAppliedMigrations(db);
  const newlyApplied: string[] = [];

  for (const filename of sqlFiles) {
    if (applied.has(filename)) {
      continue;
    }

    const sql = await fs.readFile(path.join(migrationsDir, filename), "utf8");
    await db.query("BEGIN");
    try {
      await db.query(sql);
      await db.query("INSERT INTO schema_migrations (filename) VALUES ($1)", [
        filename,
      ]);
      await db.query("COMMIT");
      newlyApplied.push(filename);
    } catch (error) {
      await db.query("ROLLBACK");
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(`Migration failed (${filename}): ${message}`);
    }
  }

  return newlyApplied;
}

async function runCli(): Promise<void> {
  const env = loadEnv();
  const pool = createPool(env.DATABASE_URL);
  const client = await pool.connect();

  try {
    const applied = await runMigrations(client);
    if (applied.length === 0) {
      console.log("[prodvet-migrate] database schema is up to date.");
    } else {
      console.log(`[prodvet-migrate] applied: ${applied.join(", ")}`);
    }
  } finally {
    client.release();
    await closePool(pool);
  }
}

const isDirectExecution =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  runCli().catch((err) => {
    console.error("[prodvet-migrate] failed:", err);
    process.exit(1);
  });
}
