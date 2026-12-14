import { Pool, type QueryResult, type QueryResultRow } from "pg";

/**
 * Minimal query interface shared by pg.Pool, pg.PoolClient, and test doubles.
 */
export interface QueryExecutor {
  query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    params?: readonly unknown[],
  ): Promise<QueryResult<T>>;
}

/**
 * Create a PostgreSQL connection pool for the API gateway.
 */
export function createPool(databaseUrl: string): Pool {
  return new Pool({
    connectionString: databaseUrl,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
}

/**
 * Check whether PostgreSQL accepts queries.
 */
export async function checkDatabaseReady(db: QueryExecutor): Promise<boolean> {
  try {
    await db.query("SELECT 1");
    return true;
  } catch {
    return false;
  }
}

/**
 * Gracefully drain and close the PostgreSQL pool.
 */
export async function closePool(pool: Pool): Promise<void> {
  await pool.end();
}
