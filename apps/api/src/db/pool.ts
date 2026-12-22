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

export interface TransactionClient extends QueryExecutor {
  release(): void;
}

export interface TransactionalExecutor extends QueryExecutor {
  connect(): Promise<TransactionClient>;
}

function isTransactionalExecutor(db: QueryExecutor): db is TransactionalExecutor {
  return (
    "connect" in db &&
    typeof (db as Partial<TransactionalExecutor>).connect === "function"
  );
}

/**
 * Run a callback inside a PostgreSQL transaction when a Pool-compatible
 * executor is provided, or directly against a simple QueryExecutor in tests.
 */
export async function withTransaction<T>(
  db: QueryExecutor,
  fn: (tx: QueryExecutor) => Promise<T>,
): Promise<T> {
  if (!isTransactionalExecutor(db)) {
    return fn(db);
  }

  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // Preserve the original failure when rollback also errors.
    }
    throw err;
  } finally {
    client.release();
  }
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
