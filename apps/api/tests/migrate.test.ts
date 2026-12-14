import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runMigrations } from "../src/db/migrate.js";
import type { QueryExecutor } from "../src/db/pool.js";

const tempDirs: string[] = [];

async function createTempMigrationsDir(
  files: Record<string, string>,
): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "prodvet-migrations-"));
  tempDirs.push(dir);
  for (const [name, content] of Object.entries(files)) {
    await fs.writeFile(path.join(dir, name), content, "utf8");
  }
  return dir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })),
  );
});

describe("runMigrations", () => {
  it("applies only pending migrations in sorted order", async () => {
    const dir = await createTempMigrationsDir({
      "002_second.sql": "CREATE TABLE t2 (id INT);",
      "001_first.sql": "CREATE TABLE t1 (id INT);",
      "notes.txt": "ignore non-sql files",
    });

    const queries: Array<{ text: string; params?: readonly unknown[] }> = [];
    const db: QueryExecutor = {
      query: async (text, params) => {
        queries.push({ text, params });
        if (text.includes("SELECT filename FROM schema_migrations")) {
          return { rows: [{ filename: "001_first.sql" }], rowCount: 1 } as never;
        }
        return { rows: [], rowCount: 0 } as never;
      },
    };

    const applied = await runMigrations(db, dir);

    expect(applied).toEqual(["002_second.sql"]);
    expect(queries.map((q) => q.text)).toContain("BEGIN");
    expect(queries.map((q) => q.text)).toContain("CREATE TABLE t2 (id INT);");
    expect(queries.map((q) => q.text)).toContain("COMMIT");
    expect(queries.map((q) => q.text)).not.toContain("CREATE TABLE t1 (id INT);");
  });

  it("rolls back and wraps error when a migration fails", async () => {
    const dir = await createTempMigrationsDir({
      "001_broken.sql": "INVALID SQL;",
    });

    const executed: string[] = [];
    const db: QueryExecutor = {
      query: async (text) => {
        executed.push(text);
        if (text.includes("SELECT filename FROM schema_migrations")) {
          return { rows: [], rowCount: 0 } as never;
        }
        if (text === "INVALID SQL;") {
          throw new Error("syntax error");
        }
        return { rows: [], rowCount: 0 } as never;
      },
    };

    await expect(runMigrations(db, dir)).rejects.toThrow(
      "Migration failed (001_broken.sql): syntax error",
    );
    expect(executed).toContain("ROLLBACK");
    expect(executed).not.toContain("COMMIT");
  });
});
