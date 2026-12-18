import { describe, expect, it } from "vitest";
import type { QueryExecutor } from "../src/db/pool.js";
import {
  listAuditLogsByActor,
  recordAuditLog,
} from "../src/repositories/auditLogsRepo.js";
import {
  findRepositoryByIdForUser,
  listRepositoriesByUser,
  upsertRepository,
} from "../src/repositories/repositoriesRepo.js";
import {
  findEncryptedGitHubTokenByUserId,
  findUserById,
  upsertGitHubUser,
} from "../src/repositories/usersRepo.js";

function createSpyDb(rows: unknown[] = []) {
  const calls: Array<{ text: string; params?: readonly unknown[] }> = [];
  const db: QueryExecutor = {
    query: async (text, params) => {
      calls.push({ text, params });
      return { rows, rowCount: rows.length } as never;
    },
  };
  return { db, calls };
}

describe("usersRepo", () => {
  it("upserts GitHub user with parameterized query and maps fields", async () => {
    const now = new Date();
    const { db, calls } = createSpyDb([
      {
        id: "u-1",
        github_id: "116156711",
        username: "ankit-0903",
        email: "ankit@example.com",
        avatar_url: "https://avatars.example.com/1",
        created_at: now,
        updated_at: now,
      },
    ]);

    const user = await upsertGitHubUser(db, {
      githubId: 116156711,
      username: "ankit-0903",
      email: "ankit@example.com",
      avatarUrl: "https://avatars.example.com/1",
    });

    expect(calls[0]?.params).toEqual([
      116156711,
      "ankit-0903",
      "ankit@example.com",
      "https://avatars.example.com/1",
      null,
    ]);
    expect(user).toMatchObject({
      id: "u-1",
      githubId: 116156711,
      username: "ankit-0903",
    });
  });

  it("fetches encrypted GitHub token separately from public user fields", async () => {
    const { db } = createSpyDb([{ encrypted_github_token: "iv:tag:cipher" }]);
    expect(await findEncryptedGitHubTokenByUserId(db, "u-1")).toBe("iv:tag:cipher");
  });

  it("returns null when findUserById has no rows", async () => {
    const { db } = createSpyDb([]);
    expect(await findUserById(db, "missing")).toBeNull();
  });
});

describe("repositoriesRepo", () => {
  it("upserts repository defaulting branch to main and lists by user", async () => {
    const now = new Date();
    const row = {
      id: "r-1",
      user_id: "u-1",
      github_repo_url: "https://github.com/ankit-0903/prodvet",
      owner: "ankit-0903",
      name: "prodvet",
      default_branch: "main",
      created_at: now,
    };
    const { db, calls } = createSpyDb([row]);

    const created = await upsertRepository(db, {
      userId: "u-1",
      githubRepoUrl: "https://github.com/ankit-0903/prodvet",
      owner: "ankit-0903",
      name: "prodvet",
    });
    const list = await listRepositoriesByUser(db, "u-1");
    const found = await findRepositoryByIdForUser(db, "r-1", "u-1");

    expect(calls[0]?.params).toEqual([
      "u-1",
      "https://github.com/ankit-0903/prodvet",
      "ankit-0903",
      "prodvet",
      "main",
    ]);
    expect(created.defaultBranch).toBe("main");
    expect(list).toHaveLength(1);
    expect(found?.name).toBe("prodvet");
  });
});

describe("auditLogsRepo", () => {
  it("serializes metadata as JSON and clamps list limit", async () => {
    const now = new Date();
    const { db, calls } = createSpyDb([
      {
        id: "a-1",
        actor_user_id: "u-1",
        action: "auth.login",
        resource_type: "user",
        resource_id: "u-1",
        metadata: { ip: "127.0.0.1" },
        created_at: now,
      },
    ]);

    const event = await recordAuditLog(db, {
      actorUserId: "u-1",
      action: "auth.login",
      resourceType: "user",
      resourceId: "u-1",
      metadata: { ip: "127.0.0.1" },
    });
    await listAuditLogsByActor(db, "u-1", 999);

    expect(calls[0]?.params?.[4]).toBe('{"ip":"127.0.0.1"}');
    expect(calls[1]?.params).toEqual(["u-1", 200]);
    expect(event.action).toBe("auth.login");
  });
});
