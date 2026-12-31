import { describe, expect, it } from "vitest";
import type { AuditRunRecord } from "../src/repositories/auditRunsRepo.js";
import type { FindingRecord } from "../src/repositories/findingsRepo.js";
import type { RepositoryRecord } from "../src/repositories/repositoriesRepo.js";
import { compareAuditRuns } from "../src/services/auditComparison.js";

function makeRepo(): RepositoryRecord {
  const now = new Date("2026-12-30T10:00:00.000Z");
  return {
    id: "repo-1",
    userId: "user-1",
    githubRepoUrl: "https://github.com/ankit-0903/prodvet",
    owner: "ankit-0903",
    name: "prodvet",
    defaultBranch: "main",
    createdAt: now,
  };
}

function makeAudit(overrides: Partial<AuditRunRecord> = {}): AuditRunRecord {
  const now = new Date("2026-12-30T10:00:00.000Z");
  return {
    id: "audit-base",
    repositoryId: "repo-1",
    triggeredBy: "user-1",
    commitSha: "1111111",
    status: "completed",
    riskScore: 68,
    verdict: "rebuild_recommended",
    summary: "Audit completed",
    startedAt: now,
    completedAt: now,
    createdAt: now,
    ...overrides,
  };
}

function makeFinding(
  id: string,
  auditRunId: string,
  overrides: Partial<FindingRecord> = {},
): FindingRecord {
  return {
    id,
    auditRunId,
    ruleId: "SEC_OPENAI_KEY",
    category: "secrets",
    severity: "critical",
    title: "Exposed API key",
    description: "Credential hardcoded in source",
    filePath: "src/config.ts",
    lineNumber: 10,
    evidenceRedacted: 'OPENAI_API_KEY="sk-p••••abcd"',
    remediation: "Load from environment variables",
    status: "open",
    createdAt: new Date("2026-12-30T10:00:00.000Z"),
    ...overrides,
  };
}

describe("auditComparison", () => {
  it("diffs resolved, new, and line-shifted unchanged findings with score and category deltas", () => {
    const repository = makeRepo();
    const baseAudit = makeAudit({
      id: "audit-base",
      commitSha: "aaaa111",
      riskScore: 76,
      verdict: "rebuild_recommended",
    });
    const headAudit = makeAudit({
      id: "audit-head",
      commitSha: "bbbb222",
      riskScore: 26,
      verdict: "fix_required",
    });

    const baseFindings: FindingRecord[] = [
      makeFinding("b-1", "audit-base", {
        ruleId: "SEC_OPENAI_KEY",
        category: "secrets",
        severity: "critical",
        title: "Exposed OpenAI key",
        filePath: "src/ai.ts",
        lineNumber: 14,
      }),
      makeFinding("b-2", "audit-base", {
        ruleId: "PY_SQLI",
        category: "database",
        severity: "high",
        title: "Dynamic SQL query",
        filePath: "src/db.py",
        lineNumber: 20,
      }),
    ];

    const headFindings: FindingRecord[] = [
      makeFinding("h-1", "audit-head", {
        ruleId: "PY_SQLI",
        category: "database",
        severity: "high",
        title: "Dynamic SQL query",
        filePath: "src/db.py",
        lineNumber: 28,
      }),
      makeFinding("h-2", "audit-head", {
        ruleId: "CFG_CORS",
        category: "config",
        severity: "medium",
        title: "Wildcard CORS origin",
        filePath: "src/server.ts",
        lineNumber: 8,
      }),
    ];

    const result = compareAuditRuns({
      repository,
      baseAudit,
      baseFindings,
      headAudit,
      headFindings,
    });

    expect(result.resolved.map((f) => f.id)).toEqual(["b-1"]);
    expect(result.new.map((f) => f.id)).toEqual(["h-2"]);
    expect(result.unchanged).toHaveLength(1);
    expect(result.unchanged[0]?.base.lineNumber).toBe(20);
    expect(result.unchanged[0]?.head.lineNumber).toBe(28);

    expect(result.summary.riskScoreDelta).toBe(-50);
    expect(result.summary.verdictTransition).toEqual({
      from: "rebuild_recommended",
      to: "fix_required",
      direction: "improved",
    });
    expect(result.summary.resolvedCount).toBe(1);
    expect(result.summary.newCount).toBe(1);
    expect(result.summary.unchangedCount).toBe(1);
    expect(result.summary.severityDelta).toEqual({
      critical: -1,
      high: 0,
      medium: 1,
      low: 0,
      total: 0,
    });

    const secretsDelta = result.summary.categoryDeltas.find(
      (c) => c.category === "secrets",
    );
    expect(secretsDelta).toMatchObject({
      baseRiskScore: 34,
      headRiskScore: 0,
      riskScoreDelta: -34,
      baseStatus: "fail",
      headStatus: "pass",
    });
  });

  it("handles duplicate findings as multisets and marks verdict regressions", () => {
    const repository = makeRepo();
    const baseAudit = makeAudit({
      id: "audit-1",
      riskScore: 10,
      verdict: "production_ready",
    });
    const headAudit = makeAudit({
      id: "audit-2",
      riskScore: 48,
      verdict: "fix_required",
    });

    const baseFindings = [
      makeFinding("b-dup-1", "audit-1", { lineNumber: 5 }),
      makeFinding("b-dup-2", "audit-1", { lineNumber: 5 }),
    ];
    const headFindings = [
      makeFinding("h-dup-1", "audit-2", { lineNumber: 5 }),
      makeFinding("h-new-1", "audit-2", {
        ruleId: "AUTH_MISSING_GUARD",
        category: "auth",
        severity: "high",
        title: "Unauthenticated route",
        filePath: "src/routes.ts",
        lineNumber: 44,
      }),
    ];

    const result = compareAuditRuns({
      repository,
      baseAudit,
      baseFindings,
      headAudit,
      headFindings,
    });

    expect(result.unchanged).toHaveLength(1);
    expect(result.resolved.map((f) => f.id)).toEqual(["b-dup-2"]);
    expect(result.new.map((f) => f.id)).toEqual(["h-new-1"]);
    expect(result.summary.riskScoreDelta).toBe(38);
    expect(result.summary.verdictTransition).toEqual({
      from: "production_ready",
      to: "fix_required",
      direction: "regressed",
    });
  });
});
