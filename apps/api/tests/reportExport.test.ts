import { describe, expect, it } from "vitest";
import type { AuditRunWithRepository } from "../src/repositories/auditRunsRepo.js";
import {
  computeAuditScoreProjection,
  summarizeFindingsByCategory,
  summarizeFindingSeverities,
  type FindingRecord,
} from "../src/repositories/findingsRepo.js";
import {
  buildAuditPdfReport,
  buildReportFilename,
  formatAuditMarkdownReport,
} from "../src/services/reportExport.js";

function makeSampleAuditRun(
  overrides: Partial<AuditRunWithRepository> = {},
): AuditRunWithRepository {
  const now = new Date("2026-12-29T08:00:00.000Z");
  return {
    id: "12345678-90ab-cdef-1234-567890abcdef",
    repositoryId: "repo-1",
    triggeredBy: "user-1",
    commitSha: "abcdef1234567890",
    status: "completed",
    riskScore: 76,
    verdict: "rebuild_recommended",
    summary: "Scanned 18 files: 2 findings (1 critical, 1 medium).",
    startedAt: now,
    completedAt: now,
    createdAt: now,
    repositoryOwner: "ankit-0903",
    repositoryName: "prodvet",
    repositoryUrl: "https://github.com/ankit-0903/prodvet",
    repositoryDefaultBranch: "main",
    ...overrides,
  };
}

function makeFinding(idx: number, overrides: Partial<FindingRecord> = {}): FindingRecord {
  return {
    id: `finding-${idx}`,
    auditRunId: "12345678-90ab-cdef-1234-567890abcdef",
    ruleId: `RULE_${idx}`,
    category: "secrets",
    severity: "critical",
    title: `Exposed secret #${idx}`,
    description: "Credential literal detected in source file (verified via regex).",
    filePath: `src/file_${idx}.ts`,
    lineNumber: 12 + idx,
    evidenceRedacted: 'API_KEY="sk-p••••abcd"\n```note```',
    remediation: "Move secret to environment variables and rotate credentials.",
    status: "open",
    createdAt: new Date("2026-12-29T08:00:00.000Z"),
    ...overrides,
  };
}

describe("reportExport", () => {
  it("builds header-safe report filenames", () => {
    const auditRun = makeSampleAuditRun({
      repositoryOwner: 'Ankit/0903"\r\n',
      repositoryName: "prod vet",
    });

    expect(buildReportFilename(auditRun, "markdown")).toBe(
      "prodvet-ankit-0903-prod-vet-12345678.md",
    );
    expect(buildReportFilename(auditRun, "pdf")).toBe(
      "prodvet-ankit-0903-prod-vet-12345678.pdf",
    );
  });

  it("formats Markdown audit reports with scoring, tables, and safe code fences", () => {
    const auditRun = makeSampleAuditRun();
    const findings: FindingRecord[] = [
      makeFinding(1),
      makeFinding(2, {
        ruleId: "CFG_CORS",
        category: "config",
        severity: "medium",
        title: "Permissive CORS policy",
        evidenceRedacted: 'origin: "*"',
        status: "fixed",
      }),
    ];

    const markdown = formatAuditMarkdownReport({
      auditRun,
      findings,
      breakdown: summarizeFindingSeverities(findings),
      categoryBreakdown: summarizeFindingsByCategory(findings),
      scoreProjection: computeAuditScoreProjection(findings),
    });

    expect(markdown).toContain("# ProdVet Security Audit Report");
    expect(markdown).toContain("ankit-0903/prodvet");
    expect(markdown).toContain(
      "**Initial Risk Score:** 76/100 (**Rebuild Recommended**)",
    );
    expect(markdown).toContain("**Active Triage Projection:** 34/100");
    expect(markdown).toContain("| Secrets & Keys | FAIL | 34/100 |");
    expect(markdown).toContain("1. [CRITICAL] Exposed secret \\#1");
    expect(markdown).toContain('````\nAPI_KEY="sk-p••••abcd"\n```note```\n````');
  });

  it("formats clean 0-finding Markdown reports", () => {
    const auditRun = makeSampleAuditRun({
      riskScore: 0,
      verdict: "production_ready",
      summary: "Scanned 6 files with 0 security findings.",
    });

    const markdown = formatAuditMarkdownReport({
      auditRun,
      findings: [],
      breakdown: summarizeFindingSeverities([]),
      categoryBreakdown: summarizeFindingsByCategory([]),
      scoreProjection: computeAuditScoreProjection([]),
    });

    expect(markdown).toContain("0/100 (**Production Ready**)");
    expect(markdown).toContain(
      "No security or configuration findings were reported for this scan.",
    );
  });

  it("generates multi-page PDF 1.4 binaries with exact xref byte offsets", () => {
    const auditRun = makeSampleAuditRun();
    const findings = Array.from({ length: 18 }, (_, i) => makeFinding(i + 1));

    const pdf = buildAuditPdfReport({
      auditRun,
      findings,
      breakdown: summarizeFindingSeverities(findings),
      categoryBreakdown: summarizeFindingsByCategory(findings),
      scoreProjection: computeAuditScoreProjection(findings),
    });

    const raw = pdf.toString("latin1");
    expect(raw.startsWith("%PDF-1.4\n")).toBe(true);
    expect(raw.endsWith("%%EOF\n")).toBe(true);
    expect(raw).toContain("ProdVet Security Audit Report");
    expect(raw).toContain("sk-p****abcd");
    expect(raw).toContain("Page 1 of ");
    expect(raw).toContain("Page 2 of ");

    const startxrefMatch = /startxref\n(\d+)\n%%EOF\n$/.exec(raw);
    expect(startxrefMatch).not.toBeNull();
    const xrefOffset = Number(startxrefMatch?.[1]);
    expect(raw.slice(xrefOffset, xrefOffset + 4)).toBe("xref");

    const xrefSection = raw.slice(xrefOffset);
    const offsetMatches = Array.from(xrefSection.matchAll(/^(\d{10}) 00000 n \n/gm));
    expect(offsetMatches.length).toBeGreaterThanOrEqual(9);
    offsetMatches.forEach((match, idx) => {
      const objOffset = Number(match[1]);
      expect(raw.slice(objOffset, objOffset + `${idx + 1} 0 obj\n`.length)).toBe(
        `${idx + 1} 0 obj\n`,
      );
    });
  });

  it("escapes backslashes, pipes, backticks, and heading injections in Markdown reports", () => {
    const auditRun = makeSampleAuditRun({
      repositoryOwner: "ankit\\pipe|owner",
      repositoryDefaultBranch: "main\\|branch",
      summary: "Summary line\n# Injected Summary Heading",
      verdictRationale: "Rationale\n## Injected Rationale Heading",
    });
    const findings: FindingRecord[] = [
      makeFinding(1, {
        title: "Bad finding\n## Injected Finding Heading",
        filePath: "src/a`b\n\n## FakeFileHeading.py",
        description: "# Injected Description Heading\nActual issue details.",
        remediation: "### Injected Remediation Heading\nBind parameters.",
      }),
    ];

    const markdown = formatAuditMarkdownReport({
      auditRun,
      findings,
      breakdown: summarizeFindingSeverities(findings),
      categoryBreakdown: summarizeFindingsByCategory(findings),
      scoreProjection: computeAuditScoreProjection(findings),
    });

    expect(markdown).toContain("ankit\\\\pipe\\|owner/prodvet");
    expect(markdown).toContain("`main\\|branch`");
    expect(markdown).toContain("``src/a`b\\n\\n## FakeFileHeading.py:13``");
    expect(markdown).not.toMatch(/^#{1,3} Injected/m);
    expect(markdown).not.toMatch(/^## FakeFileHeading/m);
  });

  it("preserves paragraphs, non-ASCII file paths, and width-based wrapping in PDF reports", () => {
    const auditRun = makeSampleAuditRun({
      summary: "Paragraph one.\nParagraph two.",
    });
    const wideToken = "m".repeat(76);
    const findings: FindingRecord[] = [
      makeFinding(1, {
        filePath: "src/认证.py",
        remediation: "Bind parameters.\nPass arguments.",
      }),
      makeFinding(2, {
        filePath: "src/授权.py",
        description: `Wide token ${wideToken} should wrap inside margins.`,
      }),
    ];

    const pdf = buildAuditPdfReport({
      auditRun,
      findings,
      breakdown: summarizeFindingSeverities(findings),
      categoryBreakdown: summarizeFindingsByCategory(findings),
      scoreProjection: computeAuditScoreProjection(findings),
    });

    const raw = pdf.toString("latin1");
    expect(raw).toContain("Bind parameters.) Tj");
    expect(raw).toContain("Pass arguments.) Tj");
    expect(raw).toContain("\\\\u8BA4\\\\u8BC1");
    expect(raw).toContain("\\\\u6388\\\\u6743");
    expect(raw).not.toContain("src/??.py");
    expect(raw).not.toContain(`(${wideToken})`);
  });
});
