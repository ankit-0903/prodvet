import { z } from "zod";
import type { AuditVerdict } from "../repositories/auditRunsRepo.js";
import type {
  CategoryScoreRecord,
  CreateFindingInput,
} from "../repositories/findingsRepo.js";

const categoryEnumSchema = z.enum([
  "secrets",
  "auth",
  "database",
  "config",
  "dependencies",
  "architecture",
]);

const scannerFindingSchema = z.object({
  rule_id: z.string().min(1).max(64),
  category: categoryEnumSchema,
  severity: z.enum(["critical", "high", "medium", "low"]),
  title: z.string().min(1).max(200),
  description: z.string().min(1),
  file_path: z.string().min(1).max(4096),
  line_number: z.number().int().min(1).nullable().optional(),
  evidence_redacted: z.string().max(1000).nullable().optional(),
  remediation: z.string().min(1),
});

const scannerCategoryScoreSchema = z.object({
  category: categoryEnumSchema,
  finding_count: z.number().int().min(0),
  critical: z.number().int().min(0),
  high: z.number().int().min(0),
  medium: z.number().int().min(0),
  low: z.number().int().min(0),
  weighted_points: z.number().int().min(0),
  risk_score: z.number().int().min(0).max(100),
  status: z.enum(["pass", "warn", "fail"]),
});

const scannerResultSchema = z.object({
  owner: z.string().min(1),
  repo: z.string().min(1),
  ref: z.string().min(1),
  commit_sha: z.string().nullable().optional(),
  files_scanned: z.number().int().min(0),
  risk_score: z.number().int().min(0).max(100),
  verdict: z.enum(["production_ready", "fix_required", "rebuild_recommended"]),
  summary: z.string(),
  category_breakdown: z.array(scannerCategoryScoreSchema).optional().default([]),
  verdict_rationale: z.array(z.string()).optional().default([]),
  findings: z.array(scannerFindingSchema),
});

export interface ScanRepositoryInput {
  owner: string;
  repo: string;
  ref: string;
  githubToken?: string | null;
}

export interface ScanRepositoryOutput {
  owner: string;
  repo: string;
  ref: string;
  commitSha: string | null;
  filesScanned: number;
  riskScore: number;
  verdict: AuditVerdict;
  summary: string;
  categoryBreakdown?: CategoryScoreRecord[];
  verdictRationale?: string[];
  findings: CreateFindingInput[];
}

export interface ScannerClient {
  scanRepository(input: ScanRepositoryInput): Promise<ScanRepositoryOutput>;
}

/**
 * Scrub credential patterns and explicit secret values from text without truncating.
 */
export function redactSensitiveTokens(
  raw: string,
  secretsToScrub: readonly (string | null | undefined)[] = [],
): string {
  let clean = raw;
  for (const secret of secretsToScrub) {
    if (secret && secret.length >= 4) {
      clean = clean.split(secret).join("[REDACTED]");
    }
  }

  return clean
    .replace(/https?:\/\/[^/\s:@]+:[^/\s@]+@/gi, "https://[REDACTED]@")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{10,}\b/g, "[REDACTED]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, "[REDACTED]")
    .replace(/\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._-]{8,}\b/gi, "Bearer [REDACTED]");
}

/**
 * Scrub credentials and secret tokens from diagnostic messages before storing
 * or logging them.
 */
export function sanitizeDiagnosticMessage(
  raw: string,
  secretsToScrub: readonly (string | null | undefined)[] = [],
): string {
  return (
    redactSensitiveTokens(raw, secretsToScrub).trim().slice(0, 500) ||
    "Scanner execution failed"
  );
}

/**
 * Domain error thrown when the scanner worker returns an error or times out.
 */
export class ScannerClientError extends Error {
  public readonly statusCode?: number;

  constructor(message: string, statusCode?: number) {
    super(message);
    this.name = "ScannerClientError";
    this.statusCode = statusCode;
  }
}

export interface HttpScannerClientOptions {
  baseUrl: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

/**
 * HTTP client for the Python FastAPI scanner service (`POST /scan`).
 */
export class HttpScannerClient implements ScannerClient {
  private readonly scanUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: HttpScannerClientOptions) {
    this.scanUrl = `${options.baseUrl.replace(/\/+$/, "")}/scan`;
    this.timeoutMs = options.timeoutMs ?? 120_000;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async scanRepository(input: ScanRepositoryInput): Promise<ScanRepositoryOutput> {
    const body: Record<string, unknown> = {
      owner: input.owner,
      repo: input.repo,
      ref: input.ref,
    };
    if (input.githubToken) {
      body.github_token = input.githubToken;
    }

    let response: Response;
    try {
      response = await this.fetchImpl(this.scanUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const msg =
        err instanceof Error && err.name === "TimeoutError"
          ? "Scanner request timed out"
          : sanitizeDiagnosticMessage(
              err instanceof Error ? err.message : "Failed to reach scanner service",
              [input.githubToken],
            );
      throw new ScannerClientError(msg);
    }

    if (!response.ok) {
      let detail = `Scanner returned HTTP ${response.status}`;
      try {
        const errorBody = (await response.json()) as {
          detail?: unknown;
          message?: unknown;
        };
        if (typeof errorBody.detail === "string" && errorBody.detail.trim()) {
          detail = errorBody.detail;
        } else if (typeof errorBody.message === "string" && errorBody.message.trim()) {
          detail = errorBody.message;
        }
      } catch {
        // Keep HTTP status fallback when response is not JSON.
      }
      throw new ScannerClientError(
        sanitizeDiagnosticMessage(detail, [input.githubToken]),
        response.status,
      );
    }

    let rawJson: unknown;
    try {
      rawJson = await response.json();
    } catch {
      throw new ScannerClientError("Scanner returned invalid JSON", response.status);
    }

    const parsed = scannerResultSchema.safeParse(rawJson);
    if (!parsed.success) {
      throw new ScannerClientError("Scanner returned an unexpected response schema");
    }

    return {
      owner: parsed.data.owner,
      repo: parsed.data.repo,
      ref: parsed.data.ref,
      commitSha: parsed.data.commit_sha ?? null,
      filesScanned: parsed.data.files_scanned,
      riskScore: parsed.data.risk_score,
      verdict: parsed.data.verdict,
      summary: parsed.data.summary,
      categoryBreakdown: parsed.data.category_breakdown.map((entry) => ({
        category: entry.category,
        findingCount: entry.finding_count,
        critical: entry.critical,
        high: entry.high,
        medium: entry.medium,
        low: entry.low,
        weightedPoints: entry.weighted_points,
        riskScore: entry.risk_score,
        status: entry.status,
      })),
      verdictRationale: parsed.data.verdict_rationale,
      findings: parsed.data.findings.map((finding) => ({
        ruleId: finding.rule_id,
        category: finding.category,
        severity: finding.severity,
        title: finding.title,
        description: finding.description,
        filePath: finding.file_path,
        lineNumber: finding.line_number ?? null,
        evidenceRedacted: finding.evidence_redacted ?? null,
        remediation: finding.remediation,
      })),
    };
  }
}
