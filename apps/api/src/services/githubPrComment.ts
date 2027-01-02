import { z } from "zod";
import type { RedisExecutor } from "../db/redis.js";
import type { AuditVerdict } from "../repositories/auditRunsRepo.js";
import {
  summarizeFindingSeverities,
  type CreateFindingInput,
  type FindingSeverity,
} from "../repositories/findingsRepo.js";
import { redactSensitiveTokens } from "./scannerClient.js";

export interface GitHubPrCommentTarget {
  owner: string;
  repo: string;
  pullNumber: number;
}

export interface CheckRepoPermissionInput {
  owner: string;
  repo: string;
  githubToken: string;
}

export interface PostPullRequestCommentInput extends GitHubPrCommentTarget {
  body: string;
  githubToken: string;
}

export interface PostedPullRequestComment {
  id: number;
  htmlUrl: string;
}

export interface GitHubPrCommentClient {
  hasRepositoryWritePermission(input: CheckRepoPermissionInput): Promise<boolean>;
  postPullRequestComment(
    input: PostPullRequestCommentInput,
  ): Promise<PostedPullRequestComment>;
}

/**
 * Atomic coordinator preventing duplicate PR comments across concurrent scans
 * for the same repository, pull request, and commit.
 */
export interface PrCommentClaimStore {
  tryClaim(claimKey: string, claimToken: string, ttlMs?: number): Promise<boolean>;
  release(claimKey: string, claimToken: string): Promise<void>;
}

const CLAIM_SET_NX_LUA = `
if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', ARGV[2]) then
  return 1
end
return 0
`;

const CLAIM_RELEASE_LUA = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`;

/**
 * Redis-backed atomic claim store keyed on repository, PR number, and commit SHA.
 */
export class RedisPrCommentClaimStore implements PrCommentClaimStore {
  private readonly redis: RedisExecutor;
  private readonly prefix: string;

  constructor(redis: RedisExecutor, prefix: string = "prodvet:pr-comment-claim:") {
    this.redis = redis;
    this.prefix = prefix;
  }

  async tryClaim(
    claimKey: string,
    claimToken: string,
    ttlMs: number = 24 * 60 * 60 * 1000,
  ): Promise<boolean> {
    const result = await this.redis.eval(
      CLAIM_SET_NX_LUA,
      1,
      `${this.prefix}${claimKey}`,
      claimToken,
      ttlMs,
    );
    return Number(result) === 1;
  }

  async release(claimKey: string, claimToken: string): Promise<void> {
    await this.redis.eval(CLAIM_RELEASE_LUA, 1, `${this.prefix}${claimKey}`, claimToken);
  }
}

export interface FormatPrAuditCommentInput {
  auditRunId: string;
  repositoryOwner: string;
  repositoryName: string;
  commitSha: string | null;
  riskScore: number;
  verdict: AuditVerdict;
  summary: string;
  findings: readonly CreateFindingInput[];
  appWebUrl?: string;
  maxTopFindings?: number;
}

const SAFE_OWNER_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;
const SAFE_REPO_RE = /^[a-zA-Z0-9._-]{1,100}$/;

const VERDICT_LABELS: Record<AuditVerdict, string> = {
  production_ready: "Production Ready",
  fix_required: "Fix Required",
  rebuild_recommended: "Rebuild Recommended",
};

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const githubCommentResponseSchema = z.object({
  id: z.number().int().positive(),
  html_url: z.string().url(),
});

const githubRepoPermissionSchema = z.object({
  permissions: z
    .object({
      push: z.boolean().optional(),
      maintain: z.boolean().optional(),
      admin: z.boolean().optional(),
    })
    .optional(),
});

function validateGitHubTarget(
  rawOwner: string,
  rawRepo: string,
  githubToken: string,
): { owner: string; repo: string } {
  const owner = rawOwner.trim();
  const repo = rawRepo.trim();
  if (!SAFE_OWNER_RE.test(owner)) {
    throw new Error("Invalid GitHub repository owner for PR comment");
  }
  if (!SAFE_REPO_RE.test(repo) || repo === "." || repo === "..") {
    throw new Error("Invalid GitHub repository name for PR comment");
  }
  if (!githubToken.trim()) {
    throw new Error("Missing GitHub access token for PR comment");
  }
  return { owner, repo };
}

function buildGitHubHeaders(githubToken: string): Record<string, string> {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${githubToken}`,
    "User-Agent": "prodvet-api",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

function escapeMarkdownSingleLine(text: string): string {
  return text
    .replace(/[\r\n]+/g, " ")
    .replace(/([\\`#*_{}[\]()<>|])/g, "\\$1")
    .trim();
}

function inlineCodeSpan(raw: string): string {
  const singleLine = raw.replace(/\r?\n/g, "\\n");
  const maxRun = Math.max(
    0,
    ...Array.from(singleLine.matchAll(/`+/g), (match) => match[0].length),
  );
  const fence = "`".repeat(maxRun + 1);
  const needsPadding = singleLine.startsWith("`") || singleLine.endsWith("`");
  return needsPadding
    ? `${fence} ${singleLine} ${fence}`
    : `${fence}${singleLine}${fence}`;
}

function buildAuditReportUrl(
  appWebUrl: string | undefined,
  auditRunId: string,
): string | null {
  if (!appWebUrl) {
    return null;
  }
  try {
    const parsed = new URL(appWebUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const base = parsed.toString().replace(/\/+$/, "");
    return `${base}/audits/${encodeURIComponent(auditRunId)}`;
  } catch {
    return null;
  }
}

function scrubText(text: string): string {
  return redactSensitiveTokens(text).trim();
}

/**
 * Format a concise, strictly redacted Markdown audit summary comment for a GitHub PR.
 * Never includes unredacted evidence snippets, OAuth credentials, or webhook secrets.
 */
export function formatPrAuditComment(input: FormatPrAuditCommentInput): string {
  const breakdown = summarizeFindingSeverities(input.findings);
  const verdictLabel = VERDICT_LABELS[input.verdict];
  const maxTop = Math.max(1, Math.min(20, input.maxTopFindings ?? 5));

  const sortedFindings = [...input.findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const fileDiff = a.filePath.localeCompare(b.filePath);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    const aLine = a.lineNumber ?? Number.MAX_SAFE_INTEGER;
    const bLine = b.lineNumber ?? Number.MAX_SAFE_INTEGER;
    if (aLine !== bLine) {
      return aLine - bLine;
    }
    return a.ruleId.localeCompare(b.ruleId);
  });

  const topFindings = sortedFindings.slice(0, maxTop);
  const cleanSummary = scrubText(input.summary) || "Scan completed.";
  const lines: string[] = [
    "## ProdVet Security Audit Summary",
    "",
    `- **Repository:** ${escapeMarkdownSingleLine(input.repositoryOwner)}/${escapeMarkdownSingleLine(input.repositoryName)}`,
    `- **Fix-or-Rebuild Score:** **${input.riskScore}/100** (**${verdictLabel}**)`,
    `- **Commit:** ${input.commitSha ? inlineCodeSpan(input.commitSha.slice(0, 12)) : "N/A"}`,
    `- **Summary:** ${escapeMarkdownSingleLine(cleanSummary)}`,
    "",
    "| Critical | High | Medium | Low | Total |",
    "| ---: | ---: | ---: | ---: | ---: |",
    `| ${breakdown.critical} | ${breakdown.high} | ${breakdown.medium} | ${breakdown.low} | ${breakdown.total} |`,
  ];

  if (topFindings.length === 0) {
    lines.push("", "No security or configuration issues detected for this PR.");
  } else {
    lines.push(
      "",
      `### Top Findings (${topFindings.length} of ${sortedFindings.length})`,
      "",
    );
    topFindings.forEach((finding, idx) => {
      const location =
        finding.lineNumber !== null
          ? `${finding.filePath}:${finding.lineNumber}`
          : finding.filePath;
      const safeTitle = scrubText(finding.title) || finding.ruleId;
      const safeLocation = scrubText(location) || "unknown";
      lines.push(
        `${idx + 1}. **[${finding.severity.toUpperCase()}]** ${escapeMarkdownSingleLine(safeTitle)} (${inlineCodeSpan(finding.ruleId)} · ${inlineCodeSpan(safeLocation)})`,
      );
    });
    if (sortedFindings.length > topFindings.length) {
      lines.push(
        "",
        `_...and ${sortedFindings.length - topFindings.length} additional finding(s) in the full ProdVet report._`,
      );
    }
  }

  const reportUrl = buildAuditReportUrl(input.appWebUrl, input.auditRunId);
  if (reportUrl) {
    lines.push("", `[View Full Redacted Audit Report](${reportUrl})`);
  }

  return `${lines.join("\n")}\n`;
}

/**
 * Create a GitHub REST client for checking PR permissions and posting audit comments.
 */
export function createGitHubPrCommentClient(): GitHubPrCommentClient {
  return {
    async hasRepositoryWritePermission(
      input: CheckRepoPermissionInput,
    ): Promise<boolean> {
      const { owner, repo } = validateGitHubTarget(
        input.owner,
        input.repo,
        input.githubToken,
      );
      const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
      const response = await fetch(url, {
        method: "GET",
        headers: buildGitHubHeaders(input.githubToken),
        signal: AbortSignal.timeout(10_000),
      });

      if (response.status === 401 || response.status === 403 || response.status === 404) {
        return false;
      }
      if (!response.ok) {
        throw new Error(`GitHub repository permission check failed (${response.status})`);
      }

      const parsed = githubRepoPermissionSchema.parse(await response.json());
      return Boolean(
        parsed.permissions?.push ||
        parsed.permissions?.maintain ||
        parsed.permissions?.admin,
      );
    },

    async postPullRequestComment(
      input: PostPullRequestCommentInput,
    ): Promise<PostedPullRequestComment> {
      const { owner, repo } = validateGitHubTarget(
        input.owner,
        input.repo,
        input.githubToken,
      );
      if (!Number.isInteger(input.pullNumber) || input.pullNumber <= 0) {
        throw new Error("Invalid pull request number for PR comment");
      }

      const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${input.pullNumber}/comments`;
      const response = await fetch(url, {
        method: "POST",
        headers: {
          ...buildGitHubHeaders(input.githubToken),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ body: input.body }),
        signal: AbortSignal.timeout(10_000),
      });

      if (!response.ok) {
        throw new Error(`GitHub PR comment request failed (${response.status})`);
      }

      const parsed = githubCommentResponseSchema.parse(await response.json());
      return {
        id: parsed.id,
        htmlUrl: parsed.html_url,
      };
    },
  };
}
