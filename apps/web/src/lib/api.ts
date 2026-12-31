export interface UserProfile {
  id: string;
  githubId: number | null;
  username: string;
  email: string | null;
  avatarUrl: string | null;
  createdAt: string;
}

export interface RepositoryItem {
  id: string;
  userId: string;
  githubRepoUrl: string;
  owner: string;
  name: string;
  defaultBranch: string;
  createdAt: string;
}

export type AuditRunStatus = "queued" | "running" | "completed" | "failed";
export type AuditVerdict = "production_ready" | "fix_required" | "rebuild_recommended";

export type FindingCategory =
  "secrets" | "auth" | "database" | "config" | "dependencies" | "architecture";

export type FindingSeverity = "critical" | "high" | "medium" | "low";
export type FindingStatus = "open" | "acknowledged" | "fixed" | "false_positive";
export type CategoryScoreStatus = "pass" | "warn" | "fail";

export interface AuditRunItem {
  id: string;
  repositoryId: string;
  triggeredBy: string | null;
  commitSha: string | null;
  status: AuditRunStatus;
  riskScore: number | null;
  verdict: AuditVerdict | null;
  summary: string | null;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface AuditRunDetail extends AuditRunItem {
  repositoryOwner: string;
  repositoryName: string;
  repositoryUrl: string;
  repositoryDefaultBranch: string;
}

export interface FindingItem {
  id: string;
  auditRunId: string;
  ruleId: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  description: string;
  filePath: string;
  lineNumber: number | null;
  evidenceRedacted: string | null;
  remediation: string;
  status: FindingStatus;
  createdAt: string;
}

export interface FindingSeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface CategoryScoreItem {
  category: FindingCategory;
  findingCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  weightedPoints: number;
  riskScore: number;
  status: CategoryScoreStatus;
}

export interface AuditScoreProjection {
  activeRiskScore: number;
  projectedVerdict: AuditVerdict;
  openFindingCount: number;
  resolvedFindingCount: number;
  verdictRationale: string[];
}

export interface RepositoryAuditsResponse {
  repository: RepositoryItem;
  audits: AuditRunItem[];
}

export interface AuditDetailResponse {
  auditRun: AuditRunDetail;
  findings: FindingItem[];
  breakdown: FindingSeverityBreakdown;
  categoryBreakdown: CategoryScoreItem[] | null;
  scoreProjection: AuditScoreProjection | null;
}

export type ComparisonDirection = "improved" | "regressed" | "unchanged";

export interface AuditComparisonUnchangedItem {
  base: FindingItem;
  head: FindingItem;
}

export interface VerdictTransition {
  from: AuditVerdict | null;
  to: AuditVerdict | null;
  direction: ComparisonDirection;
}

export interface CategoryDeltaItem {
  category: FindingCategory;
  baseRiskScore: number;
  headRiskScore: number;
  riskScoreDelta: number;
  baseFindingCount: number;
  headFindingCount: number;
  findingCountDelta: number;
  baseStatus: CategoryScoreStatus;
  headStatus: CategoryScoreStatus;
}

export interface AuditComparisonSummary {
  baseRiskScore: number;
  headRiskScore: number;
  riskScoreDelta: number;
  verdictTransition: VerdictTransition;
  resolvedCount: number;
  newCount: number;
  unchangedCount: number;
  baseSeverityBreakdown: FindingSeverityBreakdown;
  headSeverityBreakdown: FindingSeverityBreakdown;
  severityDelta: FindingSeverityBreakdown;
  categoryDeltas: CategoryDeltaItem[];
}

export interface AuditComparisonResponse {
  repository: RepositoryItem;
  baseAudit: AuditRunItem;
  headAudit: AuditRunItem;
  summary: AuditComparisonSummary;
  resolved: FindingItem[];
  new: FindingItem[];
  unchanged: AuditComparisonUnchangedItem[];
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const API_BASE_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:4000").replace(
  /\/+$/,
  "",
);

/**
 * Return the full URL to initiate GitHub OAuth sign-in.
 */
export function getGitHubLoginUrl(): string {
  return `${API_BASE_URL}/api/auth/github`;
}

async function parseError(response: Response): Promise<ApiError> {
  try {
    const payload = (await response.json()) as { error?: string; message?: string };
    return new ApiError(
      response.status,
      payload.error ?? "request_failed",
      payload.message ?? `Request failed with status ${response.status}`,
    );
  } catch {
    return new ApiError(
      response.status,
      "request_failed",
      `Request failed with status ${response.status}`,
    );
  }
}

async function fetchCsrfToken(): Promise<string> {
  const response = await fetch(`${API_BASE_URL}/api/auth/csrf`, {
    method: "GET",
    credentials: "include",
  });
  if (!response.ok) {
    throw await parseError(response);
  }
  const data = (await response.json()) as { csrfToken: string };
  return data.csrfToken;
}

/**
 * Fetch the currently authenticated user, or null when not signed in.
 */
export async function fetchCurrentUser(): Promise<UserProfile | null> {
  const response = await fetch(`${API_BASE_URL}/api/auth/me`, {
    method: "GET",
    credentials: "include",
  });

  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw await parseError(response);
  }

  const data = (await response.json()) as { user: UserProfile };
  return data.user;
}

async function fetchWithCsrf(
  path: string,
  method: "POST" | "PATCH" | "DELETE",
  body?: unknown,
): Promise<Response> {
  const csrfToken = await fetchCsrfToken();
  const headers: Record<string, string> = {
    "x-csrf-token": csrfToken,
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    credentials: "include",
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!response.ok) {
    throw await parseError(response);
  }
  return response;
}

/**
 * Clear the active session cookie and notify the auth audit log.
 */
export async function logoutUser(): Promise<void> {
  await fetchWithCsrf("/api/auth/logout", "POST");
}

/**
 * List repositories registered by the signed-in user.
 */
export async function listRepositories(): Promise<RepositoryItem[]> {
  const response = await fetch(`${API_BASE_URL}/api/repositories`, {
    method: "GET",
    credentials: "include",
  });
  if (!response.ok) {
    throw await parseError(response);
  }

  const data = (await response.json()) as { repositories: RepositoryItem[] };
  return data.repositories;
}

/**
 * Register a GitHub repository URL for future security audits.
 */
export async function registerRepository(input: {
  githubRepoUrl: string;
  defaultBranch?: string;
}): Promise<RepositoryItem> {
  const response = await fetchWithCsrf("/api/repositories", "POST", input);
  const data = (await response.json()) as { repository: RepositoryItem };
  return data.repository;
}

/**
 * Queue a new security scan for a connected repository.
 */
export async function triggerRepositoryScan(
  repositoryId: string,
  ref?: string,
): Promise<AuditRunItem> {
  const trimmedRef = ref?.trim();
  const response = await fetchWithCsrf(
    `/api/repositories/${encodeURIComponent(repositoryId)}/scans`,
    "POST",
    trimmedRef ? { ref: trimmedRef } : {},
  );
  const data = (await response.json()) as { auditRun: AuditRunItem };
  return data.auditRun;
}

/**
 * List recent audit runs for a connected repository.
 */
export async function listRepositoryAudits(
  repositoryId: string,
  limit: number = 10,
): Promise<RepositoryAuditsResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/repositories/${encodeURIComponent(repositoryId)}/audits?limit=${encodeURIComponent(String(limit))}`,
    {
      method: "GET",
      credentials: "include",
    },
  );
  if (!response.ok) {
    throw await parseError(response);
  }
  return (await response.json()) as RepositoryAuditsResponse;
}

/**
 * Fetch detailed audit metadata, category scoring, projection, and sorted findings.
 */
export async function fetchScanDetail(auditId: string): Promise<AuditDetailResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/scans/${encodeURIComponent(auditId)}`,
    {
      method: "GET",
      credentials: "include",
    },
  );
  if (!response.ok) {
    throw await parseError(response);
  }
  return (await response.json()) as AuditDetailResponse;
}

/**
 * Update triage status of a finding owned by the signed-in user.
 */
export async function updateFindingStatus(
  findingId: string,
  status: FindingStatus,
): Promise<FindingItem> {
  const response = await fetchWithCsrf(
    `/api/findings/${encodeURIComponent(findingId)}`,
    "PATCH",
    { status },
  );
  const data = (await response.json()) as { finding: FindingItem };
  return data.finding;
}

export type AuditReportFormat = "markdown" | "pdf";

function extractDownloadFilename(disposition: string | null, fallback: string): string {
  if (!disposition) {
    return fallback;
  }
  const match = /filename="([^"]+)"/i.exec(disposition);
  return match?.[1] ?? fallback;
}

/**
 * Download a formatted Markdown or PDF security audit report for a completed scan.
 */
export async function downloadScanReport(
  auditId: string,
  format: AuditReportFormat,
): Promise<void> {
  const response = await fetch(
    `${API_BASE_URL}/api/scans/${encodeURIComponent(auditId)}/report?format=${encodeURIComponent(format)}`,
    {
      method: "GET",
      credentials: "include",
    },
  );
  if (!response.ok) {
    throw await parseError(response);
  }

  const blob = await response.blob();
  const ext = format === "pdf" ? "pdf" : "md";
  const filename = extractDownloadFilename(
    response.headers.get("Content-Disposition"),
    `prodvet-report-${auditId.slice(0, 8)}.${ext}`,
  );

  const objectUrl = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

/**
 * Compare two completed audit runs for a repository across commits.
 */
export async function compareRepositoryAudits(
  repositoryId: string,
  baseAuditId: string,
  headAuditId: string,
): Promise<AuditComparisonResponse> {
  const params = new URLSearchParams({
    base: baseAuditId,
    head: headAuditId,
  });
  const response = await fetch(
    `${API_BASE_URL}/api/repositories/${encodeURIComponent(repositoryId)}/compare?${params.toString()}`,
    {
      method: "GET",
      credentials: "include",
    },
  );
  if (!response.ok) {
    throw await parseError(response);
  }
  return (await response.json()) as AuditComparisonResponse;
}
