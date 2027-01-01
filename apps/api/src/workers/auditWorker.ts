import { withTransaction, type QueryExecutor } from "../db/pool.js";
import { recordAuditLog } from "../repositories/auditLogsRepo.js";
import {
  markAuditRunCompleted,
  markAuditRunFailed,
  markAuditRunRunning,
} from "../repositories/auditRunsRepo.js";
import { insertFindingsForAuditRun } from "../repositories/findingsRepo.js";
import { findRepositoryByIdForUser } from "../repositories/repositoriesRepo.js";
import { findEncryptedGitHubTokenByUserId } from "../repositories/usersRepo.js";
import type { AuditJobPayload, AuditJobQueue } from "../services/auditQueue.js";
import {
  formatPrAuditComment,
  type GitHubPrCommentClient,
} from "../services/githubPrComment.js";
import {
  sanitizeDiagnosticMessage,
  type ScannerClient,
} from "../services/scannerClient.js";
import { decryptSecret } from "../utils/crypto.js";

export interface AuditWorkerDeps {
  db: QueryExecutor;
  queue: AuditJobQueue;
  scannerClient: ScannerClient;
  tokenEncryptionKey: string;
  prCommentClient?: GitHubPrCommentClient;
  appWebUrl?: string;
  dequeueTimeoutSeconds?: number;
  idleSleepMs?: number;
  errorBackoffMs?: number;
  onError?: (err: unknown) => void;
  onStop?: () => void;
}

export type AuditJobOutcome =
  | { status: "completed"; findingCount: number }
  | { status: "failed"; reason: string }
  | { status: "skipped"; reason: string };

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function bestEffortAuditLog(
  db: QueryExecutor,
  actorUserId: string,
  action: string,
  auditRunId: string,
  metadata: Record<string, unknown>,
): Promise<void> {
  try {
    await recordAuditLog(db, {
      actorUserId,
      action,
      resourceType: "audit_run",
      resourceId: auditRunId,
      metadata,
    });
  } catch {
    // Never fail worker state transitions due to auxiliary audit log writes.
  }
}

/**
 * Execute a single queued audit job end-to-end and persist its outcome.
 */
export async function processAuditJob(
  deps: Pick<
    AuditWorkerDeps,
    "db" | "scannerClient" | "tokenEncryptionKey" | "prCommentClient" | "appWebUrl"
  >,
  job: AuditJobPayload,
): Promise<AuditJobOutcome> {
  const repository = await findRepositoryByIdForUser(
    deps.db,
    job.repositoryId,
    job.userId,
  );
  if (!repository) {
    const reason = "Repository not found for queued audit run";
    await markAuditRunFailed(deps.db, job.auditRunId, reason);
    return { status: "failed", reason };
  }

  const claimedRun = await markAuditRunRunning(deps.db, job.auditRunId);
  if (!claimedRun) {
    return { status: "skipped", reason: "Audit run is no longer in queued state" };
  }

  let encryptedToken: string | null = null;
  let githubToken: string | null = null;

  try {
    encryptedToken = await findEncryptedGitHubTokenByUserId(deps.db, job.userId);
    if (encryptedToken) {
      githubToken = decryptSecret(encryptedToken, deps.tokenEncryptionKey);
    }

    const scanResult = await deps.scannerClient.scanRepository({
      owner: repository.owner,
      repo: repository.name,
      ref: job.ref,
      githubToken,
    });

    await withTransaction(deps.db, async (tx) => {
      await insertFindingsForAuditRun(tx, job.auditRunId, scanResult.findings);
      await markAuditRunCompleted(tx, job.auditRunId, {
        commitSha: scanResult.commitSha,
        riskScore: scanResult.riskScore,
        verdict: scanResult.verdict,
        summary: scanResult.summary,
      });
    });

    await bestEffortAuditLog(deps.db, job.userId, "scan.completed", job.auditRunId, {
      repositoryId: repository.id,
      ref: job.ref,
      commitSha: scanResult.commitSha,
      riskScore: scanResult.riskScore,
      verdict: scanResult.verdict,
      findingCount: scanResult.findings.length,
    });

    if (job.prComment && deps.prCommentClient) {
      if (!githubToken) {
        await bestEffortAuditLog(
          deps.db,
          job.userId,
          "pr_comment.skipped",
          job.auditRunId,
          {
            repositoryId: repository.id,
            pullNumber: job.prComment.pullNumber,
            reason: "Missing GitHub access token",
          },
        );
      } else {
        try {
          const resolvedCommitSha =
            scanResult.commitSha ??
            (job.prComment.commitSha &&
            job.ref.toLowerCase() === job.prComment.commitSha.toLowerCase()
              ? job.prComment.commitSha
              : null);
          const body = formatPrAuditComment({
            auditRunId: job.auditRunId,
            repositoryOwner: repository.owner,
            repositoryName: repository.name,
            commitSha: resolvedCommitSha,
            riskScore: scanResult.riskScore,
            verdict: scanResult.verdict,
            summary: scanResult.summary,
            findings: scanResult.findings,
            appWebUrl: deps.appWebUrl,
          });
          const posted = await deps.prCommentClient.postPullRequestComment({
            owner: job.prComment.owner,
            repo: job.prComment.repo,
            pullNumber: job.prComment.pullNumber,
            body,
            githubToken,
          });
          await bestEffortAuditLog(
            deps.db,
            job.userId,
            "pr_comment.posted",
            job.auditRunId,
            {
              repositoryId: repository.id,
              pullNumber: job.prComment.pullNumber,
              commentId: posted.id,
            },
          );
        } catch (commentErr) {
          const safeCommentError = sanitizeDiagnosticMessage(
            commentErr instanceof Error ? commentErr.message : "PR comment failed",
            [githubToken, encryptedToken, deps.tokenEncryptionKey],
          );
          await bestEffortAuditLog(
            deps.db,
            job.userId,
            "pr_comment.failed",
            job.auditRunId,
            {
              repositoryId: repository.id,
              pullNumber: job.prComment.pullNumber,
              reason: safeCommentError,
            },
          );
        }
      }
    }

    return { status: "completed", findingCount: scanResult.findings.length };
  } catch (err) {
    const safeReason = sanitizeDiagnosticMessage(
      err instanceof Error ? err.message : "Repository scan failed",
      [githubToken, encryptedToken, deps.tokenEncryptionKey],
    );

    await markAuditRunFailed(deps.db, job.auditRunId, safeReason);
    await bestEffortAuditLog(deps.db, job.userId, "scan.failed", job.auditRunId, {
      repositoryId: repository.id,
      ref: job.ref,
      reason: safeReason,
    });

    return { status: "failed", reason: safeReason };
  } finally {
    githubToken = null;
    encryptedToken = null;
  }
}

/**
 * Attempt to dequeue and execute one job from the audit queue.
 */
export async function processNextAuditJob(
  deps: Pick<
    AuditWorkerDeps,
    "db" | "queue" | "scannerClient" | "tokenEncryptionKey" | "dequeueTimeoutSeconds"
  >,
): Promise<AuditJobOutcome | null> {
  const job = await deps.queue.dequeue(deps.dequeueTimeoutSeconds ?? 0);
  if (!job) {
    return null;
  }
  return processAuditJob(deps, job);
}

/**
 * Long-running background worker consuming audit jobs from Redis.
 */
export class AuditWorker {
  private readonly deps: AuditWorkerDeps;
  private stopped = true;
  private loopPromise: Promise<void> | null = null;

  constructor(deps: AuditWorkerDeps) {
    this.deps = deps;
  }

  start(): void {
    if (!this.stopped || this.loopPromise) {
      return;
    }
    this.stopped = false;
    this.loopPromise = this.runLoop().finally(() => {
      this.loopPromise = null;
    });
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.deps.onStop?.();
    if (this.loopPromise) {
      await this.loopPromise;
    }
  }

  private async runLoop(): Promise<void> {
    const dequeueTimeoutSeconds = this.deps.dequeueTimeoutSeconds ?? 2;
    const idleSleepMs = this.deps.idleSleepMs ?? 250;
    const errorBackoffMs = this.deps.errorBackoffMs ?? 1000;

    while (!this.stopped) {
      try {
        const outcome = await processNextAuditJob({
          ...this.deps,
          dequeueTimeoutSeconds,
        });
        if (!outcome && !this.stopped && dequeueTimeoutSeconds === 0) {
          await delay(idleSleepMs);
        }
      } catch (err) {
        if (this.stopped) {
          break;
        }
        this.deps.onError?.(err);
        await delay(errorBackoffMs);
      }
    }
  }
}

/**
 * Instantiate an AuditWorker for processing queued repository scans.
 */
export function createAuditWorker(deps: AuditWorkerDeps): AuditWorker {
  return new AuditWorker(deps);
}
