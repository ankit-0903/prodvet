"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  ApiError,
  fetchCurrentUser,
  getGitHubLoginUrl,
  listRepositories,
  listRepositoryAudits,
  registerRepository,
  triggerRepositoryScan,
  type AuditRunItem,
  type RepositoryItem,
  type UserProfile,
} from "../../lib/api";
import {
  AUDIT_STATUS_META,
  formatTimestamp,
  isAuditInFlight,
  VERDICT_META,
} from "../../lib/auditUi";

export default function DashboardPage() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [repositories, setRepositories] = useState<RepositoryItem[]>([]);
  const [auditsByRepo, setAuditsByRepo] = useState<Record<string, AuditRunItem[]>>({});
  const [scanBranchByRepo, setScanBranchByRepo] = useState<Record<string, string>>({});
  const [scanningRepoId, setScanningRepoId] = useState<string | null>(null);
  const [scanErrorByRepo, setScanErrorByRepo] = useState<Record<string, string | null>>(
    {},
  );

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [repoUrl, setRepoUrl] = useState("");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const refreshRepoAudits = useCallback(async (repoIds: readonly string[]) => {
    if (repoIds.length === 0) {
      return;
    }

    const settled = await Promise.allSettled(
      repoIds.map(async (id) => {
        const res = await listRepositoryAudits(id, 5);
        return { id, audits: res.audits };
      }),
    );

    const unauthorized = settled.some(
      (entry) =>
        entry.status === "rejected" &&
        entry.reason instanceof ApiError &&
        entry.reason.status === 401,
    );
    if (unauthorized) {
      setUser(null);
      setRepositories([]);
      setAuditsByRepo({});
      return;
    }

    setAuditsByRepo((prev) => {
      const next = { ...prev };
      for (const entry of settled) {
        if (entry.status === "fulfilled") {
          next[entry.value.id] = entry.value.audits;
        }
      }
      return next;
    });
  }, []);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const currentUser = await fetchCurrentUser();
      setUser(currentUser);
      if (currentUser) {
        const repos = await listRepositories();
        setRepositories(repos);
        await refreshRepoAudits(repos.map((r) => r.id));
      } else {
        setRepositories([]);
        setAuditsByRepo({});
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setRepositories([]);
        setAuditsByRepo({});
        return;
      }
      setLoadError(
        err instanceof Error
          ? err.message
          : "Unable to load dashboard. Please try again.",
      );
    } finally {
      setLoading(false);
    }
  }, [refreshRepoAudits]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const activeRepoIds = useMemo(
    () =>
      repositories
        .filter((repo) =>
          (auditsByRepo[repo.id] ?? []).some((audit) => isAuditInFlight(audit.status)),
        )
        .map((repo) => repo.id),
    [repositories, auditsByRepo],
  );
  const activeRepoKey = activeRepoIds.join(",");

  useEffect(() => {
    if (!activeRepoKey) {
      return;
    }
    const ids = activeRepoKey.split(",").filter(Boolean);
    const timer = setInterval(() => {
      void refreshRepoAudits(ids);
    }, 3000);
    return () => clearInterval(timer);
  }, [activeRepoKey, refreshRepoAudits]);

  async function handleAddRepository(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);

    const trimmedUrl = repoUrl.trim();
    if (!trimmedUrl) {
      setFormError("Please enter a GitHub repository URL.");
      return;
    }

    setSubmitting(true);
    try {
      const branchValue = defaultBranch.trim() || undefined;
      const saved = await registerRepository({
        githubRepoUrl: trimmedUrl,
        defaultBranch: branchValue,
      });

      setRepositories((prev) => [saved, ...prev.filter((item) => item.id !== saved.id)]);
      setRepoUrl("");
      setDefaultBranch("main");
      void refreshRepoAudits([saved.id]);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setRepositories([]);
        setAuditsByRepo({});
        return;
      }
      if (err instanceof ApiError) {
        setFormError(err.message);
      } else {
        setFormError("Could not register repository. Please try again.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleTriggerScan(repo: RepositoryItem) {
    setScanErrorByRepo((prev) => ({ ...prev, [repo.id]: null }));
    setScanningRepoId(repo.id);
    try {
      const refOverride = scanBranchByRepo[repo.id]?.trim() || undefined;
      const created = await triggerRepositoryScan(repo.id, refOverride);
      setAuditsByRepo((prev) => ({
        ...prev,
        [repo.id]: [created, ...(prev[repo.id] ?? []).filter((a) => a.id !== created.id)],
      }));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setRepositories([]);
        setAuditsByRepo({});
        return;
      }
      const message =
        err instanceof ApiError
          ? err.message
          : "Could not start security scan. Please try again.";
      setScanErrorByRepo((prev) => ({ ...prev, [repo.id]: message }));
    } finally {
      setScanningRepoId(null);
    }
  }

  if (loading) {
    return (
      <main className="mx-auto max-w-5xl space-y-6 px-6 py-12">
        <div className="h-8 w-56 animate-pulse rounded-lg bg-slate-800" />
        <div className="h-36 animate-pulse rounded-xl border border-slate-800 bg-slate-900/60" />
        <div className="h-44 animate-pulse rounded-xl border border-slate-800 bg-slate-900/60" />
      </main>
    );
  }

  if (loadError) {
    return (
      <main className="mx-auto max-w-3xl px-6 py-16">
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6">
          <h1 className="text-lg font-semibold text-rose-200">
            Could not load dashboard
          </h1>
          <p className="mt-2 text-sm text-rose-300/90">{loadError}</p>
          <button
            type="button"
            onClick={() => void loadDashboard()}
            className="mt-4 rounded-lg bg-rose-500/20 px-4 py-2 text-xs font-medium text-rose-100 transition hover:bg-rose-500/30"
          >
            Retry
          </button>
        </div>
      </main>
    );
  }

  if (!user) {
    return (
      <main className="mx-auto max-w-2xl px-6 py-20">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center">
          <h1 className="text-2xl font-semibold text-slate-100">
            Sign in to connect repositories
          </h1>
          <p className="mt-3 text-sm text-slate-400">
            Authenticate with GitHub to register repositories, trigger static and AI
            security audits, and review Fix-or-Rebuild reports.
          </p>
          <a
            href={getGitHubLoginUrl()}
            className="mt-6 inline-flex items-center rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400"
          >
            Sign in with GitHub
          </a>
        </div>
      </main>
    );
  }

  return (
    <main className="mx-auto max-w-5xl space-y-8 px-6 py-10">
      <section className="flex flex-col justify-between gap-2 border-b border-slate-800 pb-6 sm:flex-row sm:items-end">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-emerald-400">
            Workspace
          </p>
          <h1 className="mt-1 text-2xl font-semibold text-slate-100">
            Welcome back, @{user.username}
          </h1>
        </div>
        <p className="text-xs text-slate-400">
          {repositories.length}{" "}
          {repositories.length === 1 ? "repository" : "repositories"} connected
        </p>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
        <h2 className="text-sm font-semibold text-slate-100">Add Repository</h2>
        <p className="mt-1 text-xs text-slate-400">
          Enter an HTTPS GitHub URL (for example,{" "}
          <code className="text-slate-300">https://github.com/owner/repo</code>).
        </p>

        <form
          onSubmit={handleAddRepository}
          className="mt-4 grid gap-3 sm:grid-cols-[1fr_160px_auto]"
        >
          <input
            type="url"
            required
            disabled={submitting}
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            placeholder="https://github.com/owner/repo"
            aria-label="GitHub repository URL"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
          />
          <input
            type="text"
            disabled={submitting}
            value={defaultBranch}
            onChange={(e) => setDefaultBranch(e.target.value)}
            placeholder="main"
            aria-label="Default branch"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            {submitting ? "Adding..." : "Add Repository"}
          </button>
        </form>

        {formError ? (
          <p className="mt-3 text-xs text-rose-400" role="alert">
            {formError}
          </p>
        ) : null}
      </section>

      <section className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200">Connected Repositories</h2>

        {repositories.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-8 text-center">
            <p className="text-sm font-medium text-slate-300">
              No repositories registered yet
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Add your first GitHub repository above to run a security audit.
            </p>
          </div>
        ) : (
          <div className="grid gap-4">
            {repositories.map((repo) => {
              const audits = auditsByRepo[repo.id] ?? [];
              const completedAudits = audits.filter(
                (audit) => audit.status === "completed",
              );
              const latestAudit = audits[0] ?? null;
              const isTriggering = scanningRepoId === repo.id;
              const scanError = scanErrorByRepo[repo.id];
              const statusMeta = latestAudit
                ? AUDIT_STATUS_META[latestAudit.status]
                : null;
              const verdictMeta =
                latestAudit?.verdict !== null && latestAudit?.verdict !== undefined
                  ? VERDICT_META[latestAudit.verdict]
                  : null;

              return (
                <div
                  key={repo.id}
                  className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5"
                >
                  <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                    <div>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="text-sm font-semibold text-slate-100">
                          {repo.owner}/{repo.name}
                        </span>
                        <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
                          {repo.defaultBranch}
                        </span>
                        {statusMeta ? (
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${statusMeta.badgeClass}`}
                          >
                            {statusMeta.label}
                          </span>
                        ) : null}
                        {verdictMeta ? (
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${verdictMeta.badgeClass}`}
                          >
                            {verdictMeta.label}
                            {latestAudit?.riskScore !== null &&
                            latestAudit?.riskScore !== undefined
                              ? ` (${latestAudit.riskScore}/100)`
                              : ""}
                          </span>
                        ) : null}
                      </div>
                      <a
                        href={repo.githubRepoUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="mt-1 inline-block text-xs text-slate-400 hover:text-emerald-400"
                      >
                        {repo.githubRepoUrl}
                      </a>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="text"
                        disabled={isTriggering}
                        value={scanBranchByRepo[repo.id] ?? ""}
                        onChange={(e) =>
                          setScanBranchByRepo((prev) => ({
                            ...prev,
                            [repo.id]: e.target.value,
                          }))
                        }
                        placeholder={repo.defaultBranch}
                        aria-label={`Scan branch or ref for ${repo.owner}/${repo.name}`}
                        className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
                      />
                      <button
                        type="button"
                        disabled={isTriggering}
                        onClick={() => void handleTriggerScan(repo)}
                        className="rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                      >
                        {isTriggering ? "Queueing..." : "Run Security Scan"}
                      </button>
                    </div>
                  </div>

                  {scanError ? (
                    <p className="text-xs text-rose-400" role="alert">
                      {scanError}
                    </p>
                  ) : null}

                  <div className="flex flex-col justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs text-slate-400 sm:flex-row sm:items-center">
                    {latestAudit ? (
                      <div className="flex flex-wrap items-center gap-3">
                        <span>
                          Latest scan:{" "}
                          <strong className="font-medium text-slate-200">
                            {formatTimestamp(latestAudit.createdAt)}
                          </strong>
                        </span>
                        {audits.length > 1 ? (
                          <span className="text-slate-500">
                            ({audits.length} recent runs)
                          </span>
                        ) : null}
                      </div>
                    ) : (
                      <span>No security scans run yet.</span>
                    )}

                    <div className="flex flex-wrap items-center gap-3">
                      {audits.slice(1, 3).map((older) => (
                        <Link
                          key={older.id}
                          href={`/audits/${older.id}`}
                          className="text-slate-400 underline-offset-2 transition hover:text-slate-200 hover:underline"
                        >
                          {formatTimestamp(older.createdAt)}
                        </Link>
                      ))}
                      {completedAudits.length >= 2 ? (
                        <Link
                          href={`/repositories/${encodeURIComponent(repo.id)}/compare?base=${encodeURIComponent(completedAudits[1].id)}&head=${encodeURIComponent(completedAudits[0].id)}`}
                          className="inline-flex items-center rounded-md border border-slate-700 bg-slate-900 px-3 py-1 text-xs font-medium text-slate-200 transition hover:border-emerald-500/60 hover:text-emerald-300"
                        >
                          Compare Scans
                        </Link>
                      ) : null}
                      {latestAudit ? (
                        <Link
                          href={`/audits/${latestAudit.id}`}
                          className="inline-flex items-center rounded-md border border-slate-700 bg-slate-800/80 px-3 py-1 text-xs font-medium text-slate-100 transition hover:border-emerald-500/60 hover:text-emerald-300"
                        >
                          View Audit Report →
                        </Link>
                      ) : null}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </main>
  );
}
