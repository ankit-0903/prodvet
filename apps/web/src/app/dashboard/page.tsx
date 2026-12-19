"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiError,
  fetchCurrentUser,
  getGitHubLoginUrl,
  listRepositories,
  registerRepository,
  type RepositoryItem,
  type UserProfile,
} from "../../lib/api";

export default function DashboardPage() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [repositories, setRepositories] = useState<RepositoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [repoUrl, setRepoUrl] = useState("");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const currentUser = await fetchCurrentUser();
      setUser(currentUser);
      if (currentUser) {
        const repos = await listRepositories();
        setRepositories(repos);
      } else {
        setRepositories([]);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setRepositories([]);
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
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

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
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setRepositories([]);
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
              Add your first GitHub repository above to prepare it for security scanning.
            </p>
          </div>
        ) : (
          <div className="grid gap-3">
            {repositories.map((repo) => (
              <div
                key={repo.id}
                className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5 sm:flex-row sm:items-center"
              >
                <div>
                  <div className="flex items-center gap-2.5">
                    <span className="text-sm font-semibold text-slate-100">
                      {repo.owner}/{repo.name}
                    </span>
                    <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
                      {repo.defaultBranch}
                    </span>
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
                <span className="text-xs text-slate-500">
                  Added {new Date(repo.createdAt).toLocaleDateString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
