"use client";

import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  compareRepositoryAudits,
  fetchCurrentUser,
  fetchScanDetail,
  getGitHubLoginUrl,
  listRepositoryAudits,
  type AuditComparisonResponse,
  type AuditRunItem,
  type ComparisonDirection,
  type FindingItem,
  type FindingSeverity,
  type RepositoryItem,
  type UserProfile,
} from "../../../../lib/api";
import {
  CATEGORY_LABELS,
  CATEGORY_STATUS_META,
  formatTimestamp,
  SEVERITY_META,
  VERDICT_META,
} from "../../../../lib/auditUi";

type DiffTab = "all" | "resolved" | "new" | "unchanged";

const ALL_SEVERITIES: readonly FindingSeverity[] = ["critical", "high", "medium", "low"];

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const DIRECTION_BADGE: Record<
  ComparisonDirection,
  { label: string; badgeClass: string }
> = {
  improved: {
    label: "Improved",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  },
  regressed: {
    label: "Regressed",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  },
  unchanged: {
    label: "Unchanged Verdict",
    badgeClass: "border-slate-600 bg-slate-800 text-slate-300",
  },
};

function formatSignedDelta(delta: number, suffix: string = ""): string {
  if (delta > 0) {
    return `+${delta}${suffix}`;
  }
  return `${delta}${suffix}`;
}

function formatAuditOptionLabel(audit: AuditRunItem): string {
  const sha = audit.commitSha ? audit.commitSha.slice(0, 7) : "no-sha";
  const score = audit.riskScore !== null ? `${audit.riskScore}/100` : "n/a";
  return `${formatTimestamp(audit.completedAt ?? audit.createdAt)} · ${sha} · ${score}`;
}

function sortAuditsNewestFirst(audits: readonly AuditRunItem[]): AuditRunItem[] {
  return [...audits].sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
  );
}

function mergeCompletedAudits(
  historyAudits: readonly AuditRunItem[],
  extraAudits: readonly AuditRunItem[],
): AuditRunItem[] {
  const byId = new Map<string, AuditRunItem>();
  for (const audit of historyAudits) {
    if (audit.status === "completed") {
      byId.set(audit.id, audit);
    }
  }
  for (const audit of extraAudits) {
    if (audit.status === "completed" && !byId.has(audit.id)) {
      byId.set(audit.id, audit);
    }
  }
  return sortAuditsNewestFirst(Array.from(byId.values()));
}

function pickPairFromCompleted(
  completedAudits: readonly AuditRunItem[],
  requestedBase: string | null,
  requestedHead: string | null,
): { baseId: string; headId: string } | null {
  if (completedAudits.length < 2) {
    return null;
  }

  const headIndex = requestedHead
    ? completedAudits.findIndex((a) => a.id === requestedHead)
    : 0;
  const resolvedHeadIdx = headIndex !== -1 ? headIndex : 0;
  const validHead = completedAudits[resolvedHeadIdx]!.id;

  let validBase = "";
  if (requestedBase) {
    validBase = requestedBase;
  } else {
    // History is newest-first, so the next index is the next older completed scan.
    validBase = completedAudits[resolvedHeadIdx + 1]?.id ?? "";
  }

  return { baseId: validBase, headId: validHead };
}

function ComparePageSkeleton() {
  return (
    <main className="mx-auto max-w-6xl space-y-6 px-6 py-12">
      <div className="h-7 w-44 animate-pulse rounded-lg bg-slate-800" />
      <div className="h-44 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60" />
      <div className="h-64 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60" />
    </main>
  );
}

function CompareRepositoryAuditsContent() {
  const params = useParams<{ id: string }>();
  const searchParams = useSearchParams();
  const router = useRouter();

  const repositoryId = typeof params?.id === "string" ? params.id : "";
  const queryBase = searchParams.get("base");
  const queryHead = searchParams.get("head");

  const activeRepoRef = useRef(repositoryId);
  activeRepoRef.current = repositoryId;
  const loadSeqRef = useRef(0);
  const pairSeqRef = useRef(0);
  const compareReqSeqRef = useRef(0);

  const [user, setUser] = useState<UserProfile | null>(null);
  const [repository, setRepository] = useState<RepositoryItem | null>(null);
  const [historyAudits, setHistoryAudits] = useState<AuditRunItem[]>([]);
  const [extraAudits, setExtraAudits] = useState<AuditRunItem[]>([]);
  const extraAuditsRef = useRef<AuditRunItem[]>([]);
  extraAuditsRef.current = extraAudits;
  const [repoLoaded, setRepoLoaded] = useState(false);
  const [baseId, setBaseId] = useState<string>("");
  const [headId, setHeadId] = useState<string>("");
  const [comparison, setComparison] = useState<AuditComparisonResponse | null>(null);

  const [loadingInitial, setLoadingInitial] = useState(true);
  const [resolvingPair, setResolvingPair] = useState(false);
  const [pairResolved, setPairResolved] = useState(false);
  const [comparing, setComparing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [selectionNotice, setSelectionNotice] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<DiffTab>("all");
  const [severityFilter, setSeverityFilter] = useState<"all" | FindingSeverity>("all");
  const [searchQuery, setSearchQuery] = useState("");

  const completedAudits = useMemo(
    () => mergeCompletedAudits(historyAudits, extraAudits),
    [historyAudits, extraAudits],
  );

  const activeComparison = useMemo(
    () =>
      pairResolved &&
      comparison &&
      comparison.baseAudit.id === baseId &&
      comparison.headAudit.id === headId
        ? comparison
        : null,
    [pairResolved, comparison, baseId, headId],
  );

  const hasUnresolvedQueryId = useMemo(() => {
    const known = new Set(completedAudits.map((a) => a.id));
    return [queryBase, queryHead].some(
      (id) => typeof id === "string" && id.length > 0 && !known.has(id),
    );
  }, [completedAudits, queryBase, queryHead]);

  const runCompare = useCallback(
    async (repoId: string, nextBaseId: string, nextHeadId: string) => {
      const seq = ++compareReqSeqRef.current;
      setComparing(true);
      setCompareError(null);
      setComparison((prev) =>
        prev && prev.baseAudit.id === nextBaseId && prev.headAudit.id === nextHeadId
          ? prev
          : null,
      );
      try {
        const result = await compareRepositoryAudits(repoId, nextBaseId, nextHeadId);
        if (compareReqSeqRef.current !== seq || activeRepoRef.current !== repoId) {
          return;
        }
        setComparison(result);
      } catch (err) {
        if (compareReqSeqRef.current !== seq || activeRepoRef.current !== repoId) {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          setUser(null);
          setComparison(null);
          return;
        }
        setCompareError(
          err instanceof Error ? err.message : "Failed to compare selected audit runs.",
        );
        setComparison(null);
      } finally {
        if (compareReqSeqRef.current === seq && activeRepoRef.current === repoId) {
          setComparing(false);
        }
      }
    },
    [],
  );

  const loadRepoHistory = useCallback(async () => {
    const requestedRepoId = repositoryId;
    if (!requestedRepoId) {
      setLoadError("Invalid repository identifier.");
      setLoadingInitial(false);
      return;
    }

    const seq = ++loadSeqRef.current;
    pairSeqRef.current += 1;
    compareReqSeqRef.current += 1;
    setLoadingInitial(true);
    setResolvingPair(false);
    setPairResolved(false);
    setComparing(false);
    setLoadError(null);
    setCompareError(null);
    setSelectionNotice(null);
    setRepoLoaded(false);
    extraAuditsRef.current = [];
    setExtraAudits([]);

    try {
      const currentUser = await fetchCurrentUser();
      if (loadSeqRef.current !== seq || activeRepoRef.current !== requestedRepoId) {
        return;
      }
      setUser(currentUser);
      if (!currentUser) {
        setRepository(null);
        setHistoryAudits([]);
        setComparison(null);
        return;
      }

      const history = await listRepositoryAudits(requestedRepoId, 50);
      if (loadSeqRef.current !== seq || activeRepoRef.current !== requestedRepoId) {
        return;
      }

      setRepository(history.repository);
      setHistoryAudits(history.audits);
      setRepoLoaded(true);
    } catch (err) {
      if (loadSeqRef.current !== seq || activeRepoRef.current !== requestedRepoId) {
        return;
      }
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setComparison(null);
        return;
      }
      setLoadError(
        err instanceof Error ? err.message : "Unable to load repository scan comparison.",
      );
    } finally {
      if (loadSeqRef.current === seq && activeRepoRef.current === requestedRepoId) {
        setLoadingInitial(false);
      }
    }
  }, [repositoryId]);

  useEffect(() => {
    void loadRepoHistory();
  }, [loadRepoHistory]);

  useEffect(() => {
    if (!repoLoaded || !user || !repositoryId) {
      return;
    }

    const requestedRepoId = repositoryId;
    const seq = ++pairSeqRef.current;
    // Supersede any in-flight comparison request tied to a previous URL/pair generation.
    compareReqSeqRef.current += 1;
    setPairResolved(false);
    setComparing(false);
    setCompareError(null);
    setSelectionNotice(null);

    const resolveAndCompare = async () => {
      const currentExtras = extraAuditsRef.current;
      const knownIds = new Set(
        mergeCompletedAudits(historyAudits, currentExtras).map((a) => a.id),
      );
      const missingRequested = Array.from(new Set([queryBase, queryHead])).filter(
        (id): id is string =>
          typeof id === "string" && id.length > 0 && !knownIds.has(id),
      );

      let mergedCompleted = mergeCompletedAudits(historyAudits, currentExtras);

      if (missingRequested.length > 0) {
        setResolvingPair(true);
        const fetchedAudits: AuditRunItem[] = [];
        try {
          for (const requestedId of missingRequested) {
            const detail = await fetchScanDetail(requestedId);
            if (pairSeqRef.current !== seq || activeRepoRef.current !== requestedRepoId) {
              return;
            }
            if (detail.auditRun.repositoryId !== requestedRepoId) {
              setCompareError("Requested audit run does not belong to this repository.");
              setComparison(null);
              return;
            }
            if (detail.auditRun.status !== "completed") {
              setCompareError(
                "Audit comparison is only available after both requested runs complete.",
              );
              setComparison(null);
              return;
            }
            fetchedAudits.push(detail.auditRun);
          }
        } catch (err) {
          if (pairSeqRef.current !== seq || activeRepoRef.current !== requestedRepoId) {
            return;
          }
          if (err instanceof ApiError && err.status === 401) {
            setUser(null);
            setComparison(null);
            return;
          }
          setCompareError(
            err instanceof Error
              ? err.message
              : "Requested audit run could not be loaded for comparison.",
          );
          setComparison(null);
          return;
        } finally {
          if (pairSeqRef.current === seq && activeRepoRef.current === requestedRepoId) {
            setResolvingPair(false);
          }
        }

        if (fetchedAudits.length > 0) {
          const nextExtras = [...currentExtras];
          for (const item of fetchedAudits) {
            if (!nextExtras.some((existing) => existing.id === item.id)) {
              nextExtras.push(item);
            }
          }
          extraAuditsRef.current = nextExtras;
          setExtraAudits(nextExtras);
          mergedCompleted = mergeCompletedAudits(historyAudits, nextExtras);
        }
      } else {
        setResolvingPair(false);
      }

      const pair = pickPairFromCompleted(mergedCompleted, queryBase, queryHead);
      if (!pair) {
        setBaseId("");
        setHeadId("");
        setComparison(null);
        return;
      }

      setBaseId(pair.baseId);
      setHeadId(pair.headId);

      if (!pair.baseId) {
        setPairResolved(false);
        setComparison(null);
        setSelectionNotice(
          "No earlier completed scan is available before the selected scan in loaded history. Choose a Before (Base) scan below to compare.",
        );
        return;
      }

      setPairResolved(true);
      await runCompare(requestedRepoId, pair.baseId, pair.headId);
    };

    void resolveAndCompare();
  }, [repoLoaded, user, repositoryId, historyAudits, queryBase, queryHead, runCompare]);

  function handleSelectPair(nextBaseId: string, nextHeadId: string) {
    const query = new URLSearchParams();
    if (nextBaseId) {
      query.set("base", nextBaseId);
    }
    if (nextHeadId) {
      query.set("head", nextHeadId);
    }
    router.replace(
      `/repositories/${encodeURIComponent(repositoryId)}/compare?${query.toString()}`,
    );
  }

  const matchesFilter = useCallback(
    (item: FindingItem): boolean => {
      if (severityFilter !== "all" && item.severity !== severityFilter) {
        return false;
      }
      const q = searchQuery.trim().toLowerCase();
      if (q) {
        const haystack =
          `${item.filePath} ${item.ruleId} ${item.title} ${item.description}`.toLowerCase();
        if (!haystack.includes(q)) {
          return false;
        }
      }
      return true;
    },
    [severityFilter, searchQuery],
  );

  const filteredResolved = useMemo(
    () => (activeComparison ? activeComparison.resolved.filter(matchesFilter) : []),
    [activeComparison, matchesFilter],
  );
  const filteredNew = useMemo(
    () => (activeComparison ? activeComparison.new.filter(matchesFilter) : []),
    [activeComparison, matchesFilter],
  );
  const filteredUnchanged = useMemo(
    () =>
      activeComparison
        ? activeComparison.unchanged.filter((pair) => matchesFilter(pair.head))
        : [],
    [activeComparison, matchesFilter],
  );

  if (loadingInitial) {
    return <ComparePageSkeleton />;
  }

  if (loadError) {
    return (
      <main className="mx-auto max-w-3xl space-y-4 px-6 py-16">
        <Link
          href="/dashboard"
          className="inline-block text-xs font-medium text-slate-400 hover:text-emerald-400"
        >
          ← Back to Dashboard
        </Link>
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6">
          <h1 className="text-lg font-semibold text-rose-200">
            Could not load scan comparison
          </h1>
          <p className="mt-2 text-sm text-rose-300/90">{loadError}</p>
          <button
            type="button"
            onClick={() => void loadRepoHistory()}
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
            Sign in to compare security scans
          </h1>
          <p className="mt-3 text-sm text-slate-400">
            Before vs. After scan comparisons are restricted to repository owners.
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

  if (
    (resolvingPair || hasUnresolvedQueryId) &&
    completedAudits.length < 2 &&
    !compareError
  ) {
    return <ComparePageSkeleton />;
  }

  if (completedAudits.length < 2) {
    const singleAudit = completedAudits[0] ?? null;
    return (
      <main className="mx-auto max-w-4xl space-y-6 px-6 py-12">
        <Link
          href="/dashboard"
          className="inline-flex items-center text-xs font-medium text-slate-400 transition hover:text-emerald-400"
        >
          ← Back to Dashboard
        </Link>
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8">
          <h1 className="text-xl font-semibold text-slate-100">
            {repository ? `${repository.owner}/${repository.name}` : "Repository"} —
            Before vs. After Comparison
          </h1>
          {compareError ? (
            <p className="mt-3 text-sm text-rose-300" role="alert">
              {compareError}
            </p>
          ) : (
            <p className="mt-3 text-sm text-slate-300">
              At least two completed security scans are required to compare findings and
              Fix-or-Rebuild scores across commits.
            </p>
          )}
          <div className="mt-6 flex flex-wrap gap-3">
            <Link
              href="/dashboard"
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
            >
              Run Another Scan on Dashboard
            </Link>
            {singleAudit ? (
              <Link
                href={`/audits/${encodeURIComponent(singleAudit.id)}`}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500"
              >
                View Latest Audit Report →
              </Link>
            ) : null}
          </div>
        </div>
      </main>
    );
  }

  const summary = activeComparison?.summary;
  const baseAudit = activeComparison?.baseAudit;
  const headAudit = activeComparison?.headAudit;
  const verdictDirectionMeta = summary
    ? DIRECTION_BADGE[summary.verdictTransition.direction]
    : null;
  const scoreDeltaClass =
    summary === undefined || summary.riskScoreDelta === 0
      ? "border-slate-700 bg-slate-800 text-slate-300"
      : summary.riskScoreDelta < 0
        ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
        : "border-rose-500/40 bg-rose-500/15 text-rose-300";

  const showResolved = activeTab === "all" || activeTab === "resolved";
  const showNew = activeTab === "all" || activeTab === "new";
  const showUnchanged = activeTab === "all" || activeTab === "unchanged";

  return (
    <main className="mx-auto max-w-6xl space-y-8 px-6 py-10">
      <section className="space-y-4 border-b border-slate-800 pb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            href="/dashboard"
            className="inline-flex items-center text-xs font-medium text-slate-400 transition hover:text-emerald-400"
          >
            ← Back to Dashboard
          </Link>
          {baseId && headId ? (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Link
                href={`/audits/${encodeURIComponent(baseId)}`}
                className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-300 transition hover:border-slate-500 hover:text-white"
              >
                Inspect Before Scan
              </Link>
              <Link
                href={`/audits/${encodeURIComponent(headId)}`}
                className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-300 transition hover:border-slate-500 hover:text-white"
              >
                Inspect After Scan
              </Link>
            </div>
          ) : null}
        </div>

        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <h1 className="text-2xl font-semibold text-slate-100">
              {repository ? `${repository.owner}/${repository.name}` : "Repository"} —
              Before vs. After
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Compare two completed scans to track fixed vulnerabilities, new regressions,
              and Fix-or-Rebuild risk deltas across commits.
            </p>
          </div>
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              disabled={!pairResolved || !baseId || !headId || resolvingPair || comparing}
              onClick={() => handleSelectPair(headId, baseId)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-emerald-500/60 hover:text-emerald-300 disabled:opacity-50"
            >
              Swap Before ↔ After
            </button>
            <button
              type="button"
              disabled={!pairResolved || !baseId || !headId || resolvingPair || comparing}
              onClick={() => void runCompare(repositoryId, baseId, headId)}
              className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
            >
              {comparing ? "Comparing..." : "Refresh"}
            </button>
          </div>
        </div>

        <div className="grid gap-4 pt-2 md:grid-cols-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <label
              htmlFor="base-audit-select"
              className="block text-xs font-semibold uppercase tracking-wider text-slate-400"
            >
              Before (Base Scan)
            </label>
            <select
              id="base-audit-select"
              value={baseId}
              disabled={comparing}
              onChange={(e) => handleSelectPair(e.target.value, headId)}
              className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
            >
              <option value="" disabled>
                Select an earlier Before (Base) scan...
              </option>
              {completedAudits.map((audit) => (
                <option key={audit.id} value={audit.id}>
                  {formatAuditOptionLabel(audit)}
                </option>
              ))}
            </select>
            {baseAudit ? (
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="font-mono text-slate-300">
                  {baseAudit.commitSha ? baseAudit.commitSha.slice(0, 12) : "No SHA"}
                </span>
                <span>•</span>
                <span>Score: {baseAudit.riskScore ?? 0}/100</span>
                {baseAudit.verdict ? (
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${VERDICT_META[baseAudit.verdict].badgeClass}`}
                  >
                    {VERDICT_META[baseAudit.verdict].label}
                  </span>
                ) : null}
              </div>
            ) : null}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <label
              htmlFor="head-audit-select"
              className="block text-xs font-semibold uppercase tracking-wider text-emerald-400"
            >
              After (Head Scan)
            </label>
            <select
              id="head-audit-select"
              value={headId}
              disabled={comparing}
              onChange={(e) => handleSelectPair(baseId, e.target.value)}
              className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
            >
              {completedAudits.map((audit) => (
                <option key={audit.id} value={audit.id}>
                  {formatAuditOptionLabel(audit)}
                </option>
              ))}
            </select>
            {headAudit ? (
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="font-mono text-slate-300">
                  {headAudit.commitSha ? headAudit.commitSha.slice(0, 12) : "No SHA"}
                </span>
                <span>•</span>
                <span>Score: {headAudit.riskScore ?? 0}/100</span>
                {headAudit.verdict ? (
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${VERDICT_META[headAudit.verdict].badgeClass}`}
                  >
                    {VERDICT_META[headAudit.verdict].label}
                  </span>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>

        {compareError ? (
          <p className="text-xs text-rose-400" role="alert">
            {compareError}
          </p>
        ) : null}
        {selectionNotice ? (
          <p
            className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
            role="status"
          >
            {selectionNotice}
          </p>
        ) : null}
      </section>

      {summary ? (
        <>
          <section className="grid gap-4 md:grid-cols-4">
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 md:col-span-2">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Fix-or-Rebuild Score Delta
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <span className="text-2xl font-bold text-slate-200">
                  {summary.baseRiskScore}
                  <span className="mx-2 text-base font-normal text-slate-500">→</span>
                  {summary.headRiskScore}
                  <span className="ml-1 text-sm font-normal text-slate-400">/100</span>
                </span>
                <span
                  className={`rounded-full border px-3 py-1 text-xs font-semibold ${scoreDeltaClass}`}
                >
                  {formatSignedDelta(summary.riskScoreDelta, " pts")}
                </span>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                {summary.verdictTransition.from ? (
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-medium ${VERDICT_META[summary.verdictTransition.from].badgeClass}`}
                  >
                    {VERDICT_META[summary.verdictTransition.from].label}
                  </span>
                ) : null}
                <span className="text-slate-500">→</span>
                {summary.verdictTransition.to ? (
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-medium ${VERDICT_META[summary.verdictTransition.to].badgeClass}`}
                  >
                    {VERDICT_META[summary.verdictTransition.to].label}
                  </span>
                ) : null}
                {verdictDirectionMeta ? (
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-medium ${verdictDirectionMeta.badgeClass}`}
                  >
                    {verdictDirectionMeta.label}
                  </span>
                ) : null}
              </div>
            </div>

            <button
              type="button"
              onClick={() => setActiveTab("resolved")}
              className="rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-5 text-left transition hover:border-emerald-400"
            >
              <p className="text-xs font-medium uppercase tracking-wider text-emerald-300">
                Resolved (Fixed)
              </p>
              <p className="mt-2 text-3xl font-bold text-emerald-200">
                {summary.resolvedCount}
              </p>
              <p className="mt-1 text-xs text-emerald-300/80">
                Cleared between base and head
              </p>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab("new")}
              className="rounded-2xl border border-rose-500/30 bg-rose-500/10 p-5 text-left transition hover:border-rose-400"
            >
              <p className="text-xs font-medium uppercase tracking-wider text-rose-300">
                New Regressions
              </p>
              <p className="mt-2 text-3xl font-bold text-rose-200">{summary.newCount}</p>
              <p className="mt-1 text-xs text-rose-300/80">
                Introduced in head ({summary.unchangedCount} unchanged)
              </p>
            </button>
          </section>

          <section className="space-y-3">
            <h2 className="text-sm font-semibold text-slate-200">Domain Risk Changes</h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {summary.categoryDeltas.map((cat) => {
                const deltaColor =
                  cat.riskScoreDelta < 0
                    ? "text-emerald-300"
                    : cat.riskScoreDelta > 0
                      ? "text-rose-300"
                      : "text-slate-400";
                const baseStatusMeta = CATEGORY_STATUS_META[cat.baseStatus];
                const headStatusMeta = CATEGORY_STATUS_META[cat.headStatus];
                return (
                  <div
                    key={cat.category}
                    className="rounded-xl border border-slate-800 bg-slate-900/50 p-4"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-100">
                        {CATEGORY_LABELS[cat.category]}
                      </span>
                      <span className={`text-xs font-semibold ${deltaColor}`}>
                        {formatSignedDelta(cat.riskScoreDelta, " pts")}
                      </span>
                    </div>
                    <div className="mt-2 flex items-center justify-between text-xs text-slate-400">
                      <span>
                        Risk: {cat.baseRiskScore} → {cat.headRiskScore}
                      </span>
                      <span>
                        Findings: {cat.baseFindingCount} → {cat.headFindingCount}
                      </span>
                    </div>
                    <div className="mt-2 flex items-center gap-1.5 text-[10px]">
                      <span
                        className={`rounded-full border px-2 py-0.5 font-medium ${baseStatusMeta.badgeClass}`}
                      >
                        {baseStatusMeta.label}
                      </span>
                      <span className="text-slate-500">→</span>
                      <span
                        className={`rounded-full border px-2 py-0.5 font-medium ${headStatusMeta.badgeClass}`}
                      >
                        {headStatusMeta.label}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          <section className="space-y-4">
            <div className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4 lg:flex-row lg:items-center">
              <div className="flex flex-wrap gap-2">
                {(
                  [
                    {
                      id: "all",
                      label: `All (${(activeComparison?.resolved.length ?? 0) + (activeComparison?.new.length ?? 0) + (activeComparison?.unchanged.length ?? 0)})`,
                    },
                    {
                      id: "resolved",
                      label: `Resolved (${activeComparison?.resolved.length ?? 0})`,
                    },
                    { id: "new", label: `New (${activeComparison?.new.length ?? 0})` },
                    {
                      id: "unchanged",
                      label: `Unchanged (${activeComparison?.unchanged.length ?? 0})`,
                    },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                      activeTab === tab.id
                        ? "border-emerald-500/60 bg-emerald-500/15 text-emerald-200"
                        : "border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-500"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Filter comparison by severity"
                  value={severityFilter}
                  onChange={(e) =>
                    setSeverityFilter(e.target.value as "all" | FindingSeverity)
                  }
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="all">All Severities</option>
                  {ALL_SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {SEVERITY_META[sev].label}
                    </option>
                  ))}
                </select>
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search file path, rule, or title..."
                  aria-label="Search comparison findings"
                  className="w-60 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>

            {showNew ? (
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-rose-300">
                  Newly Introduced Findings ({filteredNew.length})
                </h3>
                {filteredNew.length === 0 ? (
                  <p className="rounded-xl border border-slate-800 bg-slate-900/30 p-4 text-xs text-slate-400">
                    No new regressions match the current filter.
                  </p>
                ) : (
                  filteredNew.map((finding) => (
                    <ComparisonFindingCard
                      key={`new-${finding.id}`}
                      finding={finding}
                      badgeLabel="NEW REGRESSION"
                      badgeClass="border-rose-500/50 bg-rose-500/20 text-rose-200"
                    />
                  ))
                )}
              </div>
            ) : null}

            {showResolved ? (
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-emerald-300">
                  Resolved Findings ({filteredResolved.length})
                </h3>
                {filteredResolved.length === 0 ? (
                  <p className="rounded-xl border border-slate-800 bg-slate-900/30 p-4 text-xs text-slate-400">
                    No resolved findings match the current filter.
                  </p>
                ) : (
                  filteredResolved.map((finding) => (
                    <ComparisonFindingCard
                      key={`resolved-${finding.id}`}
                      finding={finding}
                      badgeLabel="RESOLVED"
                      badgeClass="border-emerald-500/50 bg-emerald-500/20 text-emerald-200"
                    />
                  ))
                )}
              </div>
            ) : null}

            {showUnchanged ? (
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-slate-300">
                  Unchanged Findings ({filteredUnchanged.length})
                </h3>
                {filteredUnchanged.length === 0 ? (
                  <p className="rounded-xl border border-slate-800 bg-slate-900/30 p-4 text-xs text-slate-400">
                    No unchanged findings match the current filter.
                  </p>
                ) : (
                  filteredUnchanged.map((pair) => {
                    const severityChanged = pair.base.severity !== pair.head.severity;
                    const severityEscalated =
                      SEVERITY_RANK[pair.head.severity] >
                      SEVERITY_RANK[pair.base.severity];
                    const badgeLabel = severityChanged
                      ? `SEVERITY ${SEVERITY_META[pair.base.severity].label.toUpperCase()} → ${SEVERITY_META[pair.head.severity].label.toUpperCase()}`
                      : "UNCHANGED";
                    const badgeClass = !severityChanged
                      ? "border-slate-600 bg-slate-800 text-slate-300"
                      : severityEscalated
                        ? "border-rose-500/50 bg-rose-500/20 text-rose-200"
                        : "border-emerald-500/50 bg-emerald-500/20 text-emerald-200";
                    return (
                      <ComparisonFindingCard
                        key={`unchanged-${pair.base.id}-${pair.head.id}`}
                        finding={pair.head}
                        badgeLabel={badgeLabel}
                        badgeClass={badgeClass}
                        lineShiftNote={
                          pair.base.lineNumber !== pair.head.lineNumber
                            ? `Moved from line ${pair.base.lineNumber ?? "?"} to ${pair.head.lineNumber ?? "?"}`
                            : undefined
                        }
                      />
                    );
                  })
                )}
              </div>
            ) : null}
          </section>
        </>
      ) : null}
    </main>
  );
}

function ComparisonFindingCard({
  finding,
  badgeLabel,
  badgeClass,
  lineShiftNote,
}: {
  finding: FindingItem;
  badgeLabel: string;
  badgeClass: string;
  lineShiftNote?: string;
}) {
  const sevMeta = SEVERITY_META[finding.severity];
  return (
    <article
      className={`space-y-3 rounded-xl border bg-slate-900/60 p-5 ${sevMeta.cardBorderClass}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${badgeClass}`}
        >
          {badgeLabel}
        </span>
        <span
          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${sevMeta.badgeClass}`}
        >
          {sevMeta.label}
        </span>
        <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
          {CATEGORY_LABELS[finding.category]}
        </span>
        <span className="font-mono text-xs text-slate-400">{finding.ruleId}</span>
        {lineShiftNote ? (
          <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200">
            {lineShiftNote}
          </span>
        ) : null}
      </div>

      <div>
        <h4 className="text-sm font-semibold text-slate-100">{finding.title}</h4>
        <p className="mt-1 font-mono text-xs text-emerald-300/90">
          {finding.filePath}
          {finding.lineNumber !== null ? `:${finding.lineNumber}` : ""}
        </p>
        <p className="mt-2 text-xs leading-relaxed text-slate-300">
          {finding.description}
        </p>
      </div>

      {finding.evidenceRedacted ? (
        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
          <code>{finding.evidenceRedacted}</code>
        </pre>
      ) : null}
    </article>
  );
}

export default function CompareRepositoryAuditsPage() {
  return (
    <Suspense fallback={<ComparePageSkeleton />}>
      <CompareRepositoryAuditsContent />
    </Suspense>
  );
}
