"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  downloadScanReport,
  fetchCurrentUser,
  fetchScanDetail,
  getGitHubLoginUrl,
  triggerRepositoryScan,
  updateFindingStatus,
  type AuditDetailResponse,
  type AuditReportFormat,
  type FindingCategory,
  type FindingSeverity,
  type FindingStatus,
  type UserProfile,
} from "../../../lib/api";
import {
  AUDIT_STATUS_META,
  CATEGORY_LABELS,
  CATEGORY_STATUS_META,
  FINDING_STATUS_META,
  formatTimestamp,
  isAuditInFlight,
  SEVERITY_META,
  VERDICT_META,
} from "../../../lib/auditUi";

const ALL_STATUSES: readonly FindingStatus[] = [
  "open",
  "acknowledged",
  "fixed",
  "false_positive",
];

const ALL_SEVERITIES: readonly FindingSeverity[] = ["critical", "high", "medium", "low"];

const ALL_CATEGORIES: readonly FindingCategory[] = [
  "secrets",
  "auth",
  "database",
  "config",
  "dependencies",
  "architecture",
];

export default function AuditDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const auditId = typeof params?.id === "string" ? params.id : "";
  const activeAuditIdRef = useRef(auditId);
  activeAuditIdRef.current = auditId;

  const [user, setUser] = useState<UserProfile | null>(null);
  const [detail, setDetail] = useState<AuditDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [rerunning, setRerunning] = useState(false);
  const [rerunError, setRerunError] = useState<string | null>(null);
  const [exportingFormat, setExportingFormat] = useState<AuditReportFormat | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState<"all" | FindingSeverity>("all");
  const [categoryFilter, setCategoryFilter] = useState<"all" | FindingCategory>("all");
  const [statusFilter, setStatusFilter] = useState<"all" | FindingStatus>("all");
  const [searchQuery, setSearchQuery] = useState("");

  const [updatingFindingId, setUpdatingFindingId] = useState<string | null>(null);
  const [findingErrorById, setFindingErrorById] = useState<Record<string, string | null>>(
    {},
  );

  const loadAudit = useCallback(
    async (silent: boolean = false) => {
      const requestedId = auditId;
      if (!requestedId) {
        setLoadError("Invalid audit identifier.");
        setLoading(false);
        return;
      }

      if (!silent) {
        setLoading(true);
        setLoadError(null);
      }

      try {
        const currentUser = await fetchCurrentUser();
        if (activeAuditIdRef.current !== requestedId) {
          return;
        }
        setUser(currentUser);
        if (!currentUser) {
          setDetail(null);
          return;
        }
        const payload = await fetchScanDetail(requestedId);
        if (activeAuditIdRef.current !== requestedId) {
          return;
        }
        setDetail(payload);
      } catch (err) {
        if (activeAuditIdRef.current !== requestedId) {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          setUser(null);
          setDetail(null);
          return;
        }
        if (!silent) {
          setLoadError(
            err instanceof Error ? err.message : "Unable to load security audit details.",
          );
        }
      } finally {
        if (!silent && activeAuditIdRef.current === requestedId) {
          setLoading(false);
        }
      }
    },
    [auditId],
  );

  useEffect(() => {
    void loadAudit(false);
  }, [loadAudit]);

  const auditStatus = detail?.auditRun.status;
  useEffect(() => {
    if (!auditStatus || !isAuditInFlight(auditStatus)) {
      return;
    }
    const timer = setInterval(() => {
      void loadAudit(true);
    }, 3000);
    return () => clearInterval(timer);
  }, [auditStatus, loadAudit]);

  async function handleRerunScan() {
    if (!detail) {
      return;
    }
    setRerunError(null);
    setRerunning(true);
    try {
      const nextRun = await triggerRepositoryScan(
        detail.auditRun.repositoryId,
        detail.auditRun.repositoryDefaultBranch,
      );
      router.push(`/audits/${nextRun.id}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setDetail(null);
        return;
      }
      setRerunError(
        err instanceof ApiError ? err.message : "Failed to trigger new scan.",
      );
    } finally {
      setRerunning(false);
    }
  }

  async function handleExportReport(format: AuditReportFormat) {
    if (!detail || detail.auditRun.status !== "completed") {
      return;
    }
    const requestedId = detail.auditRun.id;
    setExportError(null);
    setExportingFormat(format);
    try {
      await downloadScanReport(requestedId, format);
    } catch (err) {
      if (activeAuditIdRef.current !== requestedId) {
        return;
      }
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setDetail(null);
        return;
      }
      setExportError(
        err instanceof ApiError ? err.message : "Failed to export audit report.",
      );
    } finally {
      setExportingFormat(null);
    }
  }

  async function handleFindingStatusChange(findingId: string, nextStatus: FindingStatus) {
    setFindingErrorById((prev) => ({ ...prev, [findingId]: null }));
    setUpdatingFindingId(findingId);
    try {
      const updated = await updateFindingStatus(findingId, nextStatus);
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              findings: prev.findings.map((item) =>
                item.id === updated.id ? updated : item,
              ),
            }
          : prev,
      );
      const refreshed = await fetchScanDetail(auditId);
      setDetail(refreshed);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setDetail(null);
        return;
      }
      const message =
        err instanceof ApiError
          ? err.message
          : "Could not update finding status. Please retry.";
      setFindingErrorById((prev) => ({ ...prev, [findingId]: message }));
    } finally {
      setUpdatingFindingId(null);
    }
  }

  const filteredFindings = useMemo(() => {
    const items = detail?.findings ?? [];
    const query = searchQuery.trim().toLowerCase();

    return items.filter((item) => {
      if (severityFilter !== "all" && item.severity !== severityFilter) {
        return false;
      }
      if (categoryFilter !== "all" && item.category !== categoryFilter) {
        return false;
      }
      if (statusFilter !== "all" && item.status !== statusFilter) {
        return false;
      }
      if (query) {
        const haystack =
          `${item.filePath} ${item.ruleId} ${item.title} ${item.description}`.toLowerCase();
        if (!haystack.includes(query)) {
          return false;
        }
      }
      return true;
    });
  }, [detail?.findings, severityFilter, categoryFilter, statusFilter, searchQuery]);

  const hasActiveFilters =
    severityFilter !== "all" ||
    categoryFilter !== "all" ||
    statusFilter !== "all" ||
    searchQuery.trim().length > 0;

  if (loading) {
    return (
      <main className="mx-auto max-w-6xl space-y-6 px-6 py-12">
        <div className="h-7 w-40 animate-pulse rounded-lg bg-slate-800" />
        <div className="h-44 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60" />
        <div className="h-64 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60" />
      </main>
    );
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
            Could not load audit report
          </h1>
          <p className="mt-2 text-sm text-rose-300/90">{loadError}</p>
          <button
            type="button"
            onClick={() => void loadAudit(false)}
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
            Sign in to inspect security reports
          </h1>
          <p className="mt-3 text-sm text-slate-400">
            Audit reports and finding triage controls are restricted to repository owners.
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

  if (!detail) {
    return null;
  }

  const { auditRun, breakdown, categoryBreakdown, scoreProjection } = detail;
  const statusMeta = AUDIT_STATUS_META[auditRun.status];
  const initialVerdictMeta =
    auditRun.verdict !== null ? VERDICT_META[auditRun.verdict] : null;
  const projectedVerdictMeta =
    scoreProjection !== null ? VERDICT_META[scoreProjection.projectedVerdict] : null;

  return (
    <main className="mx-auto max-w-6xl space-y-8 px-6 py-10">
      <section className="space-y-4 border-b border-slate-800 pb-6">
        <Link
          href="/dashboard"
          className="inline-flex items-center text-xs font-medium text-slate-400 transition hover:text-emerald-400"
        >
          ← Back to Dashboard
        </Link>

        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-semibold text-slate-100">
                {auditRun.repositoryOwner}/{auditRun.repositoryName}
              </h1>
              <span
                className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${statusMeta.badgeClass}`}
              >
                {statusMeta.label}
              </span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-4 text-xs text-slate-400">
              <span>Branch: {auditRun.repositoryDefaultBranch}</span>
              {auditRun.commitSha ? (
                <span className="font-mono text-slate-300">
                  Commit: {auditRun.commitSha.slice(0, 7)}
                </span>
              ) : null}
              <span>Started: {formatTimestamp(auditRun.createdAt)}</span>
              {auditRun.completedAt ? (
                <span>Completed: {formatTimestamp(auditRun.completedAt)}</span>
              ) : null}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {auditRun.status === "completed" ? (
              <>
                <Link
                  href={`/repositories/${encodeURIComponent(auditRun.repositoryId)}/compare?head=${encodeURIComponent(auditRun.id)}`}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-emerald-500/60 hover:text-emerald-300"
                >
                  Compare Scans
                </Link>
                <button
                  type="button"
                  disabled={exportingFormat !== null}
                  onClick={() => void handleExportReport("markdown")}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-emerald-500/60 hover:text-emerald-300 disabled:opacity-50"
                >
                  {exportingFormat === "markdown" ? "Exporting..." : "Export Markdown"}
                </button>
                <button
                  type="button"
                  disabled={exportingFormat !== null}
                  onClick={() => void handleExportReport("pdf")}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-emerald-500/60 hover:text-emerald-300 disabled:opacity-50"
                >
                  {exportingFormat === "pdf" ? "Exporting..." : "Export PDF"}
                </button>
              </>
            ) : null}
            <button
              type="button"
              onClick={() => void loadAudit(false)}
              className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:text-white"
            >
              Refresh
            </button>
            <button
              type="button"
              disabled={rerunning}
              onClick={() => void handleRerunScan()}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              {rerunning ? "Queueing..." : "Re-run Scan"}
            </button>
          </div>
        </div>

        {rerunError ? (
          <p className="text-xs text-rose-400" role="alert">
            {rerunError}
          </p>
        ) : null}
        {exportError ? (
          <p className="text-xs text-rose-400" role="alert">
            {exportError}
          </p>
        ) : null}
      </section>

      {isAuditInFlight(auditRun.status) ? (
        <section className="rounded-2xl border border-sky-500/30 bg-sky-500/10 p-6">
          <div className="flex items-center gap-3">
            <span className="h-3 w-3 animate-ping rounded-full bg-sky-400" />
            <h2 className="text-base font-semibold text-sky-200">
              {auditRun.status === "queued"
                ? "Security scan queued"
                : "Running static and AST security analyzers..."}
            </h2>
          </div>
          <p className="mt-2 text-sm text-sky-200/80">
            This page automatically refreshes every 3 seconds until the scan completes and
            findings are persisted.
          </p>
        </section>
      ) : null}

      {auditRun.status === "failed" ? (
        <section className="rounded-2xl border border-rose-500/40 bg-rose-500/10 p-6">
          <h2 className="text-base font-semibold text-rose-200">Scan failed</h2>
          <p className="mt-2 text-sm text-rose-200/90">
            {auditRun.summary ?? "An unexpected error occurred while scanning."}
          </p>
        </section>
      ) : null}

      {auditRun.status === "completed" ? (
        <>
          <section className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Scan Risk Assessment
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <span className="text-3xl font-bold text-slate-100">
                  {auditRun.riskScore ?? 0}
                  <span className="text-base font-normal text-slate-400">/100</span>
                </span>
                {initialVerdictMeta ? (
                  <span
                    className={`rounded-full border px-3 py-1 text-xs font-semibold ${initialVerdictMeta.badgeClass}`}
                  >
                    {initialVerdictMeta.label}
                  </span>
                ) : null}
              </div>
              <p className="mt-3 text-sm text-slate-300">
                {auditRun.summary ?? initialVerdictMeta?.summaryText}
              </p>
            </div>

            {scoreProjection ? (
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-medium uppercase tracking-wider text-emerald-400">
                    Live Triage Projection
                  </p>
                  <span className="text-xs text-slate-400">
                    {scoreProjection.openFindingCount} active ·{" "}
                    {scoreProjection.resolvedFindingCount} resolved
                  </span>
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-3">
                  <span className="text-3xl font-bold text-slate-100">
                    {scoreProjection.activeRiskScore}
                    <span className="text-base font-normal text-slate-400">/100</span>
                  </span>
                  {projectedVerdictMeta ? (
                    <span
                      className={`rounded-full border px-3 py-1 text-xs font-semibold ${projectedVerdictMeta.badgeClass}`}
                    >
                      {projectedVerdictMeta.label}
                    </span>
                  ) : null}
                </div>

                <ul className="mt-3 space-y-1.5 text-xs text-slate-300">
                  {scoreProjection.verdictRationale.map((reason) => (
                    <li key={reason} className="flex gap-2">
                      <span className="text-emerald-400">•</span>
                      <span>{reason}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </section>

          <section className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Total Findings</p>
              <p className="mt-1 text-2xl font-semibold text-slate-100">
                {breakdown.total}
              </p>
            </div>
            {ALL_SEVERITIES.map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter((prev) => (prev === sev ? "all" : sev))}
                className={`rounded-xl border p-4 text-left transition ${
                  severityFilter === sev
                    ? "border-emerald-500/60 bg-slate-800/80"
                    : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
                }`}
              >
                <p className="text-xs text-slate-400">{SEVERITY_META[sev].label}</p>
                <p className="mt-1 text-2xl font-semibold text-slate-100">
                  {breakdown[sev]}
                </p>
              </button>
            ))}
          </section>

          {categoryBreakdown ? (
            <section className="space-y-3">
              <h2 className="text-sm font-semibold text-slate-200">
                Security Domain Breakdown
              </h2>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {categoryBreakdown.map((cat) => {
                  const catStatus = CATEGORY_STATUS_META[cat.status];
                  const isSelected = categoryFilter === cat.category;
                  return (
                    <button
                      key={cat.category}
                      type="button"
                      onClick={() =>
                        setCategoryFilter((prev) =>
                          prev === cat.category ? "all" : cat.category,
                        )
                      }
                      className={`rounded-xl border p-4 text-left transition ${
                        isSelected
                          ? "border-emerald-500/60 bg-slate-800/80"
                          : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium text-slate-100">
                          {CATEGORY_LABELS[cat.category]}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${catStatus.badgeClass}`}
                        >
                          {catStatus.label}
                        </span>
                      </div>
                      <div className="mt-2 flex items-center justify-between text-xs text-slate-400">
                        <span>Risk: {cat.riskScore}/100</span>
                        <span>
                          {cat.findingCount}{" "}
                          {cat.findingCount === 1 ? "finding" : "findings"}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          ) : null}

          <section className="space-y-4">
            <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <h2 className="text-sm font-semibold text-slate-200">
                Findings ({filteredFindings.length} of {detail.findings.length})
              </h2>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter by file, rule, or title..."
                  aria-label="Search findings"
                  className="w-56 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
                <select
                  value={severityFilter}
                  onChange={(e) =>
                    setSeverityFilter(e.target.value as "all" | FindingSeverity)
                  }
                  aria-label="Filter by severity"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="all">All Severities</option>
                  {ALL_SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {SEVERITY_META[sev].label}
                    </option>
                  ))}
                </select>
                <select
                  value={categoryFilter}
                  onChange={(e) =>
                    setCategoryFilter(e.target.value as "all" | FindingCategory)
                  }
                  aria-label="Filter by category"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="all">All Domains</option>
                  {ALL_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {CATEGORY_LABELS[cat]}
                    </option>
                  ))}
                </select>
                <select
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(e.target.value as "all" | FindingStatus)
                  }
                  aria-label="Filter by status"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="all">All Statuses</option>
                  {ALL_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {FINDING_STATUS_META[st].label}
                    </option>
                  ))}
                </select>
                {hasActiveFilters ? (
                  <button
                    type="button"
                    onClick={() => {
                      setSeverityFilter("all");
                      setCategoryFilter("all");
                      setStatusFilter("all");
                      setSearchQuery("");
                    }}
                    className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-500 hover:text-white"
                  >
                    Clear
                  </button>
                ) : null}
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-8 text-center">
                <p className="text-sm font-medium text-slate-300">
                  {detail.findings.length === 0
                    ? "No security vulnerabilities found in this scan."
                    : "No findings match the current filters."}
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                {filteredFindings.map((finding) => {
                  const sevMeta = SEVERITY_META[finding.severity];
                  const stMeta = FINDING_STATUS_META[finding.status];
                  const isUpdating = updatingFindingId === finding.id;
                  const rowError = findingErrorById[finding.id];

                  return (
                    <article
                      key={finding.id}
                      className={`space-y-3 rounded-xl border bg-slate-900/60 p-5 ${sevMeta.cardBorderClass}`}
                    >
                      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${sevMeta.badgeClass}`}
                            >
                              {sevMeta.label}
                            </span>
                            <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
                              {CATEGORY_LABELS[finding.category]}
                            </span>
                            <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                              {finding.ruleId}
                            </code>
                            <span
                              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${stMeta.badgeClass}`}
                            >
                              {stMeta.label}
                            </span>
                          </div>
                          <h3 className="text-base font-semibold text-slate-100">
                            {finding.title}
                          </h3>
                          <p className="font-mono text-xs text-slate-400">
                            {finding.filePath}
                            {finding.lineNumber !== null ? `:${finding.lineNumber}` : ""}
                          </p>
                        </div>

                        <div className="flex items-center gap-2">
                          <label
                            htmlFor={`status-${finding.id}`}
                            className="text-xs text-slate-400"
                          >
                            Triage:
                          </label>
                          <select
                            id={`status-${finding.id}`}
                            disabled={isUpdating}
                            value={finding.status}
                            onChange={(e) =>
                              void handleFindingStatusChange(
                                finding.id,
                                e.target.value as FindingStatus,
                              )
                            }
                            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
                          >
                            {ALL_STATUSES.map((st) => (
                              <option key={st} value={st}>
                                {FINDING_STATUS_META[st].label}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>

                      {rowError ? (
                        <p className="text-xs text-rose-400" role="alert">
                          {rowError}
                        </p>
                      ) : null}

                      <p className="text-sm text-slate-300">{finding.description}</p>

                      {finding.evidenceRedacted ? (
                        <div>
                          <p className="mb-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                            Evidence (Redacted)
                          </p>
                          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-rose-200">
                            <code>{finding.evidenceRedacted}</code>
                          </pre>
                        </div>
                      ) : null}

                      <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3.5">
                        <p className="mb-1 text-[11px] font-medium uppercase tracking-wider text-emerald-400">
                          Remediation Guidance
                        </p>
                        <p className="whitespace-pre-wrap text-xs leading-relaxed text-slate-200">
                          {finding.remediation}
                        </p>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </>
      ) : null}
    </main>
  );
}
