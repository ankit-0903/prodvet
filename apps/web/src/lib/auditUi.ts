import type {
  AuditRunStatus,
  AuditVerdict,
  CategoryScoreStatus,
  FindingCategory,
  FindingSeverity,
  FindingStatus,
} from "./api";

export const VERDICT_META: Record<
  AuditVerdict,
  { label: string; badgeClass: string; summaryText: string }
> = {
  production_ready: {
    label: "Production Ready",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    summaryText: "No unresolved security or configuration risks detected.",
  },
  fix_required: {
    label: "Fix Required",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    summaryText: "Targeted security fixes needed before production launch.",
  },
  rebuild_recommended: {
    label: "Rebuild Recommended",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    summaryText:
      "Critical or multi-domain flaws require architectural hardening before deploy.",
  },
};

export const AUDIT_STATUS_META: Record<
  AuditRunStatus,
  { label: string; badgeClass: string }
> = {
  queued: {
    label: "Queued",
    badgeClass: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  },
  running: {
    label: "Scanning",
    badgeClass: "border-indigo-500/40 bg-indigo-500/15 text-indigo-300",
  },
  completed: {
    label: "Completed",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  },
  failed: {
    label: "Failed",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  },
};

export const SEVERITY_META: Record<
  FindingSeverity,
  { label: string; badgeClass: string; cardBorderClass: string }
> = {
  critical: {
    label: "Critical",
    badgeClass: "border-rose-500/50 bg-rose-500/20 text-rose-200",
    cardBorderClass: "border-rose-500/35",
  },
  high: {
    label: "High",
    badgeClass: "border-orange-500/50 bg-orange-500/20 text-orange-200",
    cardBorderClass: "border-orange-500/30",
  },
  medium: {
    label: "Medium",
    badgeClass: "border-amber-500/50 bg-amber-500/20 text-amber-200",
    cardBorderClass: "border-amber-500/30",
  },
  low: {
    label: "Low",
    badgeClass: "border-slate-600 bg-slate-800 text-slate-300",
    cardBorderClass: "border-slate-800",
  },
};

export const FINDING_STATUS_META: Record<
  FindingStatus,
  { label: string; badgeClass: string }
> = {
  open: {
    label: "Open",
    badgeClass: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  },
  acknowledged: {
    label: "Acknowledged",
    badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  fixed: {
    label: "Fixed",
    badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  },
  false_positive: {
    label: "False Positive",
    badgeClass: "border-slate-600 bg-slate-800 text-slate-300",
  },
};

export const CATEGORY_LABELS: Record<FindingCategory, string> = {
  secrets: "Secrets & Keys",
  auth: "Auth & RBAC",
  database: "Database & SQL",
  config: "Config & Headers",
  dependencies: "Dependencies",
  architecture: "Architecture",
};

export const CATEGORY_STATUS_META: Record<
  CategoryScoreStatus,
  { label: string; badgeClass: string }
> = {
  pass: {
    label: "Pass",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  },
  warn: {
    label: "Warn",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  },
  fail: {
    label: "Fail",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  },
};

/**
 * Return true when an audit run is still executing or waiting in the queue.
 */
export function isAuditInFlight(status: AuditRunStatus): boolean {
  return status === "queued" || status === "running";
}

/**
 * Format an ISO timestamp safely into a concise local date/time string.
 */
export function formatTimestamp(iso: string | null): string {
  if (!iso) {
    return "—";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
