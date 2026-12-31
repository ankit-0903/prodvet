import type { AuditRunRecord, AuditVerdict } from "../repositories/auditRunsRepo.js";
import {
  summarizeFindingsByCategory,
  summarizeFindingSeverities,
  type CategoryScoreStatus,
  type FindingCategory,
  type FindingRecord,
  type FindingSeverityBreakdown,
} from "../repositories/findingsRepo.js";
import type { RepositoryRecord } from "../repositories/repositoriesRepo.js";

export type ComparisonDirection = "improved" | "regressed" | "unchanged";

export interface AuditComparisonUnchangedItem {
  base: FindingRecord;
  head: FindingRecord;
}

export interface VerdictTransition {
  from: AuditVerdict | null;
  to: AuditVerdict | null;
  direction: ComparisonDirection;
}

export interface CategoryDeltaRecord {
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
  categoryDeltas: CategoryDeltaRecord[];
}

export interface AuditComparisonResult {
  repository: RepositoryRecord;
  baseAudit: AuditRunRecord;
  headAudit: AuditRunRecord;
  summary: AuditComparisonSummary;
  resolved: FindingRecord[];
  new: FindingRecord[];
  unchanged: AuditComparisonUnchangedItem[];
}

export interface CompareAuditRunsInput {
  repository: RepositoryRecord;
  baseAudit: AuditRunRecord;
  baseFindings: readonly FindingRecord[];
  headAudit: AuditRunRecord;
  headFindings: readonly FindingRecord[];
}

const VERDICT_RANK: Record<AuditVerdict, number> = {
  production_ready: 0,
  fix_required: 1,
  rebuild_recommended: 2,
};

function exactFindingKey(finding: FindingRecord): string {
  return JSON.stringify([
    finding.ruleId,
    finding.category,
    finding.severity,
    finding.filePath,
    finding.lineNumber,
    finding.title,
  ]);
}

function lineShiftFallbackKey(finding: FindingRecord): string {
  return JSON.stringify([
    finding.ruleId,
    finding.category,
    finding.filePath,
    finding.title,
  ]);
}

function buildIndexQueue(
  items: readonly FindingRecord[],
  usedIndices: ReadonlySet<number>,
  keyFn: (finding: FindingRecord) => string,
): Map<string, number[]> {
  const queues = new Map<string, number[]>();
  items.forEach((item, index) => {
    if (usedIndices.has(index)) {
      return;
    }
    const key = keyFn(item);
    const list = queues.get(key);
    if (list) {
      list.push(index);
    } else {
      queues.set(key, [index]);
    }
  });
  return queues;
}

function computeVerdictTransition(
  from: AuditVerdict | null,
  to: AuditVerdict | null,
): VerdictTransition {
  if (from === null || to === null) {
    return { from, to, direction: "unchanged" };
  }
  const fromRank = VERDICT_RANK[from];
  const toRank = VERDICT_RANK[to];
  if (toRank < fromRank) {
    return { from, to, direction: "improved" };
  }
  if (toRank > fromRank) {
    return { from, to, direction: "regressed" };
  }
  return { from, to, direction: "unchanged" };
}

/**
 * Diff two completed audit runs for a repository into resolved, newly introduced,
 * and unchanged findings along with Fix-or-Rebuild risk and category deltas.
 */
export function compareAuditRuns(input: CompareAuditRunsInput): AuditComparisonResult {
  const { repository, baseAudit, baseFindings, headAudit, headFindings } = input;

  const matchedBaseToHead = new Map<number, number>();
  const matchedHeadIndices = new Set<number>();

  // Pass 1: exact matches (rule, category, severity, file, line, title).
  const exactHeadQueues = buildIndexQueue(
    headFindings,
    matchedHeadIndices,
    exactFindingKey,
  );
  baseFindings.forEach((baseItem, baseIdx) => {
    const queue = exactHeadQueues.get(exactFindingKey(baseItem));
    const headIdx = queue?.shift();
    if (headIdx !== undefined) {
      matchedBaseToHead.set(baseIdx, headIdx);
      matchedHeadIndices.add(headIdx);
    }
  });

  // Pass 2: line-shifted or severity-adjusted matches on remaining findings.
  const fallbackHeadQueues = buildIndexQueue(
    headFindings,
    matchedHeadIndices,
    lineShiftFallbackKey,
  );
  baseFindings.forEach((baseItem, baseIdx) => {
    if (matchedBaseToHead.has(baseIdx)) {
      return;
    }
    const queue = fallbackHeadQueues.get(lineShiftFallbackKey(baseItem));
    const headIdx = queue?.shift();
    if (headIdx !== undefined) {
      matchedBaseToHead.set(baseIdx, headIdx);
      matchedHeadIndices.add(headIdx);
    }
  });

  const resolved: FindingRecord[] = [];
  const unchanged: AuditComparisonUnchangedItem[] = [];
  baseFindings.forEach((baseItem, baseIdx) => {
    const headIdx = matchedBaseToHead.get(baseIdx);
    if (headIdx === undefined) {
      resolved.push(baseItem);
    } else {
      unchanged.push({
        base: baseItem,
        head: headFindings[headIdx]!,
      });
    }
  });

  const newlyIntroduced: FindingRecord[] = [];
  headFindings.forEach((headItem, headIdx) => {
    if (!matchedHeadIndices.has(headIdx)) {
      newlyIntroduced.push(headItem);
    }
  });

  const baseSeverityBreakdown = summarizeFindingSeverities(baseFindings);
  const headSeverityBreakdown = summarizeFindingSeverities(headFindings);
  const severityDelta: FindingSeverityBreakdown = {
    critical: headSeverityBreakdown.critical - baseSeverityBreakdown.critical,
    high: headSeverityBreakdown.high - baseSeverityBreakdown.high,
    medium: headSeverityBreakdown.medium - baseSeverityBreakdown.medium,
    low: headSeverityBreakdown.low - baseSeverityBreakdown.low,
    total: headSeverityBreakdown.total - baseSeverityBreakdown.total,
  };

  const baseCategories = summarizeFindingsByCategory(baseFindings);
  const headCategories = summarizeFindingsByCategory(headFindings);
  const headCategoryByKey = new Map(headCategories.map((c) => [c.category, c]));
  const categoryDeltas: CategoryDeltaRecord[] = baseCategories.map((baseCat) => {
    const headCat = headCategoryByKey.get(baseCat.category) ?? baseCat;
    return {
      category: baseCat.category,
      baseRiskScore: baseCat.riskScore,
      headRiskScore: headCat.riskScore,
      riskScoreDelta: headCat.riskScore - baseCat.riskScore,
      baseFindingCount: baseCat.findingCount,
      headFindingCount: headCat.findingCount,
      findingCountDelta: headCat.findingCount - baseCat.findingCount,
      baseStatus: baseCat.status,
      headStatus: headCat.status,
    };
  });

  const baseRiskScore = baseAudit.riskScore ?? 0;
  const headRiskScore = headAudit.riskScore ?? 0;

  return {
    repository,
    baseAudit,
    headAudit,
    summary: {
      baseRiskScore,
      headRiskScore,
      riskScoreDelta: headRiskScore - baseRiskScore,
      verdictTransition: computeVerdictTransition(baseAudit.verdict, headAudit.verdict),
      resolvedCount: resolved.length,
      newCount: newlyIntroduced.length,
      unchangedCount: unchanged.length,
      baseSeverityBreakdown,
      headSeverityBreakdown,
      severityDelta,
      categoryDeltas,
    },
    resolved,
    new: newlyIntroduced,
    unchanged,
  };
}
