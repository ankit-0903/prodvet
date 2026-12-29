import type {
  AuditRunWithRepository,
  AuditVerdict,
} from "../repositories/auditRunsRepo.js";
import type {
  AuditScoreProjection,
  CategoryScoreRecord,
  FindingCategory,
  FindingRecord,
  FindingSeverityBreakdown,
  FindingStatus,
} from "../repositories/findingsRepo.js";

export type ReportFormat = "markdown" | "pdf";

export interface AuditReportInput {
  auditRun: AuditRunWithRepository;
  findings: readonly FindingRecord[];
  breakdown: FindingSeverityBreakdown;
  categoryBreakdown: readonly CategoryScoreRecord[];
  scoreProjection: AuditScoreProjection;
}

const VERDICT_LABELS: Record<AuditVerdict, string> = {
  production_ready: "Production Ready",
  fix_required: "Fix Required",
  rebuild_recommended: "Rebuild Recommended",
};

const CATEGORY_LABELS: Record<FindingCategory, string> = {
  secrets: "Secrets & Keys",
  auth: "Auth & RBAC",
  database: "Database & SQL",
  config: "Config & Headers",
  dependencies: "Dependencies",
  architecture: "Architecture",
};

const STATUS_LABELS: Record<FindingStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  fixed: "Fixed",
  false_positive: "False Positive",
};

function sanitizeFilenameSegment(raw: string, fallback: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || fallback;
}

/**
 * Build a header-safe attachment filename for an exported audit report.
 */
export function buildReportFilename(
  auditRun: Pick<AuditRunWithRepository, "id" | "repositoryOwner" | "repositoryName">,
  format: ReportFormat,
): string {
  const owner = sanitizeFilenameSegment(auditRun.repositoryOwner, "repo");
  const name = sanitizeFilenameSegment(auditRun.repositoryName, "audit");
  const shortId = sanitizeFilenameSegment(auditRun.id.slice(0, 8), "report");
  const ext = format === "pdf" ? "pdf" : "md";
  return `prodvet-${owner}-${name}-${shortId}.${ext}`;
}

function escapeMarkdownCell(text: string): string {
  return text
    .replace(/\|/g, "\\|")
    .replace(/[\r\n]+/g, " ")
    .trim();
}

function fencedBlock(content: string): string {
  const longestFence = Math.max(
    3,
    ...Array.from(content.matchAll(/`{3,}/g), (match) => match[0].length + 1),
  );
  const fence = "`".repeat(longestFence);
  return `${fence}\n${content}\n${fence}`;
}

function formatIso(value: Date | string | null): string {
  if (!value) {
    return "N/A";
  }
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? "N/A" : date.toISOString();
}

/**
 * Render a deterministic Markdown security audit report for a completed run.
 */
export function formatAuditMarkdownReport(input: AuditReportInput): string {
  const { auditRun, findings, breakdown, categoryBreakdown, scoreProjection } = input;
  const verdictLabel = auditRun.verdict
    ? VERDICT_LABELS[auditRun.verdict]
    : VERDICT_LABELS[scoreProjection.projectedVerdict];
  const projectedVerdictLabel = VERDICT_LABELS[scoreProjection.projectedVerdict];

  const lines: string[] = [
    "# ProdVet Security Audit Report",
    "",
    "## Executive Summary",
    "",
    `- **Repository:** ${auditRun.repositoryOwner}/${auditRun.repositoryName}`,
    `- **Repository URL:** ${auditRun.repositoryUrl}`,
    `- **Default Branch:** ${auditRun.repositoryDefaultBranch}`,
    `- **Commit SHA:** ${auditRun.commitSha ?? "N/A"}`,
    `- **Audit Run ID:** \`${auditRun.id}\``,
    `- **Completed At:** ${formatIso(auditRun.completedAt ?? auditRun.createdAt)}`,
    `- **Initial Risk Score:** ${auditRun.riskScore ?? scoreProjection.activeRiskScore}/100 (**${verdictLabel}**)`,
    `- **Active Triage Projection:** ${scoreProjection.activeRiskScore}/100 (**${projectedVerdictLabel}**, ${scoreProjection.openFindingCount} active / ${scoreProjection.resolvedFindingCount} resolved)`,
  ];

  if (auditRun.summary) {
    lines.push(`- **Scan Summary:** ${auditRun.summary}`);
  }

  if (scoreProjection.verdictRationale.length > 0) {
    lines.push("", "### Verdict Rationale", "");
    for (const reason of scoreProjection.verdictRationale) {
      lines.push(`- ${reason}`);
    }
  }

  lines.push(
    "",
    "## Severity Summary",
    "",
    "| Critical | High | Medium | Low | Total |",
    "| ---: | ---: | ---: | ---: | ---: |",
    `| ${breakdown.critical} | ${breakdown.high} | ${breakdown.medium} | ${breakdown.low} | ${breakdown.total} |`,
    "",
    "## Security Domain Breakdown",
    "",
    "| Domain | Status | Risk Score | Findings | Critical | High | Medium | Low |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
  );

  for (const cat of categoryBreakdown) {
    lines.push(
      `| ${escapeMarkdownCell(CATEGORY_LABELS[cat.category])} | ${cat.status.toUpperCase()} | ${cat.riskScore}/100 | ${cat.findingCount} | ${cat.critical} | ${cat.high} | ${cat.medium} | ${cat.low} |`,
    );
  }

  lines.push("", `## Findings (${findings.length})`, "");

  if (findings.length === 0) {
    lines.push("No security or configuration findings were reported for this scan.");
  } else {
    findings.forEach((finding, index) => {
      const location =
        finding.lineNumber !== null
          ? `${finding.filePath}:${finding.lineNumber}`
          : finding.filePath;
      lines.push(
        `### ${index + 1}. [${finding.severity.toUpperCase()}] ${finding.title}`,
        "",
        `- **Rule ID:** \`${finding.ruleId}\``,
        `- **Domain:** ${CATEGORY_LABELS[finding.category]}`,
        `- **Status:** ${STATUS_LABELS[finding.status]}`,
        `- **Location:** \`${location}\``,
        "",
        finding.description,
      );

      if (finding.evidenceRedacted) {
        lines.push(
          "",
          "**Evidence (Redacted):**",
          "",
          fencedBlock(finding.evidenceRedacted),
        );
      }

      lines.push("", "**Remediation:**", "", finding.remediation, "");
    });
  }

  return `${lines.join("\n").trimEnd()}\n`;
}

type PdfFontKey = "F1" | "F2" | "F3";

interface PdfLineSpec {
  text: string;
  font: PdfFontKey;
  size: number;
  leading: number;
  gapBefore?: number;
}

function toPdfAscii(raw: string): string {
  return raw
    .replace(/\u2022/g, "*")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "--")
    .replace(/\u2192/g, "->")
    .replace(/\u00B7/g, "-")
    .replace(/[^\x20-\x7E]/g, "?");
}

function escapePdfString(asciiText: string): string {
  return asciiText.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapText(text: string, maxChars: number): string[] {
  const normalized = toPdfAscii(text);
  const rawParagraphs = normalized.split(/\r?\n/);
  const result: string[] = [];

  for (const para of rawParagraphs) {
    const trimmed = para.trimEnd();
    if (!trimmed) {
      result.push("");
      continue;
    }

    const words = trimmed.split(/\s+/);
    let current = "";
    for (const word of words) {
      if (word.length > maxChars) {
        if (current) {
          result.push(current);
          current = "";
        }
        for (let i = 0; i < word.length; i += maxChars) {
          result.push(word.slice(i, i + maxChars));
        }
        continue;
      }

      const candidate = current ? `${current} ${word}` : word;
      if (candidate.length <= maxChars) {
        current = candidate;
      } else {
        if (current) {
          result.push(current);
        }
        current = word;
      }
    }
    if (current) {
      result.push(current);
    }
  }

  return result.length > 0 ? result : [""];
}

function buildPdfLayoutLines(input: AuditReportInput): PdfLineSpec[] {
  const { auditRun, findings, breakdown, categoryBreakdown, scoreProjection } = input;
  const lines: PdfLineSpec[] = [];

  const pushWrapped = (
    text: string,
    font: PdfFontKey,
    size: number,
    leading: number,
    maxChars: number,
    gapBeforeFirst = 0,
  ) => {
    const wrapped = wrapText(text, maxChars);
    wrapped.forEach((line, idx) => {
      lines.push({
        text: line,
        font,
        size,
        leading,
        gapBefore: idx === 0 ? gapBeforeFirst : 0,
      });
    });
  };

  const verdictLabel = auditRun.verdict
    ? VERDICT_LABELS[auditRun.verdict]
    : VERDICT_LABELS[scoreProjection.projectedVerdict];
  const projectedVerdictLabel = VERDICT_LABELS[scoreProjection.projectedVerdict];

  pushWrapped("ProdVet Security Audit Report", "F2", 18, 22, 54);
  pushWrapped(
    `${auditRun.repositoryOwner}/${auditRun.repositoryName} (${auditRun.repositoryDefaultBranch})`,
    "F1",
    11,
    15,
    82,
    4,
  );
  pushWrapped(`Audit ID: ${auditRun.id}`, "F3", 9, 13, 88, 4);
  pushWrapped(`Commit SHA: ${auditRun.commitSha ?? "N/A"}`, "F3", 9, 13, 88);
  pushWrapped(
    `Completed At: ${formatIso(auditRun.completedAt ?? auditRun.createdAt)}`,
    "F1",
    10,
    14,
    86,
  );
  pushWrapped(
    `Initial Score: ${auditRun.riskScore ?? scoreProjection.activeRiskScore}/100 (${verdictLabel})`,
    "F2",
    11,
    15,
    80,
    6,
  );
  pushWrapped(
    `Active Triage Projection: ${scoreProjection.activeRiskScore}/100 (${projectedVerdictLabel}) - ${scoreProjection.openFindingCount} active, ${scoreProjection.resolvedFindingCount} resolved`,
    "F1",
    10,
    14,
    86,
  );

  if (auditRun.summary) {
    pushWrapped(`Summary: ${auditRun.summary}`, "F1", 10, 14, 86, 4);
  }

  if (scoreProjection.verdictRationale.length > 0) {
    pushWrapped("Verdict Rationale", "F2", 12, 16, 72, 10);
    for (const reason of scoreProjection.verdictRationale) {
      pushWrapped(`- ${reason}`, "F1", 10, 14, 84);
    }
  }

  pushWrapped("Severity Summary", "F2", 12, 16, 72, 10);
  pushWrapped(
    `Critical: ${breakdown.critical} | High: ${breakdown.high} | Medium: ${breakdown.medium} | Low: ${breakdown.low} | Total: ${breakdown.total}`,
    "F1",
    10,
    14,
    86,
  );

  pushWrapped("Security Domain Breakdown", "F2", 12, 16, 72, 10);
  for (const cat of categoryBreakdown) {
    pushWrapped(
      `- ${CATEGORY_LABELS[cat.category]} [${cat.status.toUpperCase()}]: risk ${cat.riskScore}/100 (${cat.findingCount} findings: ${cat.critical}C / ${cat.high}H / ${cat.medium}M / ${cat.low}L)`,
      "F1",
      9.5,
      13.5,
      88,
    );
  }

  pushWrapped(`Findings (${findings.length})`, "F2", 13, 17, 68, 12);

  if (findings.length === 0) {
    pushWrapped(
      "No security or configuration findings were reported for this scan.",
      "F1",
      10,
      14,
      86,
      4,
    );
  } else {
    findings.forEach((finding, index) => {
      const location =
        finding.lineNumber !== null
          ? `${finding.filePath}:${finding.lineNumber}`
          : finding.filePath;
      pushWrapped(
        `${index + 1}. [${finding.severity.toUpperCase()}] ${finding.title}`,
        "F2",
        11,
        15,
        78,
        10,
      );
      pushWrapped(
        `Rule: ${finding.ruleId} | Domain: ${CATEGORY_LABELS[finding.category]} | Status: ${STATUS_LABELS[finding.status]}`,
        "F1",
        9,
        13,
        90,
      );
      pushWrapped(`Location: ${location}`, "F3", 8.5, 12.5, 92);
      pushWrapped(finding.description, "F1", 9.5, 13.5, 88, 2);

      if (finding.evidenceRedacted) {
        pushWrapped("Evidence (Redacted):", "F2", 9, 12.5, 90, 3);
        pushWrapped(finding.evidenceRedacted, "F3", 8.5, 12, 90);
      }

      pushWrapped("Remediation:", "F2", 9, 12.5, 90, 3);
      pushWrapped(finding.remediation, "F1", 9.5, 13.5, 88);
    });
  }

  return lines;
}

/**
 * Render a valid multi-page PDF 1.4 binary document using standard Type1 fonts.
 */
export function buildAuditPdfReport(input: AuditReportInput): Buffer {
  const layoutLines = buildPdfLayoutLines(input);
  const pageTopY = 744;
  const pageBottomY = 56;
  const leftMarginX = 48;

  type PositionedLine = { line: PdfLineSpec; y: number };
  const pages: PositionedLine[][] = [];
  let currentPage: PositionedLine[] = [];
  let cursorY = pageTopY;

  for (const line of layoutLines) {
    const gap = currentPage.length === 0 ? 0 : (line.gapBefore ?? 0);
    const needed = gap + line.leading;
    if (cursorY - needed < pageBottomY && currentPage.length > 0) {
      pages.push(currentPage);
      currentPage = [];
      cursorY = pageTopY;
    }

    const effectiveGap = currentPage.length === 0 ? 0 : (line.gapBefore ?? 0);
    cursorY -= effectiveGap;
    currentPage.push({ line, y: cursorY });
    cursorY -= line.leading;
  }

  if (currentPage.length > 0 || pages.length === 0) {
    pages.push(currentPage);
  }

  const totalPages = pages.length;
  const fontCount = 3; // obj 3, 4, 5
  const firstPageObjId = 6;
  const pageObjIds: number[] = [];

  const objects = new Map<number, string>();
  objects.set(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  objects.set(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");
  objects.set(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>");

  pages.forEach((positionedLines, pageIndex) => {
    const pageObjId = firstPageObjId + pageIndex * 2;
    const contentObjId = pageObjId + 1;
    pageObjIds.push(pageObjId);

    const ops: string[] = [];
    for (const entry of positionedLines) {
      if (!entry.line.text) {
        continue;
      }
      const escaped = escapePdfString(entry.line.text);
      ops.push(
        `BT /${entry.line.font} ${entry.line.size} Tf 1 0 0 1 ${leftMarginX} ${entry.y} Tm (${escaped}) Tj ET`,
      );
    }

    const footerText = escapePdfString(
      `ProdVet Security Audit Report - Page ${pageIndex + 1} of ${totalPages}`,
    );
    ops.push(`BT /F1 8.5 Tf 1 0 0 1 ${leftMarginX} 30 Tm (${footerText}) Tj ET`);

    const streamBody = ops.join("\n");
    const streamLength = Buffer.byteLength(streamBody, "latin1");

    objects.set(
      pageObjId,
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentObjId} 0 R >>`,
    );
    objects.set(
      contentObjId,
      `<< /Length ${streamLength} >>\nstream\n${streamBody}\nendstream`,
    );
  });

  const kidsRef = pageObjIds.map((id) => `${id} 0 R`).join(" ");
  objects.set(1, "<< /Type /Catalog /Pages 2 0 R >>");
  objects.set(2, `<< /Type /Pages /Kids [${kidsRef}] /Count ${totalPages} >>`);

  const maxObjId = 2 + fontCount + pages.length * 2;
  const chunks: Buffer[] = [Buffer.from("%PDF-1.4\n", "latin1")];
  let byteOffset = chunks[0].length;
  const offsets: number[] = [0];

  for (let objId = 1; objId <= maxObjId; objId += 1) {
    offsets[objId] = byteOffset;
    const body = objects.get(objId) ?? "";
    const serialized = Buffer.from(`${objId} 0 obj\n${body}\nendobj\n`, "latin1");
    chunks.push(serialized);
    byteOffset += serialized.length;
  }

  const xrefOffset = byteOffset;
  const xrefLines: string[] = [`xref\n0 ${maxObjId + 1}\n`, "0000000000 65535 f \n"];
  for (let objId = 1; objId <= maxObjId; objId += 1) {
    xrefLines.push(`${String(offsets[objId]).padStart(10, "0")} 00000 n \n`);
  }
  xrefLines.push(
    `trailer\n<< /Size ${maxObjId + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );

  chunks.push(Buffer.from(xrefLines.join(""), "latin1"));
  return Buffer.concat(chunks);
}
