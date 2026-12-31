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
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/[\r\n]+/g, " ")
    .trim();
}

function escapeMarkdownSingleLine(text: string): string {
  return text
    .replace(/[\r\n]+/g, " ")
    .replace(/([\\`#*_{}[\]()<>|])/g, "\\$1")
    .trim();
}

function escapeMarkdownProse(text: string): string {
  const normalized = text.replace(/\r\n?/g, "\n");
  const rawLines = normalized.split("\n");
  const maxBacktickCloseFrom = new Array<number>(rawLines.length + 1).fill(0);
  const maxTildeCloseFrom = new Array<number>(rawLines.length + 1).fill(0);

  for (let idx = rawLines.length - 1; idx >= 0; idx -= 1) {
    let btLen = maxBacktickCloseFrom[idx + 1] ?? 0;
    let tildeLen = maxTildeCloseFrom[idx + 1] ?? 0;
    const closeMatch = /^[ \t]{0,3}(`{3,}|~{3,})[ \t]*$/.exec(rawLines[idx] ?? "");
    const closeFence = closeMatch?.[1];
    if (closeFence) {
      if (closeFence[0] === "`") {
        btLen = Math.max(btLen, closeFence.length);
      } else {
        tildeLen = Math.max(tildeLen, closeFence.length);
      }
    }
    maxBacktickCloseFrom[idx] = btLen;
    maxTildeCloseFrom[idx] = tildeLen;
  }

  const out: string[] = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i] ?? "";
    const openMatch = /^([ \t]{0,3})(`{3,}|~{3,})(.*)$/.exec(line);
    if (openMatch) {
      const fence = openMatch[2] ?? "";
      const fenceChar = fence[0] ?? "`";
      const infoString = openMatch[3] ?? "";
      const validOpen = fenceChar !== "`" || !infoString.includes("`");
      const maxAvailable =
        fenceChar === "`"
          ? (maxBacktickCloseFrom[i + 1] ?? 0)
          : (maxTildeCloseFrom[i + 1] ?? 0);

      if (validOpen && maxAvailable >= fence.length) {
        let closeIndex = -1;
        for (let j = i + 1; j < rawLines.length; j += 1) {
          const candidate = rawLines[j] ?? "";
          const closeMatch = /^[ \t]{0,3}(`{3,}|~{3,})[ \t]*$/.exec(candidate);
          const closeFence = closeMatch?.[1];
          if (
            closeFence &&
            closeFence[0] === fenceChar &&
            closeFence.length >= fence.length
          ) {
            closeIndex = j;
            break;
          }
        }

        if (closeIndex !== -1) {
          for (let k = i; k <= closeIndex; k += 1) {
            out.push(rawLines[k] ?? "");
          }
          i = closeIndex;
          continue;
        }
      }

      // Neutralize an unmatched fence line so it cannot swallow later sections.
      out.push(line.replace(/^([ \t]{0,3})([`~])/, "$1\\$2"));
      continue;
    }

    out.push(
      line
        .replace(/^([ \t]{0,3})(#{1,6})(?=[ \t]|$)/, "$1\\$2")
        .replace(/^([ \t]{0,3})([><])/, "$1\\$2"),
    );
  }

  return out.join("\n");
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
    `- **Repository:** ${escapeMarkdownSingleLine(auditRun.repositoryOwner)}/${escapeMarkdownSingleLine(auditRun.repositoryName)}`,
    `- **Repository URL:** ${inlineCodeSpan(auditRun.repositoryUrl)}`,
    `- **Default Branch:** ${inlineCodeSpan(auditRun.repositoryDefaultBranch)}`,
    `- **Commit SHA:** ${auditRun.commitSha ? inlineCodeSpan(auditRun.commitSha) : "N/A"}`,
    `- **Audit Run ID:** ${inlineCodeSpan(auditRun.id)}`,
    `- **Completed At:** ${formatIso(auditRun.completedAt ?? auditRun.createdAt)}`,
    `- **Initial Risk Score:** ${auditRun.riskScore ?? scoreProjection.activeRiskScore}/100 (**${verdictLabel}**)`,
    `- **Active Triage Projection:** ${scoreProjection.activeRiskScore}/100 (**${projectedVerdictLabel}**, ${scoreProjection.openFindingCount} active / ${scoreProjection.resolvedFindingCount} resolved)`,
  ];

  if (auditRun.summary) {
    lines.push(`- **Scan Summary:** ${escapeMarkdownSingleLine(auditRun.summary)}`);
  }

  if (scoreProjection.verdictRationale.length > 0) {
    lines.push("", "### Verdict Rationale", "");
    for (const reason of scoreProjection.verdictRationale) {
      lines.push(`- ${escapeMarkdownSingleLine(reason)}`);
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
        `### ${index + 1}. [${finding.severity.toUpperCase()}] ${escapeMarkdownSingleLine(finding.title)}`,
        "",
        `- **Rule ID:** ${inlineCodeSpan(finding.ruleId)}`,
        `- **Domain:** ${CATEGORY_LABELS[finding.category]}`,
        `- **Status:** ${STATUS_LABELS[finding.status]}`,
        `- **Location:** ${inlineCodeSpan(location)}`,
        "",
        escapeMarkdownProse(finding.description),
      );

      if (finding.evidenceRedacted) {
        lines.push(
          "",
          "**Evidence (Redacted):**",
          "",
          fencedBlock(finding.evidenceRedacted),
        );
      }

      lines.push(
        "",
        "**Remediation:**",
        "",
        escapeMarkdownProse(finding.remediation),
        "",
      );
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

const PDF_USABLE_WIDTH_PT = 516;

// Approximate Adobe Type1 Helvetica & Helvetica-Bold em-widths (thousandths of em)
// bounded conservatively on wide glyphs so rendered lines never overflow the page margin.
const HELVETICA_WIDTHS: Record<string, number> = {
  " ": 278,
  "!": 278,
  '"': 355,
  "#": 556,
  $: 556,
  "%": 889,
  "&": 667,
  "'": 191,
  "(": 333,
  ")": 333,
  "*": 389,
  "+": 584,
  ",": 278,
  "-": 333,
  ".": 278,
  "/": 278,
  ":": 278,
  ";": 278,
  "<": 584,
  "=": 584,
  ">": 584,
  "?": 556,
  "@": 1015,
  "[": 278,
  "\\": 278,
  "]": 278,
  "^": 469,
  _: 556,
  "`": 333,
  "{": 334,
  "|": 260,
  "}": 334,
  "~": 584,
  A: 667,
  B: 667,
  C: 722,
  D: 722,
  E: 667,
  F: 611,
  G: 778,
  H: 722,
  I: 278,
  J: 500,
  K: 667,
  L: 556,
  M: 833,
  N: 722,
  O: 778,
  P: 667,
  Q: 778,
  R: 722,
  S: 667,
  T: 611,
  U: 722,
  V: 667,
  W: 944,
  X: 667,
  Y: 667,
  Z: 611,
  a: 556,
  b: 556,
  c: 500,
  d: 556,
  e: 556,
  f: 278,
  g: 556,
  h: 556,
  i: 222,
  j: 222,
  k: 500,
  l: 222,
  m: 833,
  n: 556,
  o: 556,
  p: 556,
  q: 556,
  r: 333,
  s: 500,
  t: 278,
  u: 556,
  v: 500,
  w: 722,
  x: 500,
  y: 500,
  z: 500,
};

const HELVETICA_BOLD_WIDTHS: Record<string, number> = {
  ...HELVETICA_WIDTHS,
  "!": 333,
  '"': 474,
  "#": 556,
  "%": 889,
  "&": 722,
  "'": 278,
  ":": 333,
  ";": 333,
  "?": 611,
  "@": 975,
  "[": 333,
  "]": 333,
  "^": 584,
  "{": 389,
  "|": 280,
  "}": 389,
  A: 722,
  B: 722,
  C: 722,
  D: 722,
  E: 667,
  F: 611,
  G: 778,
  H: 722,
  I: 278,
  J: 556,
  K: 722,
  L: 611,
  M: 833,
  N: 722,
  O: 778,
  P: 667,
  Q: 778,
  R: 722,
  S: 667,
  T: 611,
  U: 722,
  V: 667,
  W: 944,
  X: 667,
  Y: 667,
  Z: 611,
  a: 556,
  b: 611,
  c: 556,
  d: 611,
  e: 556,
  f: 333,
  g: 611,
  h: 611,
  i: 278,
  j: 278,
  k: 556,
  l: 278,
  m: 889,
  n: 611,
  o: 611,
  p: 611,
  q: 611,
  r: 389,
  s: 556,
  t: 333,
  u: 611,
  v: 556,
  w: 778,
  x: 556,
  y: 556,
  z: 500,
};

function measurePdfTextWidth(text: string, font: PdfFontKey, size: number): number {
  if (font === "F3") {
    return text.length * 600 * (size / 1000);
  }
  const table = font === "F2" ? HELVETICA_BOLD_WIDTHS : HELVETICA_WIDTHS;
  const fallbackWidth = font === "F2" ? 667 : 611;
  let totalEm = 0;
  for (const ch of text) {
    if (ch >= "0" && ch <= "9") {
      totalEm += 556;
    } else {
      totalEm += table[ch] ?? fallbackWidth;
    }
  }
  return totalEm * (size / 1000);
}

function toPdfSafeText(rawParagraph: string): string {
  const mapped = rawParagraph
    .replace(/\u2022/g, "*")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "--")
    .replace(/\u2192/g, "->")
    .replace(/\u00B7/g, "-");

  const out: string[] = [];
  for (const ch of mapped) {
    const code = ch.codePointAt(0) ?? 0x3f;
    if (code >= 0x20 && code <= 0x7e) {
      out.push(ch);
    } else if (code === 0x09) {
      out.push("  ");
    } else if (code <= 0xffff) {
      out.push(`\\u${code.toString(16).toUpperCase().padStart(4, "0")}`);
    } else {
      out.push(`\\u{${code.toString(16).toUpperCase()}}`);
    }
  }
  return out.join("");
}

function escapePdfString(asciiText: string): string {
  return asciiText.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function splitWordByWidth(word: string, font: PdfFontKey, size: number): string[] {
  const parts: string[] = [];
  let current = "";
  for (const ch of word) {
    const candidate = `${current}${ch}`;
    if (current && measurePdfTextWidth(candidate, font, size) > PDF_USABLE_WIDTH_PT) {
      parts.push(current);
      current = ch;
    } else {
      current = candidate;
    }
  }
  if (current) {
    parts.push(current);
  }
  return parts;
}

function wrapText(text: string, font: PdfFontKey, size: number): string[] {
  // Split paragraphs before normalizing non-ASCII glyphs so line breaks are preserved.
  const rawParagraphs = text.split(/\r?\n/);
  const result: string[] = [];

  for (const rawPara of rawParagraphs) {
    const safePara = toPdfSafeText(rawPara).trimEnd();
    if (!safePara) {
      result.push("");
      continue;
    }

    const words = safePara.split(/\s+/);
    let current = "";
    for (const word of words) {
      if (measurePdfTextWidth(word, font, size) > PDF_USABLE_WIDTH_PT) {
        if (current) {
          result.push(current);
          current = "";
        }
        const splitParts = splitWordByWidth(word, font, size);
        result.push(...splitParts.slice(0, -1));
        current = splitParts[splitParts.length - 1] ?? "";
        continue;
      }

      const candidate = current ? `${current} ${word}` : word;
      if (measurePdfTextWidth(candidate, font, size) <= PDF_USABLE_WIDTH_PT) {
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
    gapBeforeFirst = 0,
  ) => {
    const wrapped = wrapText(text, font, size);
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

  pushWrapped("ProdVet Security Audit Report", "F2", 18, 22);
  pushWrapped(
    `${auditRun.repositoryOwner}/${auditRun.repositoryName} (${auditRun.repositoryDefaultBranch})`,
    "F1",
    11,
    15,
    4,
  );
  pushWrapped(`Audit ID: ${auditRun.id}`, "F3", 9, 13, 4);
  pushWrapped(`Commit SHA: ${auditRun.commitSha ?? "N/A"}`, "F3", 9, 13);
  pushWrapped(
    `Completed At: ${formatIso(auditRun.completedAt ?? auditRun.createdAt)}`,
    "F1",
    10,
    14,
  );
  pushWrapped(
    `Initial Score: ${auditRun.riskScore ?? scoreProjection.activeRiskScore}/100 (${verdictLabel})`,
    "F2",
    11,
    15,
    6,
  );
  pushWrapped(
    `Active Triage Projection: ${scoreProjection.activeRiskScore}/100 (${projectedVerdictLabel}) - ${scoreProjection.openFindingCount} active, ${scoreProjection.resolvedFindingCount} resolved`,
    "F1",
    10,
    14,
  );

  if (auditRun.summary) {
    pushWrapped(`Summary: ${auditRun.summary}`, "F1", 10, 14, 4);
  }

  if (scoreProjection.verdictRationale.length > 0) {
    pushWrapped("Verdict Rationale", "F2", 12, 16, 10);
    for (const reason of scoreProjection.verdictRationale) {
      pushWrapped(`- ${reason}`, "F1", 10, 14);
    }
  }

  pushWrapped("Severity Summary", "F2", 12, 16, 10);
  pushWrapped(
    `Critical: ${breakdown.critical} | High: ${breakdown.high} | Medium: ${breakdown.medium} | Low: ${breakdown.low} | Total: ${breakdown.total}`,
    "F1",
    10,
    14,
  );

  pushWrapped("Security Domain Breakdown", "F2", 12, 16, 10);
  for (const cat of categoryBreakdown) {
    pushWrapped(
      `- ${CATEGORY_LABELS[cat.category]} [${cat.status.toUpperCase()}]: risk ${cat.riskScore}/100 (${cat.findingCount} findings: ${cat.critical}C / ${cat.high}H / ${cat.medium}M / ${cat.low}L)`,
      "F1",
      9.5,
      13.5,
    );
  }

  pushWrapped(`Findings (${findings.length})`, "F2", 13, 17, 12);

  if (findings.length === 0) {
    pushWrapped(
      "No security or configuration findings were reported for this scan.",
      "F1",
      10,
      14,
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
        10,
      );
      pushWrapped(
        `Rule: ${finding.ruleId} | Domain: ${CATEGORY_LABELS[finding.category]} | Status: ${STATUS_LABELS[finding.status]}`,
        "F1",
        9,
        13,
      );
      pushWrapped(`Location: ${location}`, "F3", 8.5, 12.5);
      pushWrapped(finding.description, "F1", 9.5, 13.5, 2);

      if (finding.evidenceRedacted) {
        pushWrapped("Evidence (Redacted):", "F2", 9, 12.5, 3);
        pushWrapped(finding.evidenceRedacted, "F3", 8.5, 12);
      }

      pushWrapped("Remediation:", "F2", 9, 12.5, 3);
      pushWrapped(finding.remediation, "F1", 9.5, 13.5);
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
