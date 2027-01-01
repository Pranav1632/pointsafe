import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { validateAndSanitizeReport } from "../explain/engine.js";
import type { PointSafeReport } from "../report/model.js";
import type { SecurityFinding } from "../scan/engine.js";
import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";

export type FindingTriageStatus = "open" | "rotating" | "accepted" | "resolved";
export const VALID_TRIAGE_STATUSES = new Set<FindingTriageStatus>(["open", "rotating", "accepted", "resolved"]);
export const DEFAULT_AGENT_DB_PATH = ".pointsafe/agent.db";

export interface StoredReportSummary {
  readonly id: string;
  readonly targetPointId: string;
  readonly baselinePointId?: string;
  readonly mode: PointSafeReport["mode"];
  readonly riskLevel: PointSafeReport["riskLevel"];
  readonly policyPassed: boolean;
  readonly totalWallMs: number;
  readonly findingsCount: number;
  readonly diffCount: number;
  readonly memHits: number;
  readonly reportSha256: string;
  readonly summary: string;
  readonly importedAt: string;
}

export interface StoredFindingRow extends SecurityFinding {
  readonly reportId: string;
  readonly status: FindingTriageStatus;
  readonly note: string;
}

export interface FindingStatusRecord {
  readonly fingerprint: string;
  readonly status: FindingTriageStatus;
  readonly note: string;
  readonly updatedAt: string;
}

export interface AgentCitation {
  readonly kind: "finding" | "report" | "drift" | "airgap" | "cleanup";
  readonly id: string;
  readonly label: string;
  readonly fingerprint?: string;
  readonly location?: string;
}

export interface AgentSession {
  readonly id: string;
  readonly reportId?: string;
  readonly title: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AgentMessage {
  readonly id: number;
  readonly sessionId: string;
  readonly role: "user" | "assistant";
  readonly content: string;
  readonly citations: readonly AgentCitation[];
  readonly mode: "offline" | "llm";
  readonly createdAt: string;
}

export interface ReportComparison {
  readonly currentReportId: string;
  readonly previousReportId: string;
  readonly newFingerprints: readonly string[];
  readonly recurringFingerprints: readonly string[];
  readonly resolvedFingerprints: readonly string[];
  /** Live `/proc` fingerprints present in a prior live scan that were skipped by an `--offline-disk` scan (not proven resolved). */
  readonly notInspectedLiveFingerprints: readonly string[];
}

const SCHEMA_VERSION = 1;

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function makeReportSummary(report: PointSafeReport): string {
  const findings = report.scan?.findings ?? [];
  const counts = report.scan?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const memHits = findings.filter((f) => f.source === "proc-mem").length;
  const diffTotal = report.diff?.summary.totalChanges ?? 0;
  return sanitizeInline(
    `${report.targetPointId} (${report.mode}) ${report.policyPassed ? "PASS" : "FAIL"} risk=${report.riskLevel} findings=${findings.length} (c=${counts.critical},h=${counts.high},m=${counts.medium},l=${counts.low},mem=${memHits}) diff=${diffTotal}`,
  );
}

function validateDbPath(dbPath: string): string {
  const trimmed = dbPath.trim();
  if (!trimmed || trimmed.includes("\0")) {
    throw new Error("Invalid agent SQLite database path.");
  }
  if (trimmed === ":memory:") return ":memory:";
  const abs = resolve(trimmed);
  mkdirSync(dirname(abs), { recursive: true });
  return abs;
}

/**
 * Production SQLite persistence layer for PointSafe's contextual report agent.
 * Uses Node's built-in `node:sqlite` (`DatabaseSync`) with zero external dependencies,
 * WAL durability, foreign keys, busy timeout, and strictly parameterized queries.
 * Only validated, redacted reports are ever stored — raw secrets cannot enter the DB.
 */
export class AgentStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string = DEFAULT_AGENT_DB_PATH) {
    this.dbPath = validateDbPath(dbPath);
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
    if (this.dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        target_point_id TEXT NOT NULL,
        baseline_point_id TEXT,
        mode TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        policy_passed INTEGER NOT NULL,
        total_wall_ms INTEGER NOT NULL,
        findings_count INTEGER NOT NULL,
        diff_count INTEGER NOT NULL,
        mem_hits INTEGER NOT NULL,
        report_sha256 TEXT NOT NULL UNIQUE,
        summary TEXT NOT NULL,
        sanitized_report_json TEXT NOT NULL,
        imported_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_reports_target ON reports(target_point_id, imported_at DESC);
      CREATE INDEX IF NOT EXISTS idx_reports_imported ON reports(imported_at DESC);

      CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
        finding_id TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL,
        location TEXT NOT NULL,
        line INTEGER,
        redacted_preview TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        description TEXT NOT NULL,
        UNIQUE(report_id, finding_id)
      );

      CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);
      CREATE INDEX IF NOT EXISTS idx_findings_report_sev ON findings(report_id, severity);
      CREATE INDEX IF NOT EXISTS idx_findings_report_src ON findings(report_id, source);

      CREATE TABLE IF NOT EXISTS finding_notes (
        fingerprint TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK(status IN ('open', 'rotating', 'accepted', 'resolved')),
        note TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        report_id TEXT REFERENCES reports(id) ON DELETE SET NULL,
        title TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);

      CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
        content TEXT NOT NULL,
        citations_json TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('offline', 'llm')),
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, id ASC);
    `);

    const upsertMeta = this.db.prepare(
      "INSERT INTO schema_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    );
    upsertMeta.run("schema_version", String(SCHEMA_VERSION));
  }

  getSchemaVersion(): number {
    const row = this.db.prepare("SELECT value FROM schema_meta WHERE key = ?").get("schema_version") as
      | { value?: string }
      | undefined;
    return row?.value ? Number.parseInt(row.value, 10) : 0;
  }

  /**
   * Validates, re-sanitizes, and idempotently ingests a PointSafe report (deduped by SHA-256).
   * Safe against crafted JSON containing `textPreview`, raw secrets, or SQL metacharacters.
   */
  ingestReport(inputReport: PointSafeReport): { summary: StoredReportSummary; report: PointSafeReport; inserted: boolean } {
    const clean = validateAndSanitizeReport(inputReport);
    const serialized = JSON.stringify(clean, (key, value: unknown) => {
      if (typeof value !== "string") return value;
      if (key === "unifiedDiff") return sanitizeBlock(value);
      return sanitizeInline(value);
    });
    const hash = sha256Hex(serialized);
    const existing = this.db
      .prepare("SELECT * FROM reports WHERE report_sha256 = ?")
      .get(hash) as Record<string, unknown> | undefined;
    if (existing) {
      return {
        summary: this.rowToReportSummary(existing),
        report: JSON.parse(String(existing["sanitized_report_json"])) as PointSafeReport,
        inserted: false,
      };
    }

    const id = `rpt_${hash.slice(0, 12)}`;
    const now = new Date().toISOString();
    const findings = clean.scan?.findings ?? [];
    const memHits = findings.filter((f) => f.source === "proc-mem").length;
    const diffCount = clean.diff?.summary.totalChanges ?? 0;
    const summaryText = makeReportSummary(clean);

    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(
          `INSERT INTO reports (
            id, target_point_id, baseline_point_id, mode, risk_level, policy_passed,
            total_wall_ms, findings_count, diff_count, mem_hits, report_sha256,
            summary, sanitized_report_json, imported_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          clean.targetPointId,
          clean.baselinePointId ?? null,
          clean.mode,
          clean.riskLevel,
          clean.policyPassed ? 1 : 0,
          clean.totalWallMs,
          findings.length,
          diffCount,
          memHits,
          hash,
          summaryText,
          serialized,
          now,
        );

      const insertFinding = this.db.prepare(
        `INSERT INTO findings (
          report_id, finding_id, rule_id, title, severity, source, location,
          line, redacted_preview, fingerprint, description
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const f of findings) {
        insertFinding.run(
          id,
          sanitizeInline(f.id),
          sanitizeInline(f.ruleId),
          sanitizeInline(f.title),
          f.severity,
          f.source,
          sanitizeInline(f.location),
          f.line ?? null,
          f.redactedPreview === "-----BEGIN **** PRIVATE KEY-----" ? f.redactedPreview : sanitizeInline(f.redactedPreview),
          sanitizeInline(f.fingerprint),
          sanitizeInline(f.description),
        );
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }

    const inserted = this.db.prepare("SELECT * FROM reports WHERE id = ?").get(id) as Record<string, unknown>;
    return { summary: this.rowToReportSummary(inserted), report: clean, inserted: true };
  }

  private rowToReportSummary(row: Record<string, unknown>): StoredReportSummary {
    return {
      id: String(row["id"]),
      targetPointId: String(row["target_point_id"]),
      ...(typeof row["baseline_point_id"] === "string" ? { baselinePointId: row["baseline_point_id"] } : {}),
      mode: String(row["mode"]) as PointSafeReport["mode"],
      riskLevel: String(row["risk_level"]) as PointSafeReport["riskLevel"],
      policyPassed: Number(row["policy_passed"]) === 1,
      totalWallMs: Number(row["total_wall_ms"]),
      findingsCount: Number(row["findings_count"]),
      diffCount: Number(row["diff_count"]),
      memHits: Number(row["mem_hits"]),
      reportSha256: String(row["report_sha256"]),
      summary: String(row["summary"]),
      importedAt: String(row["imported_at"]),
    };
  }

  getReport(reportId: string): { summary: StoredReportSummary; report: PointSafeReport } | undefined {
    const row = this.db
      .prepare("SELECT * FROM reports WHERE id = ? OR target_point_id = ? ORDER BY imported_at DESC, rowid DESC LIMIT 1")
      .get(reportId, reportId) as Record<string, unknown> | undefined;
    if (!row) return undefined;
    return {
      summary: this.rowToReportSummary(row),
      report: validateAndSanitizeReport(JSON.parse(String(row["sanitized_report_json"]))),
    };
  }

  listReports(limit = 20): StoredReportSummary[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = this.db
      .prepare("SELECT * FROM reports ORDER BY imported_at DESC, rowid DESC LIMIT ?")
      .all(safeLimit) as Record<string, unknown>[];
    return rows.map((r) => this.rowToReportSummary(r));
  }

  getReportFindings(reportId: string): StoredFindingRow[] {
    const rows = this.db
      .prepare(
        `SELECT f.*, COALESCE(n.status, 'open') AS triage_status, COALESCE(n.note, '') AS triage_note
         FROM findings f
         LEFT JOIN finding_notes n ON n.fingerprint = f.fingerprint
         WHERE f.report_id = ?
         ORDER BY
           CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
           f.finding_id ASC`,
      )
      .all(reportId) as Record<string, unknown>[];
    return rows.map((r) => ({
      reportId: String(r["report_id"]),
      id: String(r["finding_id"]),
      ruleId: String(r["rule_id"]),
      title: String(r["title"]),
      severity: String(r["severity"]) as SecurityFinding["severity"],
      source: String(r["source"]) as SecurityFinding["source"],
      location: String(r["location"]),
      ...(typeof r["line"] === "number" ? { line: r["line"] } : {}),
      redactedPreview: String(r["redacted_preview"]),
      fingerprint: String(r["fingerprint"]),
      description: String(r["description"]),
      status: String(r["triage_status"]) as FindingTriageStatus,
      note: String(r["triage_note"]),
    }));
  }

  findHistoryByFingerprint(fingerprint: string): Array<{
    reportId: string;
    targetPointId: string;
    importedAt: string;
    findingId: string;
    location: string;
    source: string;
    severity: string;
  }> {
    const cleanFp = sanitizeInline(fingerprint);
    if (!cleanFp) return [];
    const rows = this.db
      .prepare(
        `SELECT f.report_id, r.target_point_id, r.imported_at, f.finding_id, f.location, f.source, f.severity
         FROM findings f
         JOIN reports r ON r.id = f.report_id
         WHERE f.fingerprint = ?
         ORDER BY r.imported_at DESC, r.rowid DESC`,
      )
      .all(cleanFp) as Record<string, unknown>[];
    return rows.map((r) => ({
      reportId: String(r["report_id"]),
      targetPointId: String(r["target_point_id"]),
      importedAt: String(r["imported_at"]),
      findingId: String(r["finding_id"]),
      location: String(r["location"]),
      source: String(r["source"]),
      severity: String(r["severity"]),
    }));
  }

  searchFindings(query: string, reportId?: string, limit = 50): StoredFindingRow[] {
    const escaped = sanitizeInline(query).toLowerCase().replace(/[\\%_]/g, "\\$&");
    const q = `%${escaped}%`;
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = reportId
      ? (this.db
          .prepare(
            `SELECT f.*, COALESCE(n.status, 'open') AS triage_status, COALESCE(n.note, '') AS triage_note
             FROM findings f
             LEFT JOIN finding_notes n ON n.fingerprint = f.fingerprint
             WHERE f.report_id = ? AND (
               lower(f.finding_id) LIKE ? ESCAPE '\\' OR lower(f.rule_id) LIKE ? ESCAPE '\\' OR lower(f.title) LIKE ? ESCAPE '\\' OR
               lower(f.location) LIKE ? ESCAPE '\\' OR lower(f.source) LIKE ? ESCAPE '\\' OR lower(f.fingerprint) LIKE ? ESCAPE '\\'
             )
             LIMIT ?`,
          )
          .all(reportId, q, q, q, q, q, q, safeLimit) as Record<string, unknown>[])
      : (this.db
          .prepare(
            `SELECT f.*, COALESCE(n.status, 'open') AS triage_status, COALESCE(n.note, '') AS triage_note
             FROM findings f
             LEFT JOIN finding_notes n ON n.fingerprint = f.fingerprint
             WHERE lower(f.finding_id) LIKE ? ESCAPE '\\' OR lower(f.rule_id) LIKE ? ESCAPE '\\' OR lower(f.title) LIKE ? ESCAPE '\\' OR
               lower(f.location) LIKE ? ESCAPE '\\' OR lower(f.source) LIKE ? ESCAPE '\\' OR lower(f.fingerprint) LIKE ? ESCAPE '\\'
             LIMIT ?`,
          )
          .all(q, q, q, q, q, q, safeLimit) as Record<string, unknown>[]);
    return rows.map((r) => ({
      reportId: String(r["report_id"]),
      id: String(r["finding_id"]),
      ruleId: String(r["rule_id"]),
      title: String(r["title"]),
      severity: String(r["severity"]) as SecurityFinding["severity"],
      source: String(r["source"]) as SecurityFinding["source"],
      location: String(r["location"]),
      ...(typeof r["line"] === "number" ? { line: r["line"] } : {}),
      redactedPreview: String(r["redacted_preview"]),
      fingerprint: String(r["fingerprint"]),
      description: String(r["description"]),
      status: String(r["triage_status"]) as FindingTriageStatus,
      note: String(r["triage_note"]),
    }));
  }

  compareWithPreviousReport(currentReportId: string): ReportComparison | undefined {
    const reports = this.listReports(100);
    const idx = reports.findIndex((r) => r.id === currentReportId);
    if (idx < 0 || idx + 1 >= reports.length) return undefined;
    const prev = reports[idx + 1]!;
    const curReport = this.getReport(currentReportId)?.report;
    const curIsOffline = Boolean(curReport?.warnings.some((w) => /offline-disk mode/i.test(w)));
    const curFindings = this.getReportFindings(currentReportId);
    const prevFindings = this.getReportFindings(prev.id);
    const curFps = new Set(curFindings.map((f) => f.fingerprint).filter(Boolean));
    const prevFps = new Set(prevFindings.map((f) => f.fingerprint).filter(Boolean));
    const liveOnlyPrevFps = new Set<string>();
    if (curIsOffline) {
      for (const f of prevFindings) {
        if (!f.fingerprint || curFps.has(f.fingerprint)) continue;
        const isLive = f.source === "proc-mem" || f.source === "proc-environ" || f.source === "proc-cmdline";
        if (isLive) liveOnlyPrevFps.add(f.fingerprint);
      }
    }
    const newFingerprints = [...curFps].filter((fp) => !prevFps.has(fp)).sort();
    const recurringFingerprints = [...curFps].filter((fp) => prevFps.has(fp)).sort();
    const notInspectedLiveFingerprints = [...liveOnlyPrevFps].sort();
    const resolvedFingerprints = [...prevFps]
      .filter((fp) => !curFps.has(fp) && !liveOnlyPrevFps.has(fp))
      .sort();
    return {
      currentReportId,
      previousReportId: prev.id,
      newFingerprints,
      recurringFingerprints,
      resolvedFingerprints,
      notInspectedLiveFingerprints,
    };
  }

  setFindingStatus(fingerprint: string, status: FindingTriageStatus, note = ""): FindingStatusRecord {
    const cleanFp = sanitizeInline(fingerprint);
    if (!cleanFp) throw new Error("Fingerprint must be a non-empty string.");
    if (!VALID_TRIAGE_STATUSES.has(status)) {
      throw new Error(`Invalid triage status "${sanitizeInline(status)}". Use open, rotating, accepted, or resolved.`);
    }
    const cleanNote = sanitizeInline(note).slice(0, 500);
    const updatedAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO finding_notes(fingerprint, status, note, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(fingerprint) DO UPDATE SET
           status = excluded.status,
           note = excluded.note,
           updated_at = excluded.updated_at`,
      )
      .run(cleanFp, status, cleanNote, updatedAt);
    return { fingerprint: cleanFp, status, note: cleanNote, updatedAt };
  }

  getFindingStatus(fingerprint: string): FindingStatusRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM finding_notes WHERE fingerprint = ?")
      .get(sanitizeInline(fingerprint)) as Record<string, unknown> | undefined;
    if (!row) return undefined;
    return {
      fingerprint: String(row["fingerprint"]),
      status: String(row["status"]) as FindingTriageStatus,
      note: String(row["note"]),
      updatedAt: String(row["updated_at"]),
    };
  }

  listFindingStatuses(): FindingStatusRecord[] {
    const rows = this.db.prepare("SELECT * FROM finding_notes ORDER BY updated_at DESC").all() as Record<
      string,
      unknown
    >[];
    return rows.map((r) => ({
      fingerprint: String(r["fingerprint"]),
      status: String(r["status"]) as FindingTriageStatus,
      note: String(r["note"]),
      updatedAt: String(r["updated_at"]),
    }));
  }

  createSession(options: { id?: string; reportId?: string; title?: string } = {}): AgentSession {
    const now = new Date().toISOString();
    const cleanedId = options.id ? sanitizeInline(options.id).slice(0, 128) : "";
    const id = cleanedId || `ses_${sha256Hex(`${now}:${Math.random()}`).slice(0, 12)}`;
    const existing = this.getSession(id);
    if (existing) return existing;
    const title = sanitizeInline(options.title ?? "PointSafe Report Session").slice(0, 120) || "PointSafe Report Session";
    const reportId = options.reportId ? sanitizeInline(options.reportId) : null;
    this.db
      .prepare("INSERT INTO sessions(id, report_id, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
      .run(id, reportId, title, now, now);
    return {
      id,
      ...(reportId ? { reportId } : {}),
      title,
      createdAt: now,
      updatedAt: now,
    };
  }

  setSessionReport(sessionId: string, reportId: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare("UPDATE sessions SET report_id = ?, updated_at = ? WHERE id = ?")
      .run(sanitizeInline(reportId), now, sanitizeInline(sessionId));
  }

  getSession(sessionId: string): AgentSession | undefined {
    const row = this.db.prepare("SELECT * FROM sessions WHERE id = ?").get(sanitizeInline(sessionId)) as
      | Record<string, unknown>
      | undefined;
    if (!row) return undefined;
    return {
      id: String(row["id"]),
      ...(typeof row["report_id"] === "string" ? { reportId: row["report_id"] } : {}),
      title: String(row["title"]),
      createdAt: String(row["created_at"]),
      updatedAt: String(row["updated_at"]),
    };
  }

  listSessions(limit = 20): AgentSession[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = this.db
      .prepare("SELECT * FROM sessions ORDER BY updated_at DESC, rowid DESC LIMIT ?")
      .all(safeLimit) as Record<string, unknown>[];
    return rows.map((row) => ({
      id: String(row["id"]),
      ...(typeof row["report_id"] === "string" ? { reportId: row["report_id"] } : {}),
      title: String(row["title"]),
      createdAt: String(row["created_at"]),
      updatedAt: String(row["updated_at"]),
    }));
  }

  appendMessage(input: {
    sessionId: string;
    role: "user" | "assistant";
    content: string;
    citations?: readonly AgentCitation[];
    mode?: "offline" | "llm";
  }): AgentMessage {
    const now = new Date().toISOString();
    const content = sanitizeBlock(input.content).slice(0, 16_000);
    const citations = (input.citations ?? []).map((c) => ({
      kind: c.kind,
      id: sanitizeInline(c.id),
      label: sanitizeInline(c.label),
      ...(c.fingerprint ? { fingerprint: sanitizeInline(c.fingerprint) } : {}),
      ...(c.location ? { location: sanitizeInline(c.location) } : {}),
    }));
    const mode = input.mode ?? "offline";
    const info = this.db
      .prepare("INSERT INTO messages(session_id, role, content, citations_json, mode, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(input.sessionId, input.role, content, JSON.stringify(citations), mode, now);
    this.db.prepare("UPDATE sessions SET updated_at = ? WHERE id = ?").run(now, input.sessionId);
    return {
      id: Number(info.lastInsertRowid),
      sessionId: input.sessionId,
      role: input.role,
      content,
      citations,
      mode,
      createdAt: now,
    };
  }

  getSessionMessages(sessionId: string, limit = 50): AgentMessage[] {
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM (
           SELECT * FROM messages WHERE session_id = ? ORDER BY id DESC LIMIT ?
         ) sub ORDER BY id ASC`,
      )
      .all(sanitizeInline(sessionId), safeLimit) as Record<string, unknown>[];
    return rows.map((r) => {
      let citations: AgentCitation[] = [];
      try {
        const parsed = JSON.parse(String(r["citations_json"]));
        if (Array.isArray(parsed)) citations = parsed as AgentCitation[];
      } catch {
        citations = [];
      }
      return {
        id: Number(r["id"]),
        sessionId: String(r["session_id"]),
        role: String(r["role"]) as "user" | "assistant",
        content: String(r["content"]),
        citations,
        mode: String(r["mode"]) as "offline" | "llm",
        createdAt: String(r["created_at"]),
      };
    });
  }

  deleteSession(sessionId: string): boolean {
    const res = this.db.prepare("DELETE FROM sessions WHERE id = ?").run(sanitizeInline(sessionId));
    return Number(res.changes) > 0;
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}
