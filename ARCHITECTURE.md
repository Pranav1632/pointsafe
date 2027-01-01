# PointSafe Architecture

This document maps every major component and execution flow in **PointSafe** (`2ea70dc`). For quick start, CLI usage, and charts, see [`README.md`](README.md); for exact downloaded KVM outputs and finding tables, see [`docs/RESULTS.md`](docs/RESULTS.md).

## 1. Component Overview

```mermaid
flowchart LR
  subgraph Entry["Entrypoints"]
    CLI["CLI (src/cli.ts)"]
    MCP["MCP Stdio Server (src/mcp/server.ts)"]
  end

  subgraph Virtax["Virtax Control & Isolation"]
    NET["Per-Clone Networks (src/virtax/network.ts)"]
    RUN["Clone Lifecycle & Cleanup (src/virtax/runner.ts)"]
    API["Virtax gRPC API"]
  end

  subgraph Guest["Untrusted Ephemeral Clones"]
    BASE["Baseline Clone (isolated net, egress: false)"]
    TGT["Target Clone (isolated net, egress: false)"]
  end

  subgraph Host["Host-Side Inspection Engines"]
    COL["Collector Parser (src/collector/collect.ts)"]
    SCAN["PointScan (src/scan/engine.ts)"]
    RULES["Rules & Shared Keywords (src/scan/rules.ts)"]
    REDACT["Redaction & Scorer (src/scan/redact.ts)"]
    DIFF["PointDiff (src/diff/engine.ts)"]
  end

  subgraph Output["Outputs & Post-Scan"]
    MODEL["Report Model & Policy (src/report/model.ts)"]
    REND["Renderers (text / json / md / html / sarif)"]
    EXP["Explain Triage (src/explain/engine.ts)"]
    VIEW["Hosted Viewer (serve-reports.mjs on Boxd)"]
  end

  CLI --> RUN
  MCP --> CLI
  MCP --> EXP
  RUN --> NET
  NET --> API
  RUN --> API
  API --> BASE
  API --> TGT
  BASE --> COL
  TGT --> COL
  COL --> DIFF
  COL --> SCAN
  RULES --> SCAN
  RULES --> REDACT
  REDACT --> SCAN
  REDACT --> DIFF
  SCAN --> MODEL
  DIFF --> MODEL
  MODEL --> REND
  REND --> EXP
  REND --> VIEW
  EXP --> VIEW
```

---

## 2. End-to-End Inspection Sequence (`inspect` / `diff` / `scan`)

Baseline and target inspections run concurrently, each inside its own private Virtax network. Either clone failing aborts the sibling via `AbortSignal` so both clean up before `runPointSafe` exits.

```mermaid
sequenceDiagram
  autonumber
  actor User as User / CI / MCP Agent
  participant CLI as runPointSafe (src/cli.ts)
  participant Net as network.ts
  participant Run as runner.ts
  participant VX as Virtax API
  participant VM as Ephemeral Clone (egress: false)
  participant Host as Scan / Diff / Report

  User->>CLI: pointsafe inspect target --baseline base
  par Baseline Clone (if requested)
    CLI->>Net: createPerCloneNetwork(prefix, "baseline", runId)
    Net->>VX: network.create(labels: airgap, run, role)
    CLI->>Run: bootAirGappedClone(base, baseNet)
  and Target Clone
    CLI->>Net: createPerCloneNetwork(prefix, "target", runId)
    Net->>VX: network.create(labels: airgap, run, role)
    CLI->>Run: bootAirGappedClone(target, targetNet)
  end

  Run->>VX: waitForReady(point) + disk.copy(boot + extra blocks)
  Run->>VX: machine.create(from: point, devices: net egress=false)
  VX-->>Run: OciMachine (arrived)
  Run->>Run: verifyCloneEgressDisabled(machine.devices)

  CLI->>VM: fs.write(/tmp/.pointsafe-collect.sh)
  CLI->>VM: exec(sh /tmp/.pointsafe-collect.sh)
  VM-->>CLI: PS| wire records (b64:/hex: encoded)
  CLI->>VM: exec(rm -f /tmp/.pointsafe-collect.sh)

  CLI->>Run: cleanupCloneWithSweep(clone)
  Run->>VX: machine.stop(force) + machine.remove()
  Run->>VX: disk.remove(each tracked + left disk)
  CLI->>Net: removeInspectionNetworkIfEmpty(cloneNet)

  CLI->>Host: scanPointState(target) + diffPoints(base, target)
  Host-->>User: Redacted report + policy exit code (0 or 1)
```

---

## 3. In-Guest Collector Pipeline (`src/collector/script.ts`)

Every metadata field and candidate blob is framed as `b64:<base64>` (with `hex:<hex>` POSIX fallback) so hostile filenames, process names, or newlines cannot inject fake `PS|` records.

```mermaid
flowchart TD
  START["Start POSIX sh collector"] --> META["System metadata: HOST, OS, KERNEL, ARCH"]
  META --> AIRGAP["Best-effort air-gap probe: DNS + HTTP 1.1.1.1:80"]
  AIRGAP --> PKG["Packages: dpkg-query / apk info -v / rpm -qa (cap 1000)"]
  PKG --> PROC["Walk /proc/PID: cmdline (1024B) + readable environ (32 KiB)"]
  PROC --> MEMCHECK{"--include-proc-mem?"}
  MEMCHECK -- Yes --> MEM1["Pass 1: heap regions (dd + tr + awk, skip self/children)"]
  MEM1 --> MEM2["Pass 2: stack and anonymous rw-p regions (8 MiB read / 512 KiB emit cap)"]
  MEMCHECK -- No --> PORTS
  MEM2 --> PORTS["Sockets: /proc/net/{tcp,tcp6,udp,udp6} (LISTEN / UDP 07)"]
  PORTS --> FIND["find scanPaths -xdev (prune ignoreGlobs)"]
  FIND --> PRIO["Tag priority: 0| (.env, SSH, id_dsa, .aws, .kube, /app, /opt, /root, /home) vs 1| (other)"]
  PRIO --> SORT["sort -> strip prefix -> apply maxFiles (2500) and maxTotalBytes (4 MiB)"]
  SORT --> FILECHECK["Hash + mode + emit FILE; if text <= 128 KiB and not NUL-binary -> emit SECCAND"]
  FILECHECK --> SUID["SUID/SGID scan (cap 200)"]
  SUID --> AUTH["Count SSH authorized_keys entries"]
  AUTH --> CRON["List /etc/crontab, /etc/cron.d/*, /var/spool/cron/crontabs/*"]
  CRON --> DONE["Emit PS|DONE|OK sentinel"]
```

---

## 4. Secret Detection & Redaction Flow (`src/scan/`)

Core scanning and redaction are **100% deterministic** — no LLM, no API key, no outbound network.

```mermaid
flowchart TD
  IN["CollectedState + RawSecretCandidate[]"] --> ART["1. Artifact checks (dotenv, shell history, id_rsa/ed25519/ecdsa/dsa incl. renamed variants, excl. .pub)"]
  IN --> ORDER["Order candidates: file / proc-environ / proc-cmdline first, proc-mem last"]
  ORDER --> SPEC["2. Specific prefix rules (PEM, AWS ID, GitHub, OpenAI, Anthropic, Google, Slack, Stripe, Boxd/Virtax, DB URI, JWT)"]
  SPEC --> ENV["3. env-secret-assignment (shared SENSITIVE_KEY_ALT, dotted keys, quoted phrases, unquoted min 8)"]
  ENV --> UNK{"High-signal context or assignment?"}
  UNK -- Yes --> SCORER["4. unknown-key-token scorer (isLikelyGenericSecret)"]
  UNK -- No --> DEDUP
  SCORER --> FP["Deny-list: UUID, pure hex hash, URL, path, semver, timestamp, public key, placeholder"]
  FP --> ENT["Check length >= 20, char classes / prefix_payload, entropy >= 3.5-3.7, unique >= 0.4"]
  ENT --> DEDUP["Line + same-PID cross-rule dedup (procPid | fingerprint)"]
  SPEC --> DEDUP
  ENV --> DEDUP
  DEDUP --> SEV["Severity escalation (proc-environ / proc-mem assignment or unknown-key -> high)"]
  SEV --> MASK["maskSecret() + 16-hex SHA-256 fingerprint (raw value discarded)"]
  ART --> OUT["Sorted PointScanResult (PSF-001...)"]
  MASK --> OUT
```

**Defense-in-depth redaction (`redactText`)**:

1. Complete and unterminated PEM blocks (`-----BEGIN **** PRIVATE KEY-----`)
2. All `SECRET_RULES` using index/splice (`d` flag — safe against `$&` / `$1` sequences in secrets)
3. Generic sensitive assignments (`SENSITIVE_KEY_NAME_RE`, rewinds past non-sensitive keys so `mode=prod\nDB_PASSWORD=...` never hides later secrets)
4. URL credentials, CLI flags (`--password`, `--token`, etc.), and `Authorization: Bearer/Basic/Token` headers (only when token-shaped, preserving normal prose)
5. Control, ANSI, and Unicode bidi/zero-width character stripping

---

## 5. PointDiff Flow (`src/diff/engine.ts`)

```mermaid
flowchart LR
  BASE["Baseline CollectedState"] --> COMP["diffPoints()"]
  TGT["Target CollectedState"] --> COMP
  COMP --> FILES["Files: added / removed / modified (skip /etc/hosts & hostname only when normalized text AND mode match)"]
  FILES --> LCS["LCS Unified Diff (3-line context, 200-line cap, 4M-cell fallback, every line redacted)"]
  COMP --> PKGS["Packages: added / removed / upgraded"]
  COMP --> PROCS["Processes: added / removed (keyed by name + cmdline)"]
  COMP --> PORTS["Listening ports: added / removed (tcp/tcp6/udp/udp6)"]
  COMP --> PRIV["Privilege & persistence: SUID/SGID, cron, authorized_keys delta, env keys"]
  LCS --> SUM["hasRiskyDrift + policy gates (--fail-on-new-port, --fail-on-new-suid)"]
  PKGS --> SUM
  PROCS --> SUM
  PORTS --> SUM
  PRIV --> SUM
```

Note: `textPreview` is stripped from `PointDiffResult` and never serialized into reports.

---

## 6. Ephemeral Cleanup & Failure Recovery (`src/virtax/runner.ts`)

```mermaid
stateDiagram-v2
  [*] --> CopyingDisks: waitForReady(point)
  CopyingDisks --> SweepOnly: disk.copy error or abort
  CopyingDisks --> CreatingMachine: boot + extra blocks copied
  CreatingMachine --> SweepOnly: Machine.Create throws
  CreatingMachine --> StuckCleanup: calledOff or overtaken
  CreatingMachine --> Collecting: arrived (verify egress === false)
  Collecting --> FirstCleanup: success, collector error, or abort
  StuckCleanup --> FirstCleanup
  FirstCleanup --> Clean: machineRemoved and disksLeft empty
  FirstCleanup --> LabelSweep: partial failure or disks-not-said
  LabelSweep --> Pass2Reconcile: sweepRunResources(pointsafe/run)
  Pass2Reconcile --> Clean: retry tracked + first.disksLeft clean
  Pass2Reconcile --> ReportedLeftovers: unreachable control plane
  SweepOnly --> Clean: run-labeled disks removed
  Clean --> RemoveCloneNet: removeInspectionNetworkIfEmpty()
  ReportedLeftovers --> RemoveCloneNet
  RemoveCloneNet --> [*]
```

Calling `machine.remove(machine)` without `{ disks: "all" }` guarantees Virtax returns the full `left` disk list even if one `Disk.Remove` call fails; pass 2 retries every ID from `copiedDiskIds ∪ first.disksLeft`.

---

## 7. Optional Post-Scan Triage (`explain`) & MCP Agent Flow

Both features operate **strictly after** scanning over redacted reports. Neither is required for core scanning or CI gating.

```mermaid
flowchart LR
  JSON["Redacted report.json"] --> VAL["validateAndSanitizeReport() (strips textPreview, recomputes risk floor)"]
  VAL --> OFF["Offline triage: group by fingerprint, P0-P3 remediations"]
  VAL --> OPT{"--llm enabled?"}
  OPT -- No --> OUT["text / markdown / json"]
  OPT -- Yes --> PAY["buildRedactedLlmPayload() (allowlisted leaf re-sanitization)"]
  PAY --> LLM["OpenAI / Anthropic API (HTTPS or localhost HTTP)"]
  LLM --> OUT

  AGENT["AI Agent (Codex / Claude Code / Antigravity)"] <--> MCP["pointsafe mcp (stdio JSON-RPC 2.0)"]
  MCP --> GUARD["Guards: --root symlink check, --disable-llm"]
  GUARD --> OFF
  GUARD --> LIVE["scan / diff / inspect tools"]
```

---

## 8. CI, Live KVM Proof & Hosted Boxd Viewer Flow

```mermaid
flowchart LR
  PUSH["git push origin main"] --> CI["GitHub Actions: ci.yml (check, build, 265 tests, mock demo)"]
  PUSH --> KVM["GitHub Actions: virtax-live.yml (real single-node Virtax KVM)"]
  KVM --> PROOF["Triple Proof: A (live+mem), B (packet isolation), C (--offline-disk)"]
  PROOF --> ART["Artifacts: live-report.* + offline-report.* + host/vx logs"]
  ART --> BOXD["Boxd VM: weak-frost (serve-reports.mjs)"]
  BOXD --> HDR["Hardened HTTP: CSP, XFO DENY, PP, nosniff, GET/HEAD only"]
  BOXD --> STAT["Live /api/status (guest RAM, load, uptime, proof metrics)"]
  TIMER["pointsafe-selftest.timer (every 15m)"] --> ST["selftest.sh (/health, /api/status, 404 traversal, 57/57 npm test)"]
  ST --> BOXD
```

---

## 9. Trusted `--offline-disk` Inspector Flow (`--offline-disk`)

When `--offline-disk` is passed, **zero binaries from the untrusted Point ever run**:

```mermaid
flowchart LR
  SRC["Frozen Source Point (never mutated, never booted)"] --> COPY["disk.copy(boot) -> copied target disk"]
  IMG["Clean Trusted OCI Image (alpine:3.21)"] --> INSP["Trusted Inspector VM (own isolated net, egress: false)"]
  COPY --> MNT["Secondary Block Device (/mnt/pointsafe-target, remount ro,nosuid,nodev,noexec)"]
  MNT --> INSP
  INSP --> ENV["env -i clean sh collector (no symlinks followed, strip mount prefix)"]
  ENV --> SCAN["Host PointScan + PointDiff (disk only, 0 /proc hits)"]
  INSP --> CLEAN["stop + machine.remove() + remove both disks + remove net"]
```

Live-clone mode and `--offline-disk` are complementary: `--offline-disk` removes guest-tool tampering and catches pre-boot modes (e.g., `/etc/hosts` `644 -> 666`), while live-clone mode captures RAM-only secrets and unflushed page-cache writes (when `sync` was not run before capture).

---

## 10. Persistent SQLite Contextual Agent (`src/agent/`)

```mermaid
flowchart LR
  IN["Redacted report.json"] --> SAN["validateAndSanitizeReport() + leaf re-sanitize"]
  SAN --> HASH["SHA-256 idempotent ingest (rpt_12hex)"]
  HASH --> DB["SQLite WAL (node:sqlite): 6 tables, FK ON, parameterized SQL"]
  DB --> CMP["Cross-scan diff: new / recurring / resolved fingerprints"]
  DB --> NOTES["finding_notes: open / rotating / accepted / resolved"]
  DB --> HIST["sessions + messages (multi-turn citations)"]
  Q["CLI / MCP question"] --> INT["Deterministic intent router (9 intents + pronoun follow-up)"]
  CMP --> INT
  NOTES --> INT
  HIST --> INT
  INT --> OPT{"--llm enabled?"}
  OPT -- No --> OUT["Grounded offline answer + citations"]
  OPT -- Yes --> LLM["OpenAI / Anthropic (compact JSON) or keyless Ollama (concise draft)"]
  LLM --> OUT
```

All `node:sqlite` queries use bound parameters (`?`) with `ESCAPE '\'` for `LIKE` wildcards, zero string interpolation, and strict secret scrubbing before writing to `messages` or returning LLM output.

---

## 11. Trust Boundaries & Key Limitations

| Boundary | Enforcement | Limitation |
| --- | --- | --- |
| **Source Point** | Read-only via `disk.copy` + `machine.create(from: point)` | OCI Points with a `boot` disk only |
| **Clone-to-clone isolation** | Separate private Virtax network per clone (`<prefix>-<role>-<runId>`) | Proven live in KVM Proof B (`10.64.0.3 -> 10.64.0.2:18081` blocked) |
| **Air gap** | Reads back `egress === false` from `OciMachine.devices` | In-guest DNS/HTTP probe is best-effort telemetry, not cryptographic proof |
| **Collector execution** | Live mode (disk + `/proc` + RAM) OR `--offline-disk` trusted VM (`ro,nosuid,nodev,noexec`, `env -i`) | Live mode runs inside untrusted clone; `--offline-disk` reads committed on-disk state only (no live `/proc`) |
| **Persistent agent memory** | `validateAndSanitizeReport()`, WAL, FK ON, bound SQL, `--disable-llm` | `node:sqlite` emits `ExperimentalWarning` on Node `22.13+`; requires `--experimental-sqlite` on `22.5–22.12` |
| **Redaction & reports** | Masked previews, SHA-256 fingerprints, zero-CDN HTML, strict CSP, `1,000`-case fuzz suite | Not a CVE scanner, malware detector, or guarantee of full security |
