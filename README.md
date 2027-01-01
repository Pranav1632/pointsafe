# PointSafe

[![CI](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml)
[![Virtax Live KVM Proof](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Air-gapped security, live runtime memory inspection, state-drift detection, and persistent SQLite triage for [Virtax](https://virtax.dev) VM snapshots (Points).**

[Live Viewer](https://weak-frost.boxd.sh) · [Live KVM Triple Proof (`53161919379`)](https://github.com/Pranav1632/pointsafe/actions/runs/53161919379) · [Real Results Dossier](docs/RESULTS.md) · [CLI Results](docs/CLI_RESULTS.md) · [Architecture](ARCHITECTURE.md) · [All CLI Commands](#all-cli-commands-no-results) · [MCP Server](#mcp-server-8-tools) · [Trust Model](#trust-model-and-limitations)

---

## Table of Contents

1. [Overview — Two Complementary Inspection Modes](#overview--two-complementary-inspection-modes)
2. [Screenshots](#screenshots)
3. [Why PointSafe?](#why-pointsafe)
4. [Real-World Problem & Solution Walkthrough](#real-world-problem--solution-walkthrough)
5. [Architecture & Flowcharts](#architecture--flowcharts)
6. [Measured Benchmarks & Charts](#measured-benchmarks--charts)
7. [Live Virtax KVM Triple Proof (`53161919379`)](#live-virtax-kvm-triple-proof-53161919379)
8. [Quick Start](#quick-start)
9. [All CLI Commands (No Results)](#all-cli-commands-no-results)
10. [Deterministic Detection Engine & Redaction Pipeline](#deterministic-detection-engine--redaction-pipeline)
11. [PointDiff State-Drift Matrix](#pointdiff-state-drift-matrix)
12. [Persistent SQLite Report Agent](#persistent-sqlite-report-agent)
13. [Optional `explain` Triage Engine](#optional-explain-triage-engine)
14. [MCP Server (8 Tools)](#mcp-server-8-tools)
15. [Configuration Defaults & Hard Bounds](#configuration-defaults--hard-bounds)
16. [Report Formats & Zero-Leak Guarantees](#report-formats--zero-leak-guarantees)
17. [Repository Layout & Hosted Viewer](#repository-layout--hosted-viewer)
18. [Verification, Static Audits & Fuzz Testing](#verification-static-audits--fuzz-testing)
19. [Trust Model and Limitations](#trust-model-and-limitations)
20. [License](#license)

---

## Overview — Two Complementary Inspection Modes

PointSafe works on **stock Virtax** (no hypervisor or control-plane fork required) and never mutates source Points. It supports **two complementary air-gapped execution models**:

1. **Live-clone mode (default):** Copies each source Point's disks and boots ephemeral baseline and target clones on **separate private Virtax networks** (`egress === false` read back from control-plane state). Captures **on-disk secrets, live `/proc/*/environ`, `/proc/*/cmdline`, optional bounded `/proc/*/mem` heap/stack/anonymous RAM secrets**, and full runtime drift (processes, sockets, packages, SUID/SGID, cron, SSH keys, file contents & modes).
2. **Trusted `--offline-disk` inspector mode:** **Never boots the untrusted Point.** Copies its frozen `boot` disk, attaches it as a secondary block device inside a **separate clean Alpine inspector VM**, mounts it `ro,nosuid,nodev,noexec`, and runs the POSIX collector under `env -i` with symlink guards — zero untrusted guest binaries ever execute, and pre-boot file modes (such as `/etc/hosts` `644 → 666`) are preserved verbatim.

> **Scope:** PointSafe performs a **Point inspection and secret-exposure assessment**. A passing scan does **not** guarantee a VM is completely secure.

---

## Screenshots

### Interactive zero-CDN report (`live-report.html` from real Virtax KVM)

![PointSafe interactive live KVM report showing 9 findings, redacted previews, live RAM/env hits, and risky state drift](docs/screenshots/live-report.png)

### Hosted report hub (`serve-reports.mjs` on `weak-frost.boxd.sh`)

![PointSafe hosted report hub showing live telemetry bar, KPI strip, severity breakdown bars, and triage links](docs/screenshots/viewer-hub.png)

*(Captured locally at `2x` scale from the exact `serve-reports.mjs` HTML and `live-report.html` artifacts; the live Boxd proxy at [`https://weak-frost.boxd.sh`](https://weak-frost.boxd.sh) enables bot protection by default — open it in a regular browser.)*

---

## Why PointSafe?

| Capability | Static disk scanner | Manual SSH inspection | PointSafe on Virtax |
| --- | :---: | :---: | :---: |
| Disk secrets, `.env`, SSH keys (incl. renamed `id_rsa_v2`) | Yes | Manual | **Yes** |
| Secrets frozen in live `/proc/*/environ` & `/proc/*/cmdline` | No | Risky | **Yes** |
| Heap / anonymous RAM-only secrets (`--include-proc-mem`) | No | Rare / slow | **Yes** |
| Untrusted disk scan without booting Point (`--offline-disk`) | Yes | No | **Yes** |
| Baseline-vs-target drift (ports, SUID, cron, packages, modes) | No | Partial | **Yes** (`PointDiff`) |
| Distinct per-clone air-gapped networks (`egress === false`) | N/A | Manual | **Yes** |
| Zero raw leaks across `text` / `json` / `md` / `html` / `sarif` | Varies | No | **Yes** (`0` leaks) |
| Persistent cross-scan SQLite agent memory & triage notes | No | No | **Yes** (`node:sqlite`) |
| Zero-dependency MCP server for coding/security agents | No | No | **Yes** (`8` tools) |
| Requires Virtax fork or cluster modification | N/A | No | **No (stock Virtax)** |

---

## Real-World Problem & Solution Walkthrough

Suppose an engineer captures a **Virtax Point** (`pnt_release_v2`) from a staging VM to clone across production:

- Someone accidentally left a renamed SSH key at `/root/.ssh/id_rsa_v2` and a Spring Boot DB password (`spring.datasource.password=...`).
- A background worker (`awk` / app process) already **deleted its `.env`**, yet a live API key remains in **`/proc/13/mem` anonymous heap memory** and `/proc/*/environ`.
- Someone ran `chmod 666 /etc/hosts`, dropped a cron job in `/etc/cron.d/`, installed an SUID helper, and opened TCP port `9099`.

A static image scanner sees **none** of the RAM/env secrets, open sockets, or runtime drift. PointSafe solves this in one command:

1. Clones `baseline` and `target` on **two separate air-gapped Virtax networks** (so a hostile target cannot reach `baseline` or phone home).
2. Runs the POSIX collector (`--include-proc-mem`) and/or mounts the copied disk read-only inside a clean inspector VM (`--offline-disk`).
3. Scans disk + live `/proc` deterministically (zero LLM required), computes `PointDiff`, **discards every raw secret value**, and emits masked previews + 16-hex SHA-256 fingerprints across 5 report formats.
4. Destroys clones, copied disks, and per-clone networks via two-pass cleanup + label sweep (`0` leftovers).
5. Optionally ingests the redacted report into the **persistent SQLite agent** so teams can ask follow-up questions (`which secrets were in RAM?`, `mark PSF-009 as rotating`, `how do I fix it?`) and compare regressions across scans over time.

---

## Architecture & Flowcharts

### 1. High-Level System Component Flow

```mermaid
flowchart LR
  subgraph Entry["Entrypoints"]
    CLI["CLI (pointsafe / dist/cli.js)"]
    MCP["MCP Stdio Server (8 tools)"]
  end

  subgraph Control["Virtax Isolation & Lifecycle"]
    NET["Per-Clone Networks (egress: false)"]
    RUN["Clone Runner & Two-Pass Cleanup"]
    VX["Stock Virtax gRPC API"]
  end

  subgraph Inspect["Air-Gapped Collection Modes"]
    LIVE["Live-Clone Mode (disk + /proc + optional mem)"]
    OFF["--offline-disk Mode (clean Alpine VM, ro mount)"]
  end

  subgraph Engine["Deterministic Analysis Engines (Zero LLM)"]
    COL["Base64/Hex Wire Parser"]
    SCAN["PointScan (12 rules + 3 artifacts + unknown-key scorer)"]
    DIFF["PointDiff (files, modes, pkgs, procs, ports, SUID, cron)"]
    RED["Redaction Engine (masks + 16-hex SHA-256)"]
  end

  subgraph Outputs["Outputs, Memory & UI"]
    RPT["5 Formats: text / json / md / html / sarif"]
    EXP["Optional explain (P0-P3 offline or --llm)"]
    DB["SQLite AgentStore (node:sqlite WAL)"]
    AG["Contextual Report Agent (offline / openai / anthropic / ollama)"]
    VIEW["Hosted Viewer (serve-reports.mjs + 15m selftest)"]
  end

  CLI --> RUN
  MCP --> RUN
  MCP --> AG
  MCP --> EXP
  RUN --> NET
  NET --> VX
  RUN --> VX
  VX --> LIVE
  VX --> OFF
  LIVE --> COL
  OFF --> COL
  COL --> SCAN
  COL --> DIFF
  SCAN --> RED
  DIFF --> RED
  RED --> RPT
  RPT --> EXP
  RPT --> DB
  RPT --> VIEW
  DB --> AG
  EXP --> AG
```

### 2. Dual-Mode Inspection Decision Flowchart

```mermaid
flowchart TD
  START["pointsafe inspect / scan / diff"] --> PARSE["Validate CLI args & AbortSignal"]
  PARSE --> MODE{"--offline-disk set?"}

  MODE -- No --> L_NET["Create separate airgap net per clone"]
  L_NET --> L_BOOT["Copy disks + boot baseline & target clones (egress: false)"]
  L_BOOT --> L_VER["Read back machine.devices: verify egress === false"]
  L_VER --> L_COL["Write & run POSIX collector (disk + /proc + optional /proc/*/mem)"]
  L_COL --> L_CLEAN["rm script, stop/remove clones, 2-pass disk remove, delete nets"]

  MODE -- Yes --> O_NET["Create separate airgap net per inspector VM"]
  O_NET --> O_COPY["disk.copy(source boot) — untrusted Point NEVER booted"]
  O_COPY --> O_BOOT["Boot clean Alpine inspector VM (egress: false) + attach copied disk"]
  O_BOOT --> O_MNT["Mount secondary disk ro,nosuid,nodev,noexec"]
  O_MNT --> O_COL["Run collector with env -i + symlink guards (strip mount prefix)"]
  O_COL --> O_CLEAN["Remove inspector VM, both disks (inspector + target copy), delete nets"]

  L_CLEAN --> ANALYZE["Host PointScan + PointDiff + Redaction + Policy Gate"]
  O_CLEAN --> ANALYZE
  ANALYZE --> EMIT["Write text / json / md / html / sarif report"]
  EMIT --> EXIT{"Policy passed?"}
  EXIT -- Yes --> E0["Exit 0"]
  EXIT -- No --> E1["Exit 1 (policy failure)"]
```

### 3. End-to-End Sequence (Inspect + Cleanup + Persistent Agent)

```mermaid
sequenceDiagram
  autonumber
  actor Op as Operator / CI / AI Agent
  participant CLI as PointSafe CLI / MCP
  participant Net as network.ts
  participant Run as runner.ts
  participant VX as Virtax gRPC API
  participant VM as Ephemeral Clone (egress: false)
  participant DB as SQLite AgentStore (WAL)

  Op->>CLI: inspect pnt_target --baseline pnt_base --include-proc-mem
  par Baseline (isolated net A)
    CLI->>Net: createPerCloneNetwork(prefix, "baseline", runId)
    CLI->>Run: bootAirGappedClone(pnt_base, netA)
  and Target (isolated net B)
    CLI->>Net: createPerCloneNetwork(prefix, "target", runId)
    CLI->>Run: bootAirGappedClone(pnt_target, netB)
  end
  Run->>VX: waitForReady() + disk.copy() + machine.create(egress: false)
  VX-->>Run: OciMachine (arrived)
  Run->>Run: verifyCloneEgressDisabled(machine.devices)
  CLI->>VM: exec POSIX collector (b64:/hex: wire framing)
  VM-->>CLI: PS| records (files, /proc, sockets, packages, SUID, cron)
  CLI->>Run: stop + machine.remove() + 2-pass disk.remove() + label sweep
  CLI->>Net: removeInspectionNetworkIfEmpty(netA, netB)
  CLI-->>Op: Redacted report.{html,json,md,sarif,txt} (0 raw leaks)

  Op->>CLI: agent ingest report.json --db .pointsafe/agent.db
  CLI->>DB: validateAndSanitizeReport() + SHA-256 idempotent INSERT
  Op->>CLI: agent ask "which secrets were in RAM?" --session s1
  DB-->>CLI: Report findings + prior turns + saved triage statuses
  CLI-->>Op: PSF-009 (proc-mem, awk) + citations
  Op->>CLI: agent ask "mark PSF-009 as rotating note: ticket-42" --session s1
  CLI->>DB: UPSERT finding_notes (fingerprint -> rotating)
  Op->>CLI: agent ask "how do I fix it?" --session s1
  CLI-->>Op: Resolves "it" -> PSF-009 [status=rotating] + P0 remediation
```

### 4. Ephemeral Clone Cleanup & Failure-Recovery State Machine

```mermaid
stateDiagram-v2
  [*] --> CopyingDisks: waitForReady(point)
  CopyingDisks --> SweepOnly: disk.copy error or abort
  CopyingDisks --> CreatingMachine: boot + extra blocks copied
  CreatingMachine --> SweepOnly: Machine.Create throws
  CreatingMachine --> StuckCleanup: calledOff or overtaken
  CreatingMachine --> Collecting: arrived (egress === false verified)
  Collecting --> FirstCleanup: ok, collector error, or abort
  StuckCleanup --> FirstCleanup
  FirstCleanup --> Clean: machineRemoved and disksLeft empty
  FirstCleanup --> LabelSweep: partial Disk.Remove failure or disks-not-said
  LabelSweep --> Pass2Reconcile: sweepRunResources(pointsafe/run)
  Pass2Reconcile --> Clean: retry copiedDiskIds union disksLeft
  Pass2Reconcile --> ReportedLeftovers: unreachable control plane
  SweepOnly --> Clean: run-labeled disks deleted
  Clean --> RemoveCloneNet: removeInspectionNetworkIfEmpty()
  ReportedLeftovers --> RemoveCloneNet
  RemoveCloneNet --> [*]
```

### 5. Persistent SQLite Agent Database Schema (`src/agent/store.ts`)

```mermaid
erDiagram
  schema_meta {
    TEXT key PK
    TEXT value
  }
  reports {
    TEXT id PK
    TEXT target_point_id
    TEXT baseline_point_id
    TEXT mode
    TEXT risk_level
    INTEGER policy_passed
    INTEGER total_wall_ms
    INTEGER findings_count
    INTEGER diff_count
    INTEGER mem_hits
    TEXT report_sha256 UK
    TEXT summary
    TEXT sanitized_report_json
    TEXT imported_at
  }
  findings {
    INTEGER id PK
    TEXT report_id FK
    TEXT finding_id
    TEXT rule_id
    TEXT title
    TEXT severity
    TEXT source
    TEXT location
    INTEGER line
    TEXT redacted_preview
    TEXT fingerprint
    TEXT description
  }
  finding_notes {
    TEXT fingerprint PK
    TEXT status
    TEXT note
    TEXT updated_at
  }
  sessions {
    TEXT id PK
    TEXT report_id FK
    TEXT title
    TEXT created_at
    TEXT updated_at
  }
  messages {
    INTEGER id PK
    TEXT session_id FK
    TEXT role
    TEXT content
    TEXT citations_json
    TEXT mode
    TEXT created_at
  }

  reports ||--o{ findings : contains
  reports ||--o{ sessions : anchors
  sessions ||--o{ messages : records
  findings }o--o| finding_notes : "links via fingerprint"
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the remaining deep-dive diagrams: in-guest POSIX collector pipeline, secret detection & redaction pipeline, `PointDiff` flow, optional `explain`/MCP flow, and CI/hosted-viewer deployment flow.

---

## Measured Benchmarks & Charts

### Live KVM Findings & Drift Breakdown (Run `53161919379` vs Mock Demo)

```mermaid
xychart-beta
  title "Findings and Drift Changes by Inspection Mode"
  x-axis ["Proof A (Live KVM)", "Proof C (Offline-Disk)", "Mock Demo (Fake)"]
  y-axis "Count" 0 --> 22
  bar [13, 10, 6]
  bar [19, 11, 11]
```

*(First bar: total redacted `PointScan` findings — Proof A: `13`, Proof C: `10`, Mock: `6`. Second bar: total `PointDiff` changes — Proof A: `19`, Proof C: `11`, Mock: `11`. All three recorded **`0` raw canary leaks**.)*

### Live KVM Boot Time vs Total Wall Time (Run `53161919379`)

```mermaid
xychart-beta
  title "Live Virtax KVM Timing (ms) — Boot vs Total Wall"
  x-axis ["Proof A Base Boot", "Proof A Tgt Boot", "Proof A Wall", "Proof C Base Boot", "Proof C Tgt Boot", "Proof C Wall"]
  y-axis "Milliseconds" 0 --> 3800
  bar [193, 201, 3458, 941, 946, 3509]
```

*(Proof A clones the Alpine Point directly in ~`197 ms` boot; Proof C boots a clean trusted inspector VM with a secondary attached disk in ~`944 ms` boot — both complete full inspect + diff + cleanup in **~3.5 seconds**.)*

### Verified Test Suite Breakdown (`265` Passing Tests, `17` Suites)

```mermaid
xychart-beta
  title "Automated Test Distribution (265 Total, 0 Failures)"
  x-axis ["checks", "agent", "redact", "lifecycle", "collector", "cli", "scan", "explain", "mcp", "diff", "report", "fuzz*", "runner"]
  y-axis "Test Cases" 0 --> 200
  bar [188, 15, 11, 10, 7, 6, 6, 5, 5, 4, 4, 2, 2]
```

*(`*fuzz.test.ts` contains `2` test cases that execute **`1,000` deterministic randomized fuzz inputs**: `600` redaction cases + `400` hostile parser cases. Total execution time locally: **`6.18s`**.)*

### Source Code Distribution (`7,465` Non-Blank Lines / `7,979` Total Across `21` Files)

```mermaid
xychart-beta
  title "PointSafe Source Lines by Subsystem (Non-Blank TS Lines)"
  x-axis ["agent", "report", "explain", "collector", "mcp", "cli", "scan", "virtax", "diff", "config"]
  y-axis "Lines" 0 --> 1200
  bar [1118, 1108, 1090, 977, 836, 676, 649, 549, 401, 61]
```

---

## Live Virtax KVM Triple Proof (`53161919379`)

[`Virtax Live KVM Proof`](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml) installs a real single-node Virtax cluster (`ctl-0`, `ingress-0`, `worker-0`) on a GitHub Actions `ubuntu-26.04` KVM runner and runs **three live proofs** against clean and mutated Alpine 3.21 Points with `0` raw canary leaks across all 10 generated report files + logs.

Latest green receipt — run [`53161919379`](https://github.com/Pranav1632/pointsafe/actions/runs/53161919379) (`2ea70dc`, **`2m3s`**, paired with [`CI #53161919512`](https://github.com/Pranav1632/pointsafe/actions/runs/53161919512): **`265 / 265` pass**, **`17` suites**, **`15s`**). See [`docs/RESULTS.md`](docs/RESULTS.md) for **every exact finding table, host KVM probe, node list, and cross-scan SQLite agent transcript**.

| Proof | Measured live KVM result |
| --- | --- |
| **Proof A — Live-clone inspect** (`--include-proc-mem`) | **`3458 ms`** wall (`193 ms` / `201 ms` boot), **`80` candidates**, **`13` findings** (`5` crit, `4` high, `4` med — incl. `id_rsa_v2`, `spring.datasource.password`, `acme_live_...`, `proc-environ`, and RAM-only `awk` `proc-mem`), **`19` drift changes** (incl. `/etc/ps-mode.conf` `644 → 666`, `tcp6 :::9099`, SUID, cron), `disksRemoved=1 disksLeft=0`, `0` leaks |
| **Proof B — Cross-clone packet isolation** | **`PASS`**: `target (10.64.0.3) -> baseline (10.64.0.2:18081)` **blocked** at real KVM packet layer (`exit=1`) while loopback self-check inside `baseline` passed |
| **Proof C — Trusted `--offline-disk` inspector VM** | **`3509 ms`** wall (`941 ms` / `946 ms` boot), **`20` candidates**, **`10` disk findings** (`5` crit, `1` high, `4` med), **`0` live `/proc` hits** (untrusted Point never booted), **`11` drift changes — incl. `/etc/hosts` `644 → 666`** *(reset by guest boot in Proof A!)*, `disksRemoved=2 disksLeft=0`, `0` leaks |
| **Cluster hygiene (all 3 proofs)** | `machines 0 -> 0`, `disks 2 -> 2`, `airgapNets 0 -> 0` — `No machines.`, `No disks.`, `No networks.` |
| **1,000-case property & fuzz suite** | `600` redaction cases (caught & fixed a real single-quote DB URI leak in `3fb08d2`) + `400` hostile parser cases (`0` leaks, `0` crashes) |
| **Cross-scan SQLite agent (`live` vs `offline`)** | `0` new, `10` recurring, `2` live-only fingerprints isolated (`84f7c695c4db4f86` RAM-only + `aa3ca580a95eab29` `proc-environ`) |

---

## Quick Start

**Requirements:** Node.js `>= 22.13` (for unflagged built-in `node:sqlite`; Node `22.5–22.12` requires `--experimental-sqlite`).

```bash
npm install
npm run check       # tsc -p tsconfig.check.json
npm run build       # tsc -> dist/
npm test            # node --import tsx --test tests/*.test.ts (265 tests)
npm run demo:mock   # wire-level virtax/testing fake -> reports/mock-report.*
```

### Run against a live Virtax cluster

```bash
export VIRTAX_API=https://api.example.com
export VIRTAX_API_KEY=...

# 1. Scan a Point including bounded live /proc/*/mem heap/RAM regions
node dist/cli.js scan <point-id> --include-proc-mem --fail-on high

# 2. Diff two Points (each clone runs on its own isolated private network)
node dist/cli.js diff <baseline-point> <target-point> --fail-on-new-port --fail-on-new-suid

# 3. Combined inspect emitting self-contained HTML (or SARIF / JSON / MD / text)
node dist/cli.js inspect <target-point> --baseline <baseline-point> \
  --include-proc-mem --format html --out reports/pointsafe.html --fail-on high

# 4. Trusted --offline-disk mode (never boots untrusted Point; run `sync` before live capture)
node dist/cli.js inspect <target-point> --baseline <baseline-point> \
  --offline-disk --inspector-image docker.io/library/alpine:3.21 \
  --format json --out reports/offline.json

# 5. Deterministic offline remediation triage (zero LLM)
node dist/cli.js explain reports/offline.json --format markdown

# 6. Persistent SQLite contextual agent workflow
node dist/cli.js agent ingest reports/offline.json --db .pointsafe/agent.db
node dist/cli.js agent ask "summarize the report" --session incident-1 --db .pointsafe/agent.db
node dist/cli.js agent ask "which secrets were in RAM?" --session incident-1 --db .pointsafe/agent.db
node dist/cli.js agent ask "mark PSF-001 as rotating note: SEC-101" --session incident-1 --db .pointsafe/agent.db
node dist/cli.js agent ask "how do I fix it?" --session incident-1 --db .pointsafe/agent.db
node dist/cli.js agent history --session incident-1 --db .pointsafe/agent.db
```

---

## All CLI Commands (No Results)

For exact captured outputs and exit codes for every command below, see [`docs/CLI_RESULTS.md`](docs/CLI_RESULTS.md).

```bash
# Build, typecheck, test, and mock demo
npm install
npm run check
npm run build
npm test
npm run demo:mock

# Help
node dist/cli.js --help

# Scan a single Virtax Point
node dist/cli.js scan <point-id>
node dist/cli.js scan <point-id> --include-proc-mem --fail-on high
node dist/cli.js scan <point-id> --offline-disk --inspector-image docker.io/library/alpine:3.21
node dist/cli.js scan <point-id> --format json --out reports/scan.json

# Diff two Virtax Points (separate isolated network per clone)
node dist/cli.js diff <baseline-point> <target-point>
node dist/cli.js diff <baseline-point> <target-point> --fail-on-new-port --fail-on-new-suid
node dist/cli.js diff <baseline-point> <target-point> --offline-disk --format markdown --out reports/diff.md

# Combined inspect (PointScan + PointDiff + Policy Gate)
node dist/cli.js inspect <target-point> --baseline <baseline-point>
node dist/cli.js inspect <target-point> --baseline <baseline-point> --include-proc-mem --fail-on high --fail-on-new-port --fail-on-new-suid
node dist/cli.js inspect <target-point> --baseline <baseline-point> --include-proc-mem --format html --out reports/live-report.html
node dist/cli.js inspect <target-point> --baseline <baseline-point> --include-proc-mem --format sarif --out reports/live-report.sarif
node dist/cli.js inspect <target-point> --baseline <baseline-point> --offline-disk --inspector-image docker.io/library/alpine:3.21 --format json --out reports/offline-report.json
node dist/cli.js inspect <target-point> --baseline <baseline-point> --network custom-airgap --keep

# Post-scan triage explain (offline default or optional LLM)
node dist/cli.js explain <report.json> --format text
node dist/cli.js explain <report.json> --format markdown --out reports/explain.md
node dist/cli.js explain <report.json> --format json --out reports/explain.json
node dist/cli.js explain <report.json> --llm --provider auto
node dist/cli.js explain <report.json> --llm --provider openai --model gpt-4o-mini
node dist/cli.js explain <report.json> --llm --provider anthropic --model claude-3-5-sonnet-latest
node dist/cli.js explain <report.json> --llm --provider ollama --model llama3.2:3b

# Persistent SQLite contextual report agent
node dist/cli.js agent ingest <report.json> --db .pointsafe/agent.db
node dist/cli.js agent ingest <report.json> --db .pointsafe/agent.db --format json
node dist/cli.js agent ask "summarize the report" --report <report.json|id> --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "which secrets were in RAM?" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "show drift" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "check airgap isolation and cleanup" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "compare with previous scan history" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "explain PSF-013" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "mark PSF-013 as rotating note: SEC-101" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "how do I fix it?" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "what should I remediate first?" --session <id> --db .pointsafe/agent.db
node dist/cli.js agent ask "summarize risks" --session <id> --db .pointsafe/agent.db --format json
node dist/cli.js agent ask "explain PSF-013" --session <id> --db .pointsafe/agent.db --llm --provider ollama --model llama3.2:3b
node dist/cli.js agent ask "explain PSF-013" --session <id> --db .pointsafe/agent.db --llm --provider boxd-codex --boxd-machine <machine>
node dist/cli.js agent ask "explain PSF-013" --session <id> --db .pointsafe/agent.db --llm --provider boxd-codex --boxd-machine <machine> --boxd-session <session-id> --boxd-harness codex
node dist/cli.js agent ask "explain PSF-013" --session <id> --db .pointsafe/agent.db --llm --provider openai
node dist/cli.js agent ask "explain PSF-013" --session <id> --db .pointsafe/agent.db --llm --provider anthropic
node dist/cli.js agent status <fingerprint> <open|rotating|accepted|resolved> --note "<text>" --db .pointsafe/agent.db
node dist/cli.js agent history --db .pointsafe/agent.db
node dist/cli.js agent history --db .pointsafe/agent.db --format json
node dist/cli.js agent history --session <id> --db .pointsafe/agent.db --format json

# Zero-dependency MCP stdio server (8 tools)
node dist/cli.js mcp
node dist/cli.js mcp --root <dir> --db .pointsafe/agent.db --disable-llm

# Virtax cluster cleanup verification
vx machine list
vx disk list
vx network list
```

### Flag Reference & Exit Codes

| Flag | Applies to | Description |
| --- | --- | --- |
| `--format <fmt>` | all | `text` (default), `json`, `markdown`, `html`, or `sarif` (`explain`: `text`/`markdown`/`json`; `agent`: `text`/`json`) |
| `--out <path>` | `scan`, `diff`, `inspect`, `explain` | Write output to file (parent dirs created automatically) |
| `--fail-on <sev>` | `scan`, `inspect` | Policy fail threshold: `low`, `medium`, `high`, or `critical` |
| `--fail-on-new-port` | `diff`, `inspect` | Fail policy if any new listening TCP/UDP port appears |
| `--fail-on-new-suid` | `diff`, `inspect` | Fail policy if any new SUID/SGID binary appears |
| `--include-proc-mem` | `scan`, `inspect` | Scan bounded live `/proc/*/mem` heap, stack, and anonymous regions |
| `--offline-disk` | `scan`, `diff`, `inspect` | Mount copied `boot` disk `ro,nosuid,nodev,noexec` inside a clean inspector VM |
| `--inspector-image <ref>` | with `--offline-disk` | Clean OCI image (default: `docker.io/library/alpine:3.21`) |
| `--network <prefix>` | `scan`, `diff`, `inspect` | Per-clone isolation network prefix (default: `pointsafe-airgap`) |
| `--keep` | `scan`, `diff`, `inspect` | Retain ephemeral clone VM for manual forensics |
| `--llm` | `explain`, `agent ask` | Opt in to sending **redacted** JSON context to an LLM |
| `--provider <name>` | `explain`, `agent ask` | `auto` (default), `openai`, `anthropic`, keyless localhost `ollama`, or opt-in `boxd-codex` (`agent ask` only) |
| `--boxd-machine <name>` | `agent ask` | Boxd machine name/ID for `--provider boxd-codex` (or set `BOXD_MACHINE`) |
| `--boxd-session <id>` | `agent ask` | Optional open Boxd agent session ID |
| `--boxd-harness <name>` | `agent ask` | Boxd harness: `codex` (default), `claude-code`, or `antigravity` |
| `--model <name>` | `explain`, `agent ask` | Override default model (`gpt-4o-mini`, `claude-3-5-sonnet-latest` / `claude-sonnet-4-20250514`, `llama3.2`) |
| `--base-url <url>` | `explain`, `agent ask` | HTTPS endpoint (or HTTP on `127.0.0.1` / `localhost` / `::1`); embedded credentials rejected |
| `--db <path>` | `agent`, `mcp` | SQLite database path (default: `.pointsafe/agent.db`) |
| `--report <path\|id>` | `agent ask` | Report JSON path or stored report/point ID |
| `--session <id>` | `agent ask`, `agent history` | Persistent conversation session ID |
| `--note <text>` | `agent status` | Optional operator note (e.g., ticket ID) |
| `--root <dir>` | `mcp` | Restrict all report reads/writes to `<dir>` (symlink-checked) |
| `--disable-llm` | `mcp` | Hard-block `llm: true` on explain and agent MCP tools |

**Environment variables:** `VIRTAX_API`, `VIRTAX_API_KEY` (required for live Virtax commands); optional `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OLLAMA_API_KEY`.

**Exit codes:** `0` policy passed / success · `1` policy failure or runtime error · `2` missing command · `130` interrupted (`SIGINT`/`SIGTERM`, after cleanup attempt).

---

## Deterministic Detection Engine & Redaction Pipeline

**Core scanning, redaction, diffing, and CI gating are 100% deterministic** — zero API key, zero internet, zero token cost.

### 1. Known-Prefix Secret Rules (`12` rules in `src/scan/rules.ts`)

| Rule ID | Severity | Pattern / Scope |
| --- | --- | --- |
| `private-key-pem` | `critical` | RSA, EC, DSA, OPENSSH, ENCRYPTED, and PGP `PRIVATE KEY` blocks (complete & unterminated) |
| `github-pat` | `critical` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, and `github_pat_` tokens (no leading word boundary) |
| `anthropic-api-key` | `critical` | `sk-ant-...` API keys |
| `stripe-secret-key` | `critical` | `sk_live_...` and `rk_live_...` keys |
| `boxd-api-key` | `critical` | `bxd_`, `vtx_`, and `vxk_` platform tokens |
| `aws-access-key-id` | `high` | `AKIA`, `ASIA`, `AROA`, and `AIDA` IAM key IDs (`AKIAIOSFODNN7EXAMPLE` excluded as placeholder) |
| `openai-api-key` | `high` | `sk-` (`proj-`, `live-`, `test-`) excluding `sk-ant-` |
| `google-api-key` | `high` | `AIza...` Google Cloud / Firebase keys |
| `slack-token` | `high` | `xox[baprs]-...` Slack tokens |
| `postgres-uri-password` | `high` | `postgres(ql)://`, `mysql://`, `mongodb(+srv)://`, `redis://` credentialed URIs (incl. `'` inside passwords) |
| `jwt-token` | `medium` | Signed `eyJ... . eyJ... . ...` tokens (entropy-gated) |
| `env-secret-assignment` | `medium` → `high`* | Shared `SENSITIVE_KEY_ALT` (`30` terms), bare/dotted/YAML/JSON keys, quoted phrases, unquoted min 8 chars (`*`escalates to `high` in `proc-environ` / `proc-mem`) |

### 2. Sensitive Artifact Patterns (`3` patterns)

| Artifact ID | Severity | Matches |
| --- | --- | --- |
| `ssh-private-key-file` | `critical` | `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa` plus renamed variants (`id_rsa_v2`, `id_ed25519_prod`), excluding `.pub` |
| `dotenv-file` | `medium` | `.env` and `.env.*` (excluding `.example` and `.sample`) |
| `shell-history-file` | `low` | `.bash_history`, `.zsh_history`, `.ash_history` |

### 3. Shared Keyword List (`SENSITIVE_KEY_ALT`) & Unknown-Key Scorer

One regex powers both **detection** and **free-form redaction**: `secret`, `token`, `password`, `passwd`, `passphrase`, `credential`, `creds`, `pwd`, `api_key`, `api-key`, `apikey`, `access_key`, `private_key`, `auth_key`, `auth_token`, `refresh_token`, `access_token`, `session_token`, `session_key`, `signing_key`, `encryption_key`, `master_key`, `client_secret`, `client_key`, `service_key`, `webhook_secret`, `hmac_key`, `jwt_secret`, `db_pass`, `connection_string`.

For unknown vendor prefixes or opaque tokens (e.g., `acme_live_...`, `corp-tok-...`), **`isLikelyGenericSecret` (`unknown-key-token`)** combines length (`20–512`), mixed char classes or `prefix_payload` structure, Shannon entropy (`>= 3.5–3.7`), unique-char ratio (`>= 0.4`), and an explicit false-positive deny-list (UUIDs, pure hex hashes, URLs, file paths, semver, ISO timestamps, public keys, and placeholders).

### 4. Defense-in-Depth Redaction (`src/scan/redact.ts`)

1. Complete and unterminated multi-line PEM blocks → `-----BEGIN **** PRIVATE KEY-----`
2. Every `SECRET_RULES` match replaced using RegExp match indices (`d` flag) — immune to `$&`/`$1` replacement injection
3. Sensitive assignments via `SENSITIVE_KEY_NAME_RE` (rewinds past non-sensitive keys so `mode=prod\nDB_PASSWORD=...` cannot hide later secrets)
4. Credentialed URIs, CLI flags (`--password`, `--token`, `--api-key`, `--secret`, ...), explicit `Authorization`/`Proxy-Authorization` headers, and token-shaped bare `Bearer`/`Basic`/`Token` values (leaving normal prose intact)
5. Control chars, ANSI escapes, and Unicode bidi/zero-width spoofing chars stripped via `stripControlChars`
6. Deterministic 16-hex SHA-256 fingerprints (`fingerprintSecret`) and cross-rule `proc-mem` dedup keyed by `procPid | fingerprint`

---

## PointDiff State-Drift Matrix

| Signal | What `diffPoints()` compares | Risky drift trigger |
| --- | --- | --- |
| **Files & modes** | Added, removed, modified (SHA-256, size, octal mode, redacted LCS unified diff capped at 200 lines / 4M-cell fallback). `/etc/hosts` & `/etc/hostname` ignore content churn only when normalized text **and** `mode` match | Mode drift visible in text/JSON/HTML/MD |
| **Packages** | `dpkg`, `apk`, and `rpm` added / removed / upgraded | Tracked in summary |
| **Processes** | Added / removed keyed by `name + cmdline` | Tracked in summary |
| **Listening ports** | Added / removed across `tcp`, `tcp6`, `udp`, `udp6` (decoded from `/proc/net/*`) | `hasRiskyDrift` + `--fail-on-new-port` |
| **SUID / SGID** | Added / removed setuid/setgid executables (cap 200) | `hasRiskyDrift` + `--fail-on-new-suid` |
| **Cron** | Added / removed `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*` | `hasRiskyDrift` |
| **SSH `authorized_keys`** | Entry count delta across user/root SSH directories | `hasRiskyDrift` when `delta > 0` |
| **Env keys** | Added / removed environment variable names (values never emitted raw) | Tracked in summary |

*(Note: `textPreview` is deliberately stripped from `PointDiffResult` and never written into any report or SQLite row.)*

---

## Persistent SQLite Report Agent

PointSafe includes a production-style persistent, contextual report agent (`src/agent/store.ts` + `src/agent/assistant.ts`) backed by **Node's built-in `node:sqlite`** (`DatabaseSync`):

- **Durability & safety:** WAL mode on disk, `foreign_keys = ON`, `busy_timeout = 5000`, `schema_meta` v1, strictly parameterized prepared statements (zero SQL string interpolation), `ESCAPE '\'` for `LIKE` wildcards, and full `validateAndSanitizeReport` + string-leaf re-sanitization before insert.
- **Idempotent ingestion:** Deduplicates identical reports by SHA-256 (`rpt_<12hex>`).
- **Cross-scan memory:** Automatically computes `new`, `recurring`, and `resolved` credential fingerprints relative to the previous stored report and tracks every occurrence of a fingerprint across scans.
- **Persistent triage workflow:** Operator statuses (`open`, `rotating`, `accepted`, `resolved`) and notes survive across CLI runs, MCP calls, and subsequent scans of the same fingerprint.
- **Contextual intents (offline default):**
  - `summary` · `memory` (live `/proc` & heap RAM hits) · `drift` (ports/SUID/cron/modes) · `airgap` (isolation & cleanup) · `history` (cross-scan delta) · `finding` (by `PSF-###`, hex fingerprint, or keyword) · `triage-update` (`mark PSF-009 as rotating note: SEC-42`) · `remediation` (`P0`–`P3` with saved statuses) · `follow-up` (resolves `"it"`, `"that"`, `"them"` from persisted session citations).
- **Optional LLM mode:** `--llm` supports `openai`, `anthropic`, **keyless localhost `ollama`** (`http://127.0.0.1:11434/v1`), and **opt-in `boxd-codex`** (runs `boxd agent run` with `shell: false`, stdin-only redacted context, `--max-steps 1`, strict read-only `--instructions`, no API key needed — verified live on `weak-frost` in `14s`). Sends only redacted report JSON/context, recent turns, and the deterministic offline draft; scrubs echoed secrets/keys.
- **False-resolution safeguard:** Comparing a live-clone report against a newer `--offline-disk` report flags skipped `proc-environ`/`proc-cmdline`/`proc-mem` fingerprints as **not inspected (`NOT confirmed resolved`)** instead of claiming they were fixed.

---

## Optional `explain` Triage Engine

`pointsafe explain <report.json>` produces prioritized **`P0`–`P3` remediations** grouped by unique SHA-256 fingerprint (`exposureGroups`), separating disk, `proc-environ`, `proc-cmdline`, `proc-mem`, and artifact exposure alongside air-gap and cleanup checks.

- Runs **100% offline** by default (`text`, `markdown`, or `json`).
- `--llm` opts in to sending only allowlisted redacted JSON (`buildRedactedLlmPayload`) to OpenAI, Anthropic, or keyless local Ollama.
- Re-validates crafted inputs, blocks insecure non-loopback HTTP `--base-url` values, rejects URLs with embedded credentials, and scrubs API keys from HTTP error bodies and responses.

---

## MCP Server (8 Tools)

`pointsafe mcp [--root <dir>] [--db <path>] [--disable-llm]` runs a **zero-dependency newline-delimited JSON-RPC 2.0 stdio server** (`2025-03-26` & `2024-11-05`) compatible with Codex, Claude Code, and Antigravity:

| MCP Tool | Read-Only | Purpose |
| --- | :---: | --- |
| `pointsafe_explain_report` | Yes | Prioritized `P0`–`P3` triage from a redacted report (offline or opt-in LLM / Ollama) |
| `pointsafe_list_findings` | Yes | Filter & paginate findings by severity, source, or substring query |
| `pointsafe_scan_point` | No | Boot isolated air-gapped clone, scan disk + `/proc` (+ optional RAM), clean up |
| `pointsafe_diff_points` | No | Diff two Virtax Points on distinct isolated networks, clean up |
| `pointsafe_inspect_point` | No | Combined scan + diff + optional explain + write report (`html`/`sarif`/`json`/`md`/`text`) |
| `pointsafe_agent_ask` | No | Ask the persistent SQLite agent with multi-turn session memory & cross-scan context (supports `boxd-codex`, blocked by `--disable-llm`) |
| `pointsafe_agent_history` | Yes | Inspect stored reports, sessions, messages, triage statuses, and fingerprint history |
| `pointsafe_agent_mark_finding` | No | Persist `open` / `rotating` / `accepted` / `resolved` + note for a SHA-256 fingerprint |

**Security guards:** `--root <dir>` enforces symlink-resolved containment on both reads (`resolveReportPath`) and writes (`resolveOutputPath`), including relative paths; `--disable-llm` blocks `llm: true` across both explain and agent tools; unknown tool parameters are rejected cleanly.

---

## Configuration Defaults & Hard Bounds

From [`src/config.ts`](src/config.ts):

| Setting | Default | Purpose |
| --- | --- | --- |
| `scanPaths` | `/etc`, `/app`, `/opt`, `/usr/local`, `/root`, `/home` | Filesystem roots scanned (with `-xdev`) |
| `maxFileBytes` | `128 KiB` | Max bytes read per text file for secret scanning |
| `maxFiles` | `2,500` | Max prioritized files hashed/emitted per clone |
| `maxTotalCandidateBytes` | `4 MiB` | Total raw file candidate content cap per clone |
| `maxProcMemRegionBytes` | `256 KiB` | Max raw bytes read per `/proc/PID/mem` region |
| `maxTotalProcMemBytes` | `8 MiB` | Total raw `/proc/PID/mem` bytes read per clone |
| `execTimeoutSeconds` | `60s` | Per-clone collector execution timeout |
| `ignoreGlobs` | `/proc/*`, `/sys/*`, `/dev/*`, `*/node_modules/*`, `*/.git/objects/*`, `/var/cache/*`, `/tmp/*` | Pruned before priority sorting |
| `inspectorImage` | `docker.io/library/alpine:3.21` | Trusted clean OCI image for `--offline-disk` |
| `inspectNetworkName` | `pointsafe-airgap` | Base prefix for per-clone private networks |

Priority ordering always tags `.env*`, SSH keys (incl. `id_dsa`), `.aws`, `.kube`, `.docker`, `/app`, `/opt`, `/root`, and `/home` (`0|`) before generic `/etc` or `/usr/local` files (`1|`) and sorts before applying caps.

---

## Report Formats & Zero-Leak Guarantees

| Format | Key Features |
| --- | --- |
| **`text`** | Concise terminal output with severity counts, preview/fingerprint pairs, explicit `mode 644->666` drift, and air-gap/cleanup summary |
| **`json`** | Structured schema v1.0 report (`validateAndSanitizeReport`-safe, leaf-level sanitization, no `textPreview`) |
| **`markdown`** | Escaped GFM tables, dynamic-length backtick fences (immune to triple-backtick breakouts), redacted unified diffs |
| **`html`** | **Zero-CDN**, self-contained interactive viewer (tabs, search, severity filter, keyboard navigation, strict HTML escaping) |
| **`sarif`** | SARIF 2.1.0 for GitHub Code Scanning (percent-encoded file URIs, `logicalLocations` for `/proc` hits, `pointsafeSha256/v1` partial fingerprints) |

---

## Repository Layout & Hosted Viewer

```text
pointsafe/
├── src/
│   ├── cli.ts                  # CLI parser, exit codes, runPointSafe orchestrator
│   ├── config.ts               # Defaults, bounds, severity ranking
│   ├── virtax/
│   │   ├── network.ts          # Per-clone air-gap network creation & safe deletion
│   │   └── runner.ts           # Live-clone & --offline-disk lifecycle, 2-pass cleanup
│   ├── collector/
│   │   ├── script.ts           # POSIX sh collector (live + offline-disk modes)
│   │   ├── collect.ts          # Host-side b64:/hex: wire parser & /proc/net decoder
│   │   └── types.ts            # CollectedState types
│   ├── scan/
│   │   ├── rules.ts            # 12 secret rules, 3 artifact patterns, SENSITIVE_KEY_ALT
│   │   ├── redact.ts           # Defense-in-depth masking, entropy, unknown-key scorer
│   │   └── engine.ts           # PointScan engine, priority order, cross-rule dedup
│   ├── diff/engine.ts          # PointDiff engine & bounded LCS unified diff
│   ├── report/                 # model.ts, text.ts, json.ts, markdown.ts, html.ts, sarif.ts
│   ├── explain/engine.ts       # Offline P0-P3 triage + opt-in OpenAI/Anthropic/Ollama
│   ├── agent/
│   │   ├── store.ts            # SQLite WAL persistence (node:sqlite, 6 tables)
│   │   └── assistant.ts        # Multi-turn contextual report agent
│   └── mcp/server.ts           # Zero-dependency stdio JSON-RPC 2.0 MCP server (8 tools)
├── tests/                      # 13 test files, 17 suites, 265 tests (incl. 1,000 fuzz cases)
├── fixtures/                   # Mock demo & live Virtax KVM triple-proof runner
├── docs/
│   ├── CLI_RESULTS.md          # Every CLI/MCP/agent command with verbatim captured results
│   ├── RESULTS.md              # Real KVM 53161919379 dossier, finding tables & agent transcript
│   └── screenshots/            # 2x Retina viewer-hub & live-report screenshots
├── serve-reports.mjs           # Hardened Boxd report server (CSP, XFO DENY, /api/status)
├── selftest.sh                 # 15-min systemd health/API/traversal/test check
├── ARCHITECTURE.md             # 9 detailed architecture diagrams + trust boundary table
└── .github/workflows/          # ci.yml + virtax-live.yml (real KVM triple proof)
```

- **Hosted viewer (`serve-reports.mjs`):** Serves read-only redacted reports with strict CSP, `X-Frame-Options: DENY`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`, `GET`/`HEAD` only (`405` on others), traversal protection (`404`), and live `/api/status` telemetry.
- **Periodic selftest (`selftest.sh`):** Triggered every 15 minutes via `pointsafe-selftest.timer` to verify `/health`, `/api/status` (`leakedTotal === 0`), traversal `404`, and `npm test` (currently showing `57/57` on `weak-frost` at deployed commit `8125d8a`; updates once synced).

---

## Verification, Static Audits & Fuzz Testing

Latest local verification on Node.js `v22.13.1`:

- `tsc -p tsconfig.check.json --pretty false` — **PASS**
- `tsc --pretty false` — **PASS**
- `node --import tsx --test --test-reporter=spec --test-timeout=30000 tests/*.test.ts` — **`265 / 265` PASS** across **`17` suites** (`0` fail, `0` skipped, **`6.18s`**)
  - **`tests/checks.test.ts` (`188` tests):** `30` sensitive keywords, `31` known rule samples, `10` SSH artifact checks, `17` unknown-key scorer checks, `16` placeholder cases, `10` `maskSecret` lengths, `9` LLM URL checks, `6` `/proc/net` decodes, `7` `meetsSeverity` checks, `6` XSS/injection vectors × `5` renderers (`30` checks), mode-delta text output, core invariants, `42` static security/credential audits across all `21` `src/*.ts` files (no `eval`, `new Function`, `innerHTML`, or hardcoded `ghp_`/`bxd_`/`AKIA` keys; only the documented AWS dummy literal `AKIAIOSFODNN7EXAMPLE` is allowlisted), SQLite parameterization check, and `sanitizeInline` control/bidi check.
  - **`tests/fuzz.test.ts` (`2` tests, `1,000` randomized cases):** `600` redaction fuzz inputs + `400` hostile parser inputs (`0` leaks, `0` crashes).
  - **`tests/agent.test.ts` (`15` tests):** WAL persistence across close/reopen, secret scrubbing & `textPreview` stripping, SQLi resistance, `LIKE` wildcard escaping, cross-scan fingerprint history, blank session ID fallback, session report switching, pronoun follow-ups, keyless Ollama mock, API key echo scrubbing, and relative `report_path` containment.
  - **`tests/mcp.test.ts` (`5` tests):** All `8` tools, `--root` traversal denial, `--disable-llm` enforcement, spawned `dist/cli.js mcp` stdio JSON-RPC, and multi-call SQLite agent persistence.
- **Mock demo (`npm run demo:mock`):** PASS — `6` findings, `11` drift changes, `0` leaks.
- **Live CLI agent smoke test** against real KVM reports `live-53161919379` (Proof A vs Proof C cross-scan diff: `0` new, `10` recurring, `2` live-only fingerprints; `drift`; `RAM` → `PSF-013`) and `live-53151340846` (`ingest` → `summarize` → `RAM` → `mark rotating` → `how do I fix it?` → `history`; `0` raw leaks). Full tables and transcripts are in [`docs/RESULTS.md`](docs/RESULTS.md).

---

## Trust Model and Limitations

Read these honestly before relying on a passing scan:

- **Two complementary trust models:**
  - **Live-clone mode (default):** Runs the collector *inside* the cloned VM using that guest's `sh`, `find`, `awk`, and `/proc`, so a compromised image could tamper with results. Its strength is seeing live `/proc/*/environ`, `/proc/*/cmdline`, `/proc/*/mem` heap/RAM secrets, and unflushed page-cache writes.
  - **Trusted `--offline-disk` inspector mode:** Eliminates untrusted guest code execution by mounting the copied Point disk (`ro,nosuid,nodev,noexec`, symlink-safe) inside a separate clean Alpine inspector VM via `env -i`. Limitation: reads only committed on-disk ext4 state (call `sync` before capturing a live VM) and skips live `/proc` memory because the untrusted Point is never booted.
- **Air-gap isolation and probe limits:** Baseline and target clones never share a network — each gets its own private Virtax network, PointSafe reads back `egress === false` from `OciMachine.devices`, and live KVM Proof B confirmed `target` cannot connect to `baseline:18081`. The in-guest DNS/outbound probe remains best-effort telemetry, not a cryptographic proof.
- **Source Points are immutable:** PointSafe only calls `disk.copy` and `machine.create(from: point)`; source Points and frozen disks are never modified.
- **Bounded collection:** Priority ordering scans high-value paths first, but reads remain capped (`2,500` files, `128 KiB`/file, `4 MiB` total; `256 KiB`/region and `8 MiB` total for `--include-proc-mem`). Files with a NUL byte in the first 512 bytes are skipped as binary. Paths containing literal newlines are split by `find -print`.
- **OCI Points only & best-effort cleanup:** Non-OCI Points are rejected. Cleanup handles `disks-not-said`, partial `Disk.Remove` failures, `calledOff`/`overtaken`, aborts, and label-based sweeps; if the control plane is unreachable, leftover IDs are reported in `cleanup.*`.
- **Node.js `node:sqlite` status:** Built-in and unflagged on Node `v22.13+` / `v24` (prints `ExperimentalWarning: SQLite` on Node 22). Older Node `22.5–22.12` builds require `--experimental-sqlite`.
- **Not a complete security guarantee:** PointSafe detects exposed secrets and state drift inside snapshots and live `/proc` state. It is not a CVE scanner, cannot prove absence of malware, and cannot detect every possible custom secret format.

---

## License

[Apache-2.0](LICENSE)
