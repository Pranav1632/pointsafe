# PointSafe — Complete CLI Runs & Captured Results

This file documents **every type of PointSafe CLI command** we run along with its **verbatim captured output and exit code**. For a clean copy-pasteable list of commands *without* results, see [`README.md`](../README.md#all-cli-commands-no-results).

- Local captures run against compiled `dist/cli.js` (`96133d9`, Node `v22.13.1`) and real downloaded Virtax KVM reports from run [`53161919379`](https://github.com/Pranav1632/pointsafe/actions/runs/53161919379) (`live-report.json` = Proof A, `offline-report.json` = Proof C).
- Live cluster receipts come from [`Virtax Live KVM Proof #53163628416`](https://github.com/Pranav1632/pointsafe/actions/runs/53163628416) (`96133d9`) and [`CI #53163628482`](https://github.com/Pranav1632/pointsafe/actions/runs/53163628482).
- `node:sqlite` emits `ExperimentalWarning: SQLite` on Node `22.13+`; stripped below for readability.

---

## 1. Build, Typecheck, Tests & Mock Demo

| Command | Exit | Result |
| --- | :---: | --- |
| `npm run check` (`tsc -p tsconfig.check.json --pretty false`) | `0` | Clean, zero type errors |
| `npm run build` (`tsc --pretty false`) | `0` | Emitted `dist/` cleanly |
| `npm test` (`node --import tsx --test tests/*.test.ts`) | `0` | **`274 / 274` pass**, **`18` suites**, **`0` fail**, **`7.77s`** (`CI #53163628482`: **`274 / 274` pass**) |
| `npm run demo:mock` (`node --import tsx fixtures/run-mock-demo.ts`) | `0` | `INSPECT [FAIL]`, `6` findings (`2` crit, `2` high, `2` med), `11` drift, `90 ms` wall, `0` leaks, wrote `reports/mock-report.{json,md,html,sarif}` |

---

## 2. Help, Exit Codes, Validation & Secret-in-Flag Scrubbing

### `node dist/cli.js --help` (exit `0`)

```text
PointSafe 0.1.0 — Security & live state inspection for Virtax Points

Usage:
  pointsafe diff <baseline-point> <target-point> [options]
  pointsafe scan <point-id> [options]
  pointsafe inspect <target-point> [--baseline <baseline-point>] [options]
  pointsafe explain <report.json> [--format text|markdown|json] [--llm] [options]
  pointsafe agent ingest <report.json> [--db <path>]
  pointsafe agent ask <question> [--report <report.json|id>] [--session <id>] [--db <path>] [--llm] [--format text|json]
  pointsafe agent history [--session <id>] [--db <path>] [--format text|json]
  pointsafe agent status <fingerprint> <open|rotating|accepted|resolved> [--note <text>] [--db <path>]
  pointsafe mcp [--root <dir>] [--db <path>] [--disable-llm]
```

### `node dist/cli.js` (no args, exit `2`)

Prints usage and exits `2`.

### `node dist/cli.js bogus` (exit `1`)

```text
pointsafe error: Unknown command "bogus". Expected diff, scan, inspect, explain, agent, or mcp.
```

### `node dist/cli.js explain live-report.json --provider gemini` (exit `1`)

```text
pointsafe error: Invalid --provider "gemini". Use auto, openai, anthropic, ollama, or boxd-codex.
```

### `node dist/cli.js scan pnt_x --format <raw-ghp-token>` (exit `1`)

```text
pointsafe error: Unsupported --format "ghp_****...A3bC". Use text, json, markdown, html, or sarif.
```

*(Raw token passed in a CLI flag is automatically redacted before printing to stderr.)*

---

## 3. Live Virtax KVM Commands (`scan` / `diff` / `inspect` / `--offline-disk`)

*(Local dev env has no `VIRTAX_API_KEY`; executed on a real single-node Virtax KVM cluster in [`Virtax Live KVM Proof #53163628416`](https://github.com/Pranav1632/pointsafe/actions/runs/53163628416) via `fixtures/build-demo-points.ts`.)*

```bash
# Live-clone inspect with bounded /proc/*/mem (Proof A)
node dist/cli.js inspect <target-point> --baseline <baseline-point> \
  --include-proc-mem --fail-on high --fail-on-new-port --fail-on-new-suid \
  --format html --out reports/live-report.html

# Trusted --offline-disk inspector VM (Proof C)
node dist/cli.js inspect <target-point> --baseline <baseline-point> \
  --offline-disk --inspector-image docker.io/library/alpine:3.21 \
  --fail-on high --format json --out reports/offline-report.json
```

**Verified output summary (`53163628416`):**

```text
Live-clone /etc/hosts mode drift visible: reset by guest boot (caught by offline-disk Proof C)
PROOF A (LIVE CLONE + NEW DETECTIONS): PASS
PROOF B (CROSS-CLONE ISOLATION): PASS (target=10.64.0.3 -> baseline=10.64.0.2:18081 blocked, exit=1)
PROOF C (OFFLINE TRUSTED INSPECTOR VM): PASS
offline-report.json warnings count: 1
Cleanup verification: machines 0 -> 0, disks 2 -> 2, airgapNets 0 -> 0
LIVE VIRTAX PROOF: PASS
```

**Cluster hygiene commands (`vx`):**

```text
vx machine list  -> No machines.
vx disk list     -> No disks.
vx network list  -> No networks.
```

*(Exact finding-by-finding tables and `3458 ms` / `3509 ms` timings from `53161919379` are in [`docs/RESULTS.md`](RESULTS.md).)*

---

## 4. `explain` Triage Commands

### `node dist/cli.js explain reports/live-53161919379/reports/live-report.json --format text` (exit `0`)

```text
PointSafe Explain — OFFLINE TRIAGE [FAIL]
Target Point : pnt_36f4496d4615ae4531c8
Baseline     : pnt_8c4199fc11c52211b179
Risk Level   : CRITICAL
Summary      : Point pnt_36f4496d4615ae4531c8 (inspect) finished FAIL at risk level CRITICAL. Found 13 finding(s) across 12 unique credential/artifact group(s) (5 critical, 4 high, 3 live runtime/RAM hit(s)). Detected 19 state drift change(s) (1 new listening port(s), 1 new SUID/SGID binary(ies), 1 new cron file(s)). All ephemeral clones and disks were cleaned up.

Exposure     : 13 finding(s), 12 unique group(s) (file=7, env=2, cmdline=0, mem=1, artifact=3)
Air-Gap      : egressBlocked=true dnsBlocked=2 dnsOpen=0
Cleanup      : allClean=true leakedMachines=0 leakedDisks=0

Prioritized Remediations (16):
  [P0] Rotate GitHub Token (1 hit, sha256=531e0f0b00056683)
      Why    : Credential preview ghp_****...A3bC is exposed in file.
      Where  : file:/app/.env:1
      Action : Revoke/rotate the credential at its issuer, remove it from the file before capture, and inject secrets only at runtime via a secret manager or domain-fenced proxy.
      Verify : Re-run PointSafe scan with --include-proc-mem and verify fingerprint 531e0f0b00056683 no longer appears.
```

### `node dist/cli.js explain reports/live-53161919379/reports/live-report.json --llm` (no API keys, exit `1`)

```text
pointsafe error: LLM mode (--llm) requires OPENAI_API_KEY, ANTHROPIC_API_KEY, or --provider ollama. Omit --llm for offline triage.
```

*(Also tested `--format markdown` and `--format json` with `--out`: both exit `0`, valid JSON / escaped Markdown, `exposureStats.totalFindings === 9` on `live-53151340846`.)*

---

## 5. Persistent SQLite Agent Commands (`agent`)

### `agent ingest` (idempotent SHA-256 deduplication, exit `0`)

```text
$ node dist/cli.js agent ingest reports/live-53161919379/reports/live-report.json --db cli-doc.db
Ingested rpt_f274c581e2e7: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=13 (c=5,h=4,m=4,l=0,mem=1) diff=19

$ node dist/cli.js agent ingest reports/live-53161919379/reports/live-report.json --db cli-doc.db
Already stored rpt_f274c581e2e7: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=13 (c=5,h=4,m=4,l=0,mem=1) diff=19

$ node dist/cli.js agent ingest reports/live-53161919379/reports/offline-report.json --db cli-doc.db
Ingested rpt_8ef77fd4eead: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=10 (c=5,h=1,m=4,l=0,mem=0) diff=11
```

### `agent ask "compare with previous scan history"` (live → offline-disk safeguard, exit `0`)

```text
Comparing `rpt_8ef77fd4eead` against previous report `rpt_f274c581e2e7`:
- **New fingerprints:** 0
- **Recurring fingerprints:** 10
- **Resolved fingerprints:** 0
- **Not inspected in `--offline-disk` mode (NOT confirmed resolved):** 2 (84f7c695c4db4f86, aa3ca580a95eab29)

[session=doc-s1 mode=offline intent=history turns=2]
```

### `agent ask "show drift"` (exit `0`)

```text
PointDiff drift summary (**11** total changes, risky=true):
- **Files:** +6 / -0 / ~3
- **Packages:** +0 / -0 / upgraded 0
- **Processes:** +0 / -0
- **Listening ports added:** none
- **SUID/SGID added:** /usr/local/bin/ps-rogue
- **Cron added:** /etc/cron.d/pointsafe-demo
- **Permission changes:** /etc/hosts (644->666), /etc/ps-mode.conf (644->666)
- **SSH authorized_keys delta:** 0

[session=doc-s1 mode=offline intent=drift turns=4]
```

### `agent ask "which secrets were in RAM?" --report live-report.json` (exit `0`)

```text
Found **3 live runtime finding(s)** (1 heap/RAM-only `proc-mem`) invisible to static disk-only scanners:
- **PSF-004** [HIGH] `env-secret-assignment` (proc-environ) at `proc:pid=13(sh)/environ:RUNTIME_API_KEY` — preview `Live****...8wT5`, sha256 `aa3ca580a95eab29`
- **PSF-005** [HIGH] `env-secret-assignment` (proc-environ) at `proc:pid=18(nc)/environ:RUNTIME_API_KEY` — preview `Live****...8wT5`, sha256 `aa3ca580a95eab29`
- **PSF-013** [HIGH] `env-secret-assignment` (proc-mem) at `proc:pid=15(awk)/mem:anon` — preview `Live****...8wT5`, sha256 `84f7c695c4db4f86`

Rotate these credentials at their issuer and restart owning processes without baking them into env/argv/memory before capturing a clean Point.

[session=doc-live mode=offline intent=memory turns=2]
```

### `agent ask "mark PSF-013 as rotating note: doc-sec-13"` (exit `0`)

```text
Updated persistent triage status for `PSF-013 (84f7c695c4db4f86)` to **rotating** (note: doc-sec-13). Future scans and explanations in this SQLite store will remember it.

[session=doc-live mode=offline intent=triage-update turns=4]
```

### `agent ask "how do I fix it?"` (cross-process pronoun resolution, exit `0`)

```text
Following up on **PSF-013** (`env-secret-assignment`, sha256 `84f7c695c4db4f86`):
- **PSF-013** [HIGH] `env-secret-assignment` (proc-mem) at `proc:pid=15(awk)/mem:anon` — preview `Live****...8wT5`, sha256 `84f7c695c4db4f86` [status=rotating: doc-sec-13]
- **Seen across reports:** 1 occurrence(s) in SQLite (rpt_f274c581e2e7)
- **Priority:** P0 — Rotate Sensitive Environment/Config Assignment (1 hit, sha256=84f7c695c4db4f86)
- **Action:** Revoke/rotate the credential at its issuer immediately, restart the owning process(es) without baking secrets into memory/env/argv before snapshot capture, and recapture the clean Point.
- **Verify:** Re-run PointSafe scan with --include-proc-mem and verify fingerprint 84f7c695c4db4f86 no longer appears.

[session=doc-live mode=offline intent=follow-up turns=6]
```

### `agent ask "what should I remediate first?"` (exit `0`)

Returns `Prioritized remediation plan for pnt_36f4496d4615ae4531c8 (16 items):` starting with `[P0]` GitHub Token, PEM Private Keys, and SSH Private Key Files.

### `agent status` & `agent history` (exit `0`)

```text
$ node dist/cli.js agent status 531e0f0b00056683 accepted --note doc-check --db cli-doc.db
Updated 531e0f0b00056683 -> accepted (doc-check)

$ node dist/cli.js agent history --db cli-doc.db
Stored reports (2):
  - rpt_8ef77fd4eead: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=10 (c=5,h=1,m=4,l=0,mem=0) diff=11
  - rpt_f274c581e2e7: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=13 (c=5,h=4,m=4,l=0,mem=1) diff=19
Sessions (2):
  - doc-live: Triage pnt_36f4496d4615ae4531c8 (updated 2027-01-01T16:12:03.758Z)
  - doc-s1: Triage pnt_36f4496d4615ae4531c8 (updated 2027-01-01T16:12:00.446Z)
Triage statuses (2):
  - 531e0f0b00056683: accepted (doc-check)
  - 84f7c695c4db4f86: rotating (doc-sec-13)
```

---

## 6. Optional Keyless LLM Providers (`ollama` & `boxd-codex`)

### `agent ask --llm --provider boxd-codex` without `--boxd-machine` (exit `1`)

```text
pointsafe error: Agent LLM mode (--provider boxd-codex) requires --boxd-machine <name> or BOXD_MACHINE.
```

### `agent ask --llm --provider boxd-codex --boxd-machine weak-frost --format json` (live, exit `0`, `14s`)

```json
{
  "sessionId": "boxd-live-1",
  "reportId": "rpt_f274c581e2e7",
  "intent": "finding",
  "mode": "llm",
  "provider": "boxd-codex",
  "model": "codex-default",
  "boxdSessionId": "8c27dd8a8fbb4425b4ada7d25ed44f5e",
  "answer": "- **PSF-013** found a secret-like value in anonymous memory used by `awk` (PID 15); the preview is redacted.\n- First fix: remove the secret from the process’s environment or arguments and pass it through a protected secret store or file with restricted permissions.",
  "turnCount": 2
}
```

### `agent ask --llm --provider ollama --model llama3.2:1b` (live local CPU, exit `0`, `6.6s`)

HTTP round-trip, SQLite persistence (`mode=llm`), and response scrubbing all succeeded (`6,624 ms`). Note that `llama3.2:1b` itself over-refused on the word "secret" — prefer `llama3.2:3b`+, `qwen2.5-coder:3b`, or `boxd-codex` for richer prose.

---

## 7. MCP Stdio Server (`pointsafe mcp`)

`node dist/cli.js mcp --root <dir> --db <path> --disable-llm` (exit `0`, newline-delimited JSON-RPC 2.0):

```text
id=1: {"name":"pointsafe-mcp-server","version":"0.1.0"}
tools/list: pointsafe_explain_report, pointsafe_list_findings, pointsafe_scan_point, pointsafe_diff_points, pointsafe_inspect_point, pointsafe_agent_ask, pointsafe_agent_history, pointsafe_agent_mark_finding
list_findings(proc-mem): [{"id":"PSF-013","source":"proc-mem","loc":"proc:pid=15(awk)/mem:anon","fp":"84f7c695c4db4f86"}]
id=4 (../outside.json): {"isError":true,"content":[{"type":"text","text":"Error: Report file not found: ../outside.json"}]}
id=5 (llm=true, boxd-codex): {"isError":true,"content":[{"type":"text","text":"Error: LLM mode is disabled on this MCP server (--disable-llm). Re-run with llm=false for offline agent answers."}]}
```
