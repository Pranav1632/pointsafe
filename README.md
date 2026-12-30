# PointSafe

[![CI](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml)
[![Virtax Live KVM Proof](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml)

**Security and live state-inspection toolkit for [Virtax](https://virtax.dev) VM snapshots (Points).**

PointSafe boots Virtax Points inside strictly air-gapped (`egress: false`) ephemeral clones, collects **both disk and live runtime state** (`/proc/*/environ`, `/proc/*/cmdline`, listening sockets, running processes, packages, configs, SUID/cron), diffs changes against an approved baseline (**PointDiff**), and scans for exposed secrets and sensitive artifacts (**PointScan**) — emitting redacted, CI-ready reports before a golden template is pinned or shared.

> **Scope note:** PointSafe performs a **Point inspection and secret-exposure assessment**. A passing scan does **not** guarantee that a VM is completely secure.

## Live KVM proof

The `Virtax Live KVM Proof` workflow installs a real single-node Virtax cluster on a GitHub Actions `ubuntu-26.04` KVM runner, captures clean and mutated Alpine Points, runs PointSafe air-gapped inspection, checks every report format for raw canary secrets, and verifies zero leftover VMs/disks. The badges above always show the latest `main` status for both workflows.

Recorded receipt from latest live KVM run [`52703188518`](https://github.com/Pranav1632/pointsafe/actions/runs/52703188518) (commit `58e47cc`, also `CI` run [`52703188663`](https://github.com/Pranav1632/pointsafe/actions/runs/52703188663) — both green; prior baseline run `52687209743` on `fcb48e6` completed in 2560 ms):

| Metric | Measured live result |
| --- | --- |
| Inspection wall time | 3045 ms |
| Clone boot | 219 ms baseline / 206 ms target |
| Collector run | 2625 ms baseline / 2691 ms target |
| Air gap | `egress: false`, `dnsBlocked=true`, `outboundBlocked=true` |
| PointScan findings | 8 total: 3 critical, 3 high, 2 medium |
| Live-only secret detection | `RUNTIME_API_KEY` found in `/proc/10(sh)/environ` and `/proc/12(nc)/environ` (missed by disk-only scanners) |
| PointDiff drift | 15 changes: +4 files, ~1 file, new `tcp6 :::9099` port, SUID `/usr/local/bin/ps-rogue`, new cron file, +5 env keys |
| Raw canary leaks | **0** across `text`, `json`, `markdown`, `html`, `sarif` (5 canary secrets checked) |
| Leftover resources | `vx machine list`: `No machines.`, `vx disk list`: `No disks.` (1 copied disk removed per clone, `disksLeft=[]`) |

> **P1 updates prepared locally (pending next live KVM push):** opt-in `--include-proc-mem` bounded live `/proc/PID/mem` scanning (`[heap]` first, then anonymous `rw-p` and `[stack]`, verified in WSL2 against a heap-only `awk` secret with 0 `environ`/`cmdline` hits), single-file interactive HTML report (tabs, live search, severity/source filters, copy buttons, zero CDN deps), and `runner.ts` / `diff/engine.ts` / `collect.ts` edge-case fixes.

## Measured local verification

| Check | Environment | Result |
| --- | --- | --- |
| `npm run check`, `npm run build`, `npm test` | Windows, Node `v22.13.1` | 40 tests / 9 suites pass in 4.24 s |
| `fixtures/run-mock-demo.ts` | Windows, Node `v22.13.1`, `virtax/testing` fake | 1.74 s end-to-end process wall; 142 ms in-report inspection wall |
| POSIX collector syntax + hostile fixture | WSL2 Ubuntu 24.04, POSIX `dash` `sh` | `sh -n` clean, 0 stderr bytes, 670 wire lines, UTF-8 preserved, NUL binary skipped, quoted-space secret redacted, sibling `/proc/<pid>/environ` secret detected live, 4 expected disk-finding rules |
| POSIX collector full-host parse | WSL2 Ubuntu 24.04 | 2,491 files, 26 processes, 602 packages, 8 ports, 16 SUID, 2 cron files, 137 candidates, 0 warnings, 0 findings |

## Audit hardening summary

This repository was audited end-to-end as a security review and hardened before submission. Every fix has regression coverage (40 tests across 9 suites; see `tests/`).

| Area | Before | After |
| --- | --- | --- |
| Collector wire format | Free-form metadata (`hostname`, paths, process names, packages) could contain record delimiters, CR/LF, or fake `PS\|` records | All metadata is prefix-encoded (`b64:` / `hex:`) by the guest; candidate blobs use the same framing; parser accepts new + legacy formats (`tests/collector.test.ts`) |
| Collector bounds and accuracy | Only a per-file byte cap; `ignoreGlobs` were not actually pruned; `apk` versions all became `installed`; UDP sockets ignored; UTF-8/non-ASCII configs skipped as binary; live `/proc/*/environ` skipped because procfs reports `st_size=0` for `[ -s ]` | Global `maxTotalCandidateBytes`, real `find ... -prune`, package split for hyphenated `apk` names, UDP `07` state + TCP `0A`, NUL-only binary detection, `/etc/shadow`, `/etc/sudoers*` and related globs added, positive-int config guards, readable `/proc/*/environ` collected without the `-s` check (live `proc-environ` findings verified in WSL2) |
| Redaction | `\b` missed GitHub tokens embedded in identifiers; `String.replace` interpreted `$&` in secrets; quoted secrets with spaces, PGP/encrypted PEM, unterminated PEM, and opaque bearer tokens could leak | Index/splice redaction (`d` flag) is replacement-safe; rules cover PGP/encrypted/unterminated PEM; quoted assignments, URL credentials, CLI flags, and Authorization headers are scrubbed; control/bidi chars stripped (`tests/redact.test.ts`) |
| PointScan accuracy | Regex recompiled per rule per line; no empty-match guard; OpenAI/Anthropic keys overlapped; generic assignment duplicates; line-less dedup | Regex compiled once per scan with `g` reset and empty-match guard; specific rules run before generic assignment; dedup is per line; OpenAI negative lookahead separates Anthropic; `env-secret-assignment` captures quoted phrases and upgrades live `/proc/*/environ` to high (`tests/scan.test.ts`) |
| PointDiff | Naive positional diff printed line numbers as content; `textPreview` could be serialized; clone hostname rewrite created false drift | Proper LCS unified diff with 3-line context, accurate hunk headers, 200-line cap and 4M-cell fallback; every emitted line sanitized; `textPreview` stripped from diff results; `/etc/hostname` + `/etc/hosts` clone-hostname normalization (`tests/diff.test.ts`) |
| Report injection / XSS | Markdown/HTML/SARIF values were not consistently escaped; raw previews and control chars could pass through | Markdown escapes HTML first, escapes pipes/backticks, sizes fences to content; HTML escapes every field; SARIF 2.1.0 percent-encodes file URIs, uses `logicalLocations` for non-file findings, sanitizes properties; JSON renderer applies defense-in-depth sanitization (`tests/report.test.ts`) |
| Ephemeral lifecycle | SDK `disks-not-said` could leak copied disks; partial `Machine.Create`, `calledOff`, `overtaken`, or `Disk.Remove` failure could leak resources; same-name foreign networks could be reused or busy networks removed | Tracked-disk explicit cleanup with post-remove verification, label sweep retries by random `pointsafe/run` id, cleanup of stuck machines/copied disks on create failures and aborts, exact name + `pointsafe/role=airgap` network reuse, member-checked network removal (`tests/lifecycle.test.ts`, `tests/runner.test.ts`) |
| CLI and signals | No abort propagation; sibling task could keep running; Windows entrypoint detection fragile; unvalidated args and unsanitized fatal errors | `AbortSignal` flows through clone/collect/cleanup; both tasks settle before report/network teardown; first SIGINT/SIGTERM cleans up, second exits 130; `--flag=value` support and strict validation; Windows-safe realpath entrypoint check; fatal errors sanitized (`tests/cli.test.ts`) |

## Architecture

```text
Virtax Point(s)
   |
   +-- Ephemeral Clone(s) on dedicated private network (egress: false)
   |      +-- waitForReady(point) -> disk.copy(boot + extra blocks) -> machine.create(from: point)
   |      +-- clones get exact Point device names, random pointsafe/run label, no source Point mutation
   |      +-- Unified POSIX Collector (disk + /proc live state)
   |             +-- files, packages, processes, tcp/tcp6/udp/udp6 ports, SUID/SGID, cron, authorized_keys count
   |             +-- encoded PS| wire records + in-memory secret candidates
   |      +-- PointDiff (files, packages, processes, ports, SUID, cron, authorized keys, env keys)
   |      +-- PointScan (disk + /proc environ/cmdline secrets, sensitive artifacts)
   |             +-- Redaction Engine (masked previews + SHA-256 fingerprints only)
   |             +-- Reports (text | json | markdown | html | sarif)
   |      +-- finally: stop + remove({ disks: "all" }) + explicit disk cleanup + label sweep retry
   +-- Source Points and their frozen disks stay untouched
```

## What PointSafe collects

- **Files and configs**: hashes, sizes, modes, and bounded/redacted previews for config diffs (never raw contents in reports).
- **Packages**: `dpkg-query`, `apk info -v`, or `rpm -qa` with name/version split.
- **Live processes and memory**: PIDs, names, UIDs, RSS, executables, cmdlines, and `/proc/*/environ` candidates (own collector shell skipped).
- **Listening sockets**: `/proc/net/{tcp,tcp6,udp,udp6}` with state filtering and correct IPv4/IPv6 decoding.
- **Persistence and privilege**: SUID/SGID binaries, cron files, SSH `authorized_keys` count, env keys.
- **Sensitive artifacts and candidate files**: dotenv files, key files, SSH dirs, shell histories, `/etc/*.conf|cfg|ini|json|yaml|yml`, `/etc/shadow`, `/etc/sudoers*`, `/etc/ssh/*`, `/app/*`, `/opt/*`, and more (bounded by per-file, total-byte, and file-count limits).

## Quick Start

```bash
npm install
npm run check
npm run build
npm test
npm run demo:mock   # runs against virtax/testing and writes reports/mock-report.*
```

### Against a Live Virtax Cluster

```bash
export VIRTAX_API=https://api.example.com
export VIRTAX_API_KEY=...

# Compare two Points (PointDiff)
node --import tsx src/cli.ts diff <baseline-point> <target-point>

# Scan a single Point for exposed secrets (PointScan)
node --import tsx src/cli.ts scan <point-id> --fail-on high

# Combined assessment with self-contained HTML or SARIF output
node --import tsx src/cli.ts inspect <target-point> --baseline <baseline-point> \
  --format html --out reports/pointsafe.html --fail-on high --fail-on-new-port
```

## CLI

```text
pointsafe diff <baseline-point> <target-point> [options]
pointsafe scan <point-id> [options]
pointsafe inspect <target-point> [--baseline <baseline-point>] [options]

Options:
  --format <text|json|markdown|html|sarif>   Output format (default: text)
  --out <path>                               Write report to file instead of stdout
  --fail-on <low|medium|high|critical>       Exit 1 if findings meet threshold
  --fail-on-new-port                         Exit 1 if PointDiff sees a new listening port
  --fail-on-new-suid                         Exit 1 if PointDiff sees a new SUID/SGID binary
  --include-proc-mem                         Scan bounded live /proc/*/mem regions (heap, stack, anon)
  --network <name>                           Inspection network name (default: pointsafe-airgap)
  --keep                                     Keep temporary clone VM for manual inspection
  --help                                     Show help
```

**Exit codes:** `0` pass / `--help`; `1` policy gate failed, validation error, or inspection error; `2` no command (usage printed); `130` interrupted (after cleanup; a second signal exits immediately with `130`).

`--keep` intentionally leaves the inspection clone and the inspection network in place for manual debugging; cleanup telemetry marks them as not removed.

### Configuration defaults (`src/config.ts`)

| Setting | Default |
| --- | --- |
| `scanPaths` | `/etc`, `/app`, `/opt`, `/usr/local`, `/root`, `/home` |
| `maxFileBytes` | `128 KiB` per candidate file |
| `maxFiles` | `2500` files enumerated per clone |
| `maxTotalCandidateBytes` | `4 MiB` total raw candidate bytes per clone |
| `includeProcMem` | `false` (enable via `--include-proc-mem`) |
| `maxProcMemRegionBytes` | `256 KiB` per `/proc/PID/mem` region |
| `maxTotalProcMemBytes` | `8 MiB` total raw `/proc/PID/mem` bytes per clone (`[heap]` prioritized first) |
| `execTimeoutSeconds` | `60` |
| `ignoreGlobs` | `/proc/*`, `/sys/*`, `/dev/*`, `*/node_modules/*`, `*/.git/objects/*`, `/var/cache/*`, `/tmp/*` |
| `inspectNetworkName` | `pointsafe-airgap` |

## Security model and limitations

- **OCI Points only**: the inspected Point must be `kind: "oci"` with a `boot` disk; extra block disks and zero or more network devices in the Point shape are recreated by exact name.
- **Air gap is network-level**: the clone's network devices join the dedicated private network with `egress: false`; the collector performs an in-guest DNS/outbound probe and records `dnsBlocked` / `outboundBlocked` telemetry.
- **Source Points are immutable**: PointSafe only calls `disk.copy` and `machine.create(from: point)`; it never writes to the source Point or its disks.
- **Best-effort cleanup with retries**: cleanup handles `disks-not-said`, partial disk failures, `calledOff`/`overtaken`, aborts, and label-based sweeps. If the control plane is unreachable, the report records `cleanup.machineRemoved=false`, `cleanup.disksLeft`, and `cleanup.error`; operators should treat those fields as actionable.
- **Bounded collection**: candidate reads are capped per file and in total, and the collector limits enumerated files; files with NUL bytes in the first 512 bytes are treated as binary and skipped for text scanning.
- **Not a full security guarantee**: PointSafe reports exposed secrets and drift inside a Point snapshot and its live `/proc` state. It is not a vulnerability scanner, does not prove absence of malware, and does not inspect arbitrary kernel memory or external services.

## Tests and CI

- `tests/collector.test.ts` — wire parsing, legacy compatibility, hostile metadata, IPv4/IPv6, apk split, collector script generation.
- `tests/redact.test.ts` — masking, placeholder detection, quoted/URL/CLI/header redaction, PEM variants, control/bidi stripping.
- `tests/scan.test.ts` — disk/live `/proc` detections, rule overlap, dedup per line, sanitized locations/previews.
- `tests/diff.test.ts` — LCS unified diff hunk accuracy, truncation cap, redaction, `textPreview` privacy, hostname drift.
- `tests/report.test.ts` — escaping/XSS/format injection, SARIF locations/URIs, JSON sanitization, `buildReport` cleanup/warning sanitization.
- `tests/runner.test.ts` — wire-level fake end-to-end inspection, redaction across all 5 formats, cleanup on collector failure.
- `tests/lifecycle.test.ts` — injected `Machine.Remove`/`Disk.Remove`/`Machine.Create` failures, calledOff/overtaken cleanup, extra disks + multi-net/zero-net clones, network reuse/removal and name races.
- `tests/cli.test.ts` — argument parsing edge cases, resolution errors, Windows entrypoint detection, pre-aborted/diff guards, in-flight abort cleanup, collector `rm -f` cleanup on exec failure.

CI (`.github/workflows/ci.yml`) runs `npm ci`, `npm run check`, `npm run build`, `npm test`, and `npm run demo:mock` on Node 22 and uploads mock reports. `Virtax Live KVM Proof` (`.github/workflows/virtax-live.yml`) runs the real KVM single-node Virtax workflow and uploads reports/logs plus before/after `vx machine list` / `vx disk list` artifacts.

## License

Apache-2.0
