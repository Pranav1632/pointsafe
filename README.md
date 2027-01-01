# PointSafe

[![CI](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml)
[![Virtax Live KVM Proof](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml)

**Air-gapped security & live state-inspection tool for [Virtax](https://virtax.dev) VM snapshots (Points).**

PointSafe boots Virtax OCI Points inside isolated, ephemeral clones (each clone gets its own private Virtax network with `egress: false`), collects **disk + live runtime state** (`/proc/*/environ`, `/proc/*/cmdline`, optional bounded `/proc/*/mem`, sockets, processes, packages, configs, SUID/cron), diffs against an approved baseline (**PointDiff**), and scans for exposed secrets and sensitive artifacts (**PointScan**) — producing redacted, CI-ready reports before a golden template is pinned or shared.

> **Hosted report viewer:** [`https://weak-frost.boxd.sh`](https://weak-frost.boxd.sh) serves the live KVM report (`live-report.html`, `json`, `md`, `sarif`, `txt`) and interactive mock demo *(Boxd bot protection is enabled on the default proxy, so open it in a browser)*.

> **Scope:** PointSafe performs a **Point inspection and secret-exposure assessment**. A passing scan does **not** guarantee a VM is completely secure.

## Live KVM proof

[`Virtax Live KVM Proof`](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml) installs a real single-node Virtax cluster on a GitHub Actions `ubuntu-26.04` KVM runner, captures clean and mutated Alpine Points, runs PointSafe with `--include-proc-mem`, verifies zero raw canary leaks across all report formats, and checks zero leftover VMs/disks.

Receipt from live KVM run [`53145436033`](https://github.com/Pranav1632/pointsafe/actions/runs/53145436033) (`ba37e9d`):

| Metric | Measured result |
| --- | --- |
| Total inspection wall | `4071 ms` (`231 ms` baseline boot / `222 ms` target boot) |
| Air gap | distinct per-clone networks (`net_927c07f58398d13047b8` / `net_e3b968b56c70c925793e`), `egress: false` read back, `dnsBlocked=true`, `outboundBlocked=true` |
| PointScan findings | `9` (`3` critical, `4` high, `2` medium) |
| Live env + RAM secrets | `RUNTIME_API_KEY` in `proc/*/environ` (`aa3ca580a95eab29`); heap-only `RAM_ONLY_API_KEY` in `proc:pid=12(awk)/mem:anon` (`Live****...8wT5`, `84f7c695c4db4f86`) |
| PointDiff drift | `16` changes (+4 files, ~1 file, +3 procs, new `tcp6 :::9099`, SUID binary, cron file, +5 env keys) |
| Raw canary leaks | **0** across all 13 artifacts / 6 canary secrets (`text`, `json`, `markdown`, `html`, `sarif`, plus cluster/proof logs) |
| Leftover resources | `machines 0 -> 0`, `disks 2 -> 2` (`No machines.`, `No disks.`) |

## Quick start

```bash
npm install
npm run check
npm run build
npm test
npm run demo:mock
```

### Against a live Virtax cluster

```bash
export VIRTAX_API=https://api.example.com
export VIRTAX_API_KEY=...

# Scan a Point (including bounded live /proc/*/mem)
node dist/cli.js scan <point-id> --include-proc-mem --fail-on high

# Diff two Points (each clone runs on its own isolated private network)
node dist/cli.js diff <baseline-point> <target-point> --fail-on-new-port --fail-on-new-suid

# Combined inspect with self-contained HTML or SARIF report
node dist/cli.js inspect <target-point> --baseline <baseline-point> \
  --include-proc-mem --format html --out reports/pointsafe.html --fail-on high
```

## CLI reference

```text
pointsafe diff <baseline-point> <target-point> [options]
pointsafe scan <point-id> [options]
pointsafe inspect <target-point> [--baseline <baseline-point>] [options]
pointsafe explain <report.json> [--format text|markdown|json] [--llm] [options]
pointsafe mcp [--root <dir>] [--disable-llm]
```

Key flags: `--format text|json|markdown|html|sarif`, `--out <path>`, `--fail-on low|medium|high|critical`, `--fail-on-new-port`, `--fail-on-new-suid`, `--include-proc-mem`, `--network <prefix>`, `--keep`, `--llm` (optional, redacted input only), `--root <dir>` / `--disable-llm` (for `mcp`).

**Exit codes:** `0` pass, `1` policy failure or error, `2` missing command, `130` interrupted (after cleanup).

## Deterministic detection & optional AI/agents

**Core scanning, redaction, diffing, and CI gating are 100% deterministic** — zero API key, zero internet, zero token cost.

- **Known-prefix rules:** PEM private keys (RSA/EC/DSA/OPENSSH/PGP/encrypted), AWS IDs, GitHub, OpenAI, Anthropic, Google, Slack, Stripe, Boxd/Virtax, DB URIs, JWTs.
- **Expanded sensitive assignments:** shared keyword list across detection & redaction (`secret`, `token`, `password`, `passwd`, `passphrase`, `credential`, `creds`, `pwd`, `api_key`, `access_key`, `private_key`, `auth_token`, `refresh_token`, `session_key`, `signing_key`, `encryption_key`, `master_key`, `client_secret`, `webhook_secret`, `hmac_key`, `jwt_secret`, `db_pass`, `connection_string`, etc.), including dotted keys (`db.password`) and quoted phrases.
- **Prefix-independent unknown-key scorer (`unknown-key-token`):** deterministic multi-signal heuristic (length, mixed character classes / `prefix_payload` shape, Shannon entropy, unique-char ratio, structural deny-list for UUIDs, pure hex hashes, URLs, paths, semver, timestamps, and public keys) in high-signal contexts (`.env*`, `credentials`, `secrets`, `/proc/*`, and config assignments).
- **Renamed SSH key artifacts:** matches `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa` and renamed variants (`id_rsa_v2`, `id_ed25519_prod`), excluding `.pub`.
- **Optional `pointsafe explain`:** deterministic offline `P0`–`P3` remediation triage by default; `--llm` opts in to sending *only* masked previews and SHA-256 fingerprints to OpenAI/Anthropic.
- **Optional `pointsafe mcp`:** zero-dependency JSON-RPC 2.0 stdio MCP server (`pointsafe_explain_report`, `pointsafe_list_findings`, `pointsafe_scan_point`, `pointsafe_diff_points`, `pointsafe_inspect_point`). Use `--root <dir>` and `--disable-llm` to lock down paths and guarantee no outbound LLM calls.

## Architecture

```text
Virtax Point(s)
  |
  +-- Baseline clone --> own private network (<prefix>-baseline-<runId>, egress: false)
  +-- Target clone   --> own private network (<prefix>-target-<runId>,   egress: false)
        +-- waitForReady -> disk.copy(boot + extra blocks) -> machine.create(from: point)
        +-- read back OciMachine.devices to verify egress === false
        +-- prioritized POSIX collector (disk + /proc environ/cmdline + optional /proc/*/mem)
        +-- PointDiff (LCS unified diffs, mode changes, packages, ports, SUID, cron, env keys)
        +-- PointScan (deterministic rules + multi-signal scorer -> redaction + SHA-256 fingerprints)
        +-- finally: stop + machine.remove() + explicit per-disk removal + label sweep + remove clone network
```

## Trust model and limitations

Read these honestly before relying on a passing scan:

- **In-guest collector trust (biggest limitation):** The collector runs *inside* the cloned VM using that guest's `sh`, `find`, `awk`, and `/proc`. A compromised or backdoored image could intercept those commands, hide files, or forge a clean report. Inspecting copied disks offline from a separate trusted inspector VM is the right long-term design (planned post-hackathon).
- **Air-gap isolation and probe limits:** Baseline and target clones never share a network — each gets its own private Virtax network, and PointSafe reads back `egress === false` from the control-plane `OciMachine` record rather than hardcoding `true`. However, the in-guest DNS/outbound probe is **best-effort telemetry only**: any failed lookup or HTTP request records `blocked`, and a compromised guest could fake it.
- **Source Points are immutable:** PointSafe only calls `disk.copy` and `machine.create(from: point)`; source Points and their frozen disks are never modified.
- **Bounded collection:** Priority ordering scans `.env*`, SSH keys, `.aws`, `.kube`, `.docker`, `/app`, `/opt`, `/root`, and `/home` before generic `/etc` or `/usr/local` files, but reads are still capped (`2500` files, `128 KiB`/file, `4 MiB` total; `256 KiB`/region and `8 MiB` total for `--include-proc-mem`). Files with a NUL byte in the first 512 bytes are skipped as binary. Paths containing literal newlines are split by `find -print`.
- **OCI Points only & best-effort cleanup:** Non-OCI Points are rejected. Cleanup handles `disks-not-said`, partial `Disk.Remove` failures, `calledOff`/`overtaken`, aborts, and label-based sweeps; if the control plane fails, leftover IDs are reported in `cleanup.*`.
- **Not a complete security guarantee:** PointSafe detects exposed secrets and state drift inside snapshots and live `/proc` state. It is not a CVE scanner, cannot prove absence of malware, and does not cover every possible custom secret format.

## License

Apache-2.0
