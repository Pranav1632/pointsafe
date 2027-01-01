# PointSafe — Real Results & Verification Dossier

This document records **real, downloaded, verified outputs** from PointSafe running on stock Virtax KVM inside GitHub Actions, alongside local CLI, MCP, persistent SQLite agent, static-audit, fuzz, and keyless Ollama test receipts.

- **Latest Verified Run:** [`Virtax Live KVM Proof #53161919379`](https://github.com/Pranav1632/pointsafe/actions/runs/53161919379) (`2ea70dc`, **`2m3s`**, **SUCCESS**)
- **Companion CI Run:** [`CI #53161919512`](https://github.com/Pranav1632/pointsafe/actions/runs/53161919512) (`2ea70dc`, **`15s`**, **`265 / 265` pass**, **`17` suites**, **`0` fail**)
- **Leak & Zero-CDN Audit (all 10 generated reports + `live-proof.log`):** **`CLEAN (0 hits)`** — zero raw canary leaks and zero external `http(s)://` `src`/`href` URLs inside HTML reports.

> Every credential shown below is already redacted by PointSafe (`****` preview + 16-hex SHA-256 fingerprint). All test points use synthetic canaries inside an ephemeral GitHub Actions single-node Virtax cluster.

---

## 1. Real Test Environment (`host-probe.log` & `vx-nodes.log`)

| Property | Measured value |
| --- | --- |
| **Runner / Kernel** | `Linux runnervmtxfie 7.0.0-1024-azure #25-Ubuntu SMP x86_64` |
| **CPU Virtualization** | `8` virtualization flags, `/dev/kvm` present (`CONFIG_KVM=m`, `CONFIG_MAPPING_DIRTY_HELPERS=y`) |
| **Memory / Disk** | `15 GiB` RAM (`14 GiB` available), `145 GiB` disk (`86 GiB` free) |
| **Virtax Cluster** | Single-node (`build dba406df9d07b3d9`, rules `5-16`): `ctl-0` (`10.255.255.251`), `ingress-0` (`10.255.255.250`), `worker-0` (`10.255.255.249`) |
| **Baseline Point** | `pnt_8c4199fc11c52211b179` (clean Alpine 3.21) |
| **Target Point** | `pnt_36f4496d4615ae4531c8` (mutated Alpine 3.21 with disk secrets, renamed SSH key, Spring config, unknown-prefix key, RAM-only `awk` secret, port `9099`, SUID, cron, `/etc/hosts` & `/etc/ps-mode.conf` mode `644 -> 666`) |
| **Artifact Sizes** | `live-report`: `html` `61.8 KB`, `sarif` `15.5 KB`, `json` `11.4 KB`, `md` `3.8 KB`, `txt` `3.4 KB` · `offline-report`: `html` `53.6 KB`, `sarif` `12.4 KB`, `json` `9.6 KB`, `md` `3.4 KB`, `txt` `3.0 KB` |

---

## 2. Side-by-Side Comparison: Proof A vs Proof B vs Proof C

| Metric | Proof A (`live-report.json`, `--include-proc-mem`) | Proof C (`offline-report.json`, `--offline-disk`) |
| --- | ---: | ---: |
| **Execution trust model** | Ephemeral clone of untrusted Point | Separate clean Alpine inspector VM (`ro,nosuid,nodev,noexec`, `env -i`) |
| **Untrusted guest code executed?** | Yes | **No (`0` untrusted binaries run)** |
| **Total wall time** | **`3458 ms`** | **`3509 ms`** |
| **Baseline boot / collect** | `193 ms` / `2604 ms` | `941 ms` / `2371 ms` |
| **Target boot / collect** | `201 ms` / `3121 ms` | `946 ms` / `2421 ms` |
| **Candidates scanned** | `80` | `20` |
| **Total findings** | **`13`** (`5` crit, `4` high, `4` med, `0` low) | **`10`** (`5` crit, `1` high, `4` med, `0` low) |
| **Live `/proc` hits** | **`3`** (`2` `proc-environ` + `1` RAM-only `proc-mem`) | `0` (Point never booted) |
| **Total `PointDiff` changes** | **`19`** | **`11`** |
| **Added listening ports** | `tcp6 :::9099` | None (offline disk only) |
| **Added SUID / Cron** | `/usr/local/bin/ps-rogue` (`4755`), `/etc/cron.d/pointsafe-demo` | `/usr/local/bin/ps-rogue` (`4755`), `/etc/cron.d/pointsafe-demo` |
| **Added env keys** | `RUNTIME_API_KEY`, `SHELL`, `SYSTEMD_IGNORE_CHROOT`, `USER`, `XDG_RUNTIME_DIR` | None (offline disk only) |
| **`/etc/ps-mode.conf` mode drift** | **`644 -> 666`** (caught) | **`644 -> 666`** (caught) |
| **`/etc/hosts` mode drift** | Reset to `644` by guest boot | **`644 -> 666`** (caught pre-boot!) |
| **Disks removed / left (per clone)** | `1` / `0` | `2` / `0` (inspector + copied target disk) |
| **Raw leaks / external HTML URLs** | **`0` / `0`** | **`0` / `0`** |

**Proof B (real KVM cross-clone packet isolation):**
- **`PASS`**: `target=10.64.0.3 -> baseline=10.64.0.2:18081 blocked, exit=1` (while loopback self-check inside `baseline` succeeded).

**Final cluster hygiene (`vx-machines-after.log`, `vx-disks-after.log`, `vx-networks-after.log`):**
- `Cleanup verification: machines 0 -> 0, disks 2 -> 2, airgapNets 0 -> 0`
- `No machines.` · `No disks.` · `No networks.`

### Visual Comparison (`53161919379`)

```mermaid
xychart-beta
  title "Proof A (Live KVM) vs Proof C (Offline-Disk) — Measured Findings & Drift"
  x-axis ["Critical", "High", "Medium", "Live /proc", "Total Drift"]
  y-axis "Count" 0 --> 21
  bar [5, 4, 4, 3, 19]
  bar [5, 1, 4, 0, 11]
```

*(First bar: Proof A live-clone with `--include-proc-mem`. Second bar: Proof C trusted `--offline-disk` inspector VM.)*

```mermaid
xychart-beta
  title "Proof A vs Proof C — Real Virtax KVM Timing (ms)"
  x-axis ["Base Boot", "Tgt Boot", "Base Collect", "Tgt Collect", "Total Wall"]
  y-axis "Milliseconds" 0 --> 3800
  bar [193, 201, 2604, 3121, 3458]
  bar [941, 946, 2371, 2421, 3509]
```

*(First bar: Proof A live-clone. Second bar: Proof C `--offline-disk` inspector VM. Both finish complete baseline+target inspection and cleanup in ~`3.5s`.)*

---

## 3. Exact Redacted Findings — Proof A (`live-report.json`, 13 Findings)

| ID | Severity | Rule | Source | Location | Redacted Preview | SHA-256 Fingerprint |
| --- | --- | --- | --- | --- | --- | --- |
| `PSF-006` | `critical` | `github-pat` | `file` | `file:/app/.env:1` | `ghp_****...A3bC` | `531e0f0b00056683` |
| `PSF-002` | `critical` | `ssh-private-key-file` | `artifact` | `file:/root/.ssh/id_ed25519` | `(file present, 96 bytes, mode 600)` | `295307d83f779aff` |
| `PSF-010` | `critical` | `private-key-pem` | `file` | `file:/root/.ssh/id_ed25519:1` | `-----BEGIN **** PRIVATE KEY-----` | `8bcac7908eb95041` |
| `PSF-003` | `critical` | `ssh-private-key-file` | `artifact` | `file:/root/.ssh/id_rsa_v2` | `(file present, 104 bytes, mode 600)` | `8d761462417a0159` |
| `PSF-011` | `critical` | `private-key-pem` | `file` | `file:/root/.ssh/id_rsa_v2:1` | `-----BEGIN **** PRIVATE KEY-----` | `03d104c669e3c7b6` |
| `PSF-007` | `high` | `aws-access-key-id` | `file` | `file:/app/.env:2` | `AKIA****...EPRO` | `a89c924d957218dc` |
| `PSF-004` | `high` | `env-secret-assignment` | `proc-environ` | `proc:pid=13(sh)/environ:RUNTIME_API_KEY` | `Live****...8wT5` | `aa3ca580a95eab29` |
| `PSF-005` | `high` | `env-secret-assignment` | `proc-environ` | `proc:pid=18(nc)/environ:RUNTIME_API_KEY` | `Live****...8wT5` | `aa3ca580a95eab29` |
| `PSF-013` | `high` | `env-secret-assignment` | `proc-mem` | `proc:pid=15(awk)/mem:anon` | `Live****...8wT5` | `84f7c695c4db4f86` |
| `PSF-001` | `medium` | `dotenv-file` | `artifact` | `file:/app/.env` | `(file present, 142 bytes, mode 644)` | `25cb993ae24ef6fa` |
| `PSF-008` | `medium` | `unknown-key-token` | `file` | `file:/app/.env:3` | `acme****...1zA3` | `83dbdf905c5a6f95` |
| `PSF-009` | `medium` | `env-secret-assignment` | `file` | `file:/app/application.properties:1` | `Live****...W6xY` | `90e5b738bf2817f7` |
| `PSF-012` | `medium` | `env-secret-assignment` | `file` | `file:/etc/app.conf:3` | `Live****...U1vW` | `02887df3cb98bb29` |

**Policy failures (exit `1`):**
- `9 finding(s) at or above severity "high"`
- `1 new listening port(s) detected`
- `1 new SUID/SGID binary(ies) detected`

---

## 4. Exact Redacted Findings — Proof C (`offline-report.json`, 10 Findings)

| ID | Severity | Rule | Source | Location | Redacted Preview | SHA-256 Fingerprint |
| --- | --- | --- | --- | --- | --- | --- |
| `PSF-004` | `critical` | `github-pat` | `file` | `file:/app/.env:1` | `ghp_****...A3bC` | `531e0f0b00056683` |
| `PSF-002` | `critical` | `ssh-private-key-file` | `artifact` | `file:/root/.ssh/id_ed25519` | `(file present, 96 bytes, mode 600)` | `295307d83f779aff` |
| `PSF-008` | `critical` | `private-key-pem` | `file` | `file:/root/.ssh/id_ed25519:1` | `-----BEGIN **** PRIVATE KEY-----` | `8bcac7908eb95041` |
| `PSF-003` | `critical` | `ssh-private-key-file` | `artifact` | `file:/root/.ssh/id_rsa_v2` | `(file present, 104 bytes, mode 600)` | `8d761462417a0159` |
| `PSF-009` | `critical` | `private-key-pem` | `file` | `file:/root/.ssh/id_rsa_v2:1` | `-----BEGIN **** PRIVATE KEY-----` | `03d104c669e3c7b6` |
| `PSF-005` | `high` | `aws-access-key-id` | `file` | `file:/app/.env:2` | `AKIA****...EPRO` | `a89c924d957218dc` |
| `PSF-001` | `medium` | `dotenv-file` | `artifact` | `file:/app/.env` | `(file present, 142 bytes, mode 644)` | `25cb993ae24ef6fa` |
| `PSF-006` | `medium` | `unknown-key-token` | `file` | `file:/app/.env:3` | `acme****...1zA3` | `83dbdf905c5a6f95` |
| `PSF-007` | `medium` | `env-secret-assignment` | `file` | `file:/app/application.properties:1` | `Live****...W6xY` | `90e5b738bf2817f7` |
| `PSF-010` | `medium` | `env-secret-assignment` | `file` | `file:/etc/app.conf:3` | `Live****...U1vW` | `02887df3cb98bb29` |

**Unique pre-boot drift caught by Proof C (missed when live boot rewrites `/etc/hosts`):**
- `/etc/hosts (65B->65B, mode 644->666)`
- `/etc/ps-mode.conf (14B->14B, mode 644->666)`
- `/etc/app.conf (26B->66B, mode 644->644)`

**Policy failure (exit `1`):** `6 finding(s) at or above severity "high"`. (Two explicit offline-disk scope warnings are emitted — one per inspector VM — confirming live `/proc` was intentionally skipped.)

---

## 5. Real Cross-Scan Persistent SQLite Agent Transcript (Proof A vs Proof C)

Running `dist/cli.js agent` against the actual downloaded `53161919379` reports:

```text
Ingested rpt_f274c581e2e7: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=13 (c=5,h=4,m=4,l=0,mem=1) diff=19
Ingested rpt_8ef77fd4eead: pnt_36f4496d4615ae4531c8 (inspect) FAIL risk=critical findings=10 (c=5,h=1,m=4,l=0,mem=0) diff=11

> compare with previous scan history
Comparing `rpt_8ef77fd4eead` against previous report `rpt_f274c581e2e7`:
- New fingerprints: 0
- Recurring fingerprints: 10
- Resolved fingerprints: 2 (84f7c695c4db4f86, aa3ca580a95eab29)
```

Notice how cleanly the SQLite agent isolates the exact two fingerprints visible only in live-clone mode (`84f7c695c4db4f86` RAM-only `awk` heap secret and `aa3ca580a95eab29` `/proc/*/environ` secret) while confirming all `10` disk findings recur across both modes.

```text
> show drift (on rpt_8ef77fd4eead)
PointDiff drift summary (11 total changes, risky=true):
- Files: +6 / -0 / ~3
- Listening ports added: none
- SUID/SGID added: /usr/local/bin/ps-rogue
- Cron added: /etc/cron.d/pointsafe-demo
- Permission changes: /etc/hosts (644->666), /etc/ps-mode.conf (644->666)

> which secrets were in RAM? (on rpt_f274c581e2e7 / Proof A)
Found 3 live runtime finding(s) (1 heap/RAM-only proc-mem) invisible to static disk-only scanners:
- PSF-004 [HIGH] env-secret-assignment (proc-environ) at proc:pid=13(sh)/environ:RUNTIME_API_KEY — sha256 aa3ca580a95eab29
- PSF-005 [HIGH] env-secret-assignment (proc-environ) at proc:pid=18(nc)/environ:RUNTIME_API_KEY — sha256 aa3ca580a95eab29
- PSF-013 [HIGH] env-secret-assignment (proc-mem) at proc:pid=15(awk)/mem:anon — sha256 84f7c695c4db4f86
```

---

## 6. Automated, CLI, MCP, Fuzz & Local Ollama Verification Matrix

| Suite / Verification | Measured Result |
| --- | --- |
| **GitHub Actions `CI` (`53161919512`)** | **PASS (`15s`)** — `npm ci`, `npm run check`, `npm run build`, **`265 / 265` tests** (`17` suites, `0` fail), `npm run demo:mock` |
| **`tests/checks.test.ts`** | **`188 / 188` PASS** (30 keywords, 31 rule samples, 10 SSH artifact rules, 17 generic-key scorer checks, 16 placeholder cases, 10 `maskSecret` lengths, 9 URL checks, 6 `/proc/net` decodes, 7 `meetsSeverity`, 6 XSS × 5 renderers, 42 static code/secret audits across 21 `src/*.ts` files, SQL parameterization & bidi stripping) |
| **`tests/fuzz.test.ts`** | **`1,000` deterministic randomized cases PASS** (`600` redaction + `400` hostile parser; caught single-quote DB URI leak fixed in `3fb08d2`) |
| **Local CLI / MCP / Agent / All-Rule E2E** | **`138` checks PASS**, **`20` synthetic findings** across all 12 rules + 3 artifacts + unknown-key scorer + `proc-mem` × 5 formats, **`0` leaks** |
| **Real spawned `dist/cli.js mcp` stdio** | `8` tools exposed, relative `report_path` containment, `--root` traversal denied, `--disable-llm` enforced, persistent multi-turn SQLite memory verified |
| **Keyless local Ollama (`llama3.2:1b`)** | `EXIT=0`, **`6,624 ms`**, `mode=llm`, SQLite persisted *(after payload compaction, `max_tokens`, and `60s` Ollama default timeout fix; note `1B` model itself gave a conservative refusal on the word "secret" — use `llama3.2:3b`+ or OpenAI/Anthropic for richer narrative)* |
| **Opt-in `boxd-codex` on `weak-frost`** | `EXIT=0`, **`14s`**, `mode=llm`, `provider="boxd-codex"`, `boxdSessionId="8c27dd8a8fbb4425b4ada7d25ed44f5e"`, `shell: false`, stdin-only redacted prompt, `--max-steps 1`, clean 2-bullet answer explaining `PSF-013` (`awk` PID 15 anon memory) & first fix |
| **Previous live receipt (for history)** | Run [`53159173782`](https://github.com/Pranav1632/pointsafe/actions/runs/53159173782) (`f05d1f4`, `1m53s`): Proof A `3306 ms` / `13` findings / `19` drift, Proof B blocked, Proof C `3482 ms` / `10` findings / `11` drift |

---

## 7. Known Gaps & Honest Caveats

- `VIRTAX_API`, `VIRTAX_API_KEY`, `OPENAI_API_KEY`, and `ANTHROPIC_API_KEY` were not set on the local dev machine; real Virtax API key testing ran inside GitHub Actions `53161919379` against the live single-node Virtax KVM cluster.
- `offline-report.json` in run `53161919379` logged its scope warning twice (fixed afterward by deduplicating `warnings` in `buildReport`).
- Comparing a live scan against a newer `--offline-disk` scan now separates skipped live `/proc` fingerprints under `notInspectedLiveFingerprints` (`NOT confirmed resolved`) rather than reporting them as resolved.
- `node:sqlite` emits an `ExperimentalWarning` on Node `22.13+` (unflagged) and requires `--experimental-sqlite` on older Node `22.5–22.12`.
- On hosted `weak-frost.boxd.sh`, `selftest.sh` currently runs the older deployed commit (`8125d8a`, `57/57` tests) until synced to the latest `main`.
- PointSafe is **not** a CVE scanner, malware detector, or complete security guarantee.
