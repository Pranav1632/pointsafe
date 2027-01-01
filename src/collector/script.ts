import type { PointSafeConfig } from "../config.js";

function shQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * Builds a minimal, self-contained POSIX `sh` collector script that works on both
 * BusyBox/Alpine and Debian/Ubuntu OCI microVMs without requiring Python or Node inside the guest.
 *
 * Every record is prefixed with `PS|` and every free-form metadata field is prefixed-encoded
 * (`b64:<base64>` or `hex:<hex>`) so hostile filenames, process names, hostnames or package
 * fields can never inject `|`, newlines or fake `PS|` records. Sensitive file and process
 * contents are only emitted as encoded candidate blobs for host-side in-memory scanning.
 */
function positiveInt(value: number, fallback: number): number {
  return Number.isFinite(value) ? Math.max(1, Math.floor(value)) : fallback;
}

export function buildCollectorScript(config: PointSafeConfig): string {
  const paths = config.scanPaths.map(shQuote).join(" ");
  const maxBytes = Math.max(1024, positiveInt(config.maxFileBytes, 128 * 1024));
  const maxFiles = Math.max(50, positiveInt(config.maxFiles, 2500));
  const maxTotalBytes = Math.max(1024, positiveInt(config.maxTotalCandidateBytes, 4 * 1024 * 1024));
  const maxProcMemRegionBytes = Math.max(4096, positiveInt(config.maxProcMemRegionBytes, 256 * 1024));
  const maxTotalProcMemBytes = Math.max(4096, positiveInt(config.maxTotalProcMemBytes, 8 * 1024 * 1024));
  const procMemSection = config.includeProcMem
    ? `
# --- Optional bounded live /proc/*/mem scan (pass 1: [heap]; pass 2: anonymous rw-p and [stack]) ---
PAGE_SIZE=$(getconf PAGESIZE 2>/dev/null || printf 4096)
case "$PAGE_SIZE" in ''|*[!0-9]*|0) PAGE_SIZE=4096 ;; esac
MEM_READ_BYTES=0
MEM_EMIT_BYTES=0
MEM_EMIT_CAP=524288
scan_proc_mem_pass() {
  pass_mode="$1"
  for piddir in /proc/[0-9]*; do
    [ -d "$piddir" ] || continue
    [ "$MEM_READ_BYTES" -lt ${maxTotalProcMemBytes} ] || break
    [ "$MEM_EMIT_BYTES" -lt "$MEM_EMIT_CAP" ] || break
    pid=\${piddir#/proc/}
    [ "$pid" != "$$" ] || continue
    ppid=$(grep -m1 '^PPid:' "$piddir/status" 2>/dev/null | awk '{print $2}')
    [ "$ppid" = "$$" ] && continue
    [ -r "$piddir/maps" ] && [ -r "$piddir/mem" ] || continue
    pname=$(grep -m1 '^Name:' "$piddir/status" 2>/dev/null | sed 's/^Name:[[:space:]]*//')
    [ -n "$pname" ] || continue
    while read -r range perms _ dev inode pathname; do
      [ "$MEM_READ_BYTES" -lt ${maxTotalProcMemBytes} ] || break
      [ "$MEM_EMIT_BYTES" -lt "$MEM_EMIT_CAP" ] || break
      case "$perms" in r??p) ;; *) continue ;; esac
      region_label=""
      if [ "$pass_mode" = "heap" ]; then
        [ "$pathname" = "[heap]" ] && region_label="heap"
      else
        case "$pathname" in
          "[stack]"|"[stack:"*"]") region_label="stack" ;;
          "")
            if [ "$perms" = "rw-p" ] && [ "$dev" = "00:00" ] && [ "$inode" = "0" ]; then
              region_label="anon"
            fi
            ;;
        esac
      fi
      [ -n "$region_label" ] || continue
      start_hex=\${range%-*}
      end_hex=\${range#*-}
      case "$start_hex" in ''|*[!0-9a-fA-F]*) continue ;; esac
      case "$end_hex" in ''|*[!0-9a-fA-F]*) continue ;; esac
      start_addr=$((0x$start_hex))
      end_addr=$((0x$end_hex))
      region_len=$((end_addr - start_addr))
      [ "$region_len" -gt 0 ] || continue
      read_len=$region_len
      [ "$read_len" -gt ${maxProcMemRegionBytes} ] && read_len=${maxProcMemRegionBytes}
      [ $((MEM_READ_BYTES + read_len)) -le ${maxTotalProcMemBytes} ] || read_len=$((${maxTotalProcMemBytes} - MEM_READ_BYTES))
      [ "$read_len" -gt 0 ] || break
      skip_pages=$((start_addr / PAGE_SIZE))
      read_pages=$(((read_len + PAGE_SIZE - 1) / PAGE_SIZE))
      [ "$skip_pages" -ge 0 ] && [ "$read_pages" -gt 0 ] || continue
      MEM_READ_BYTES=$((MEM_READ_BYTES + read_len))
      extracted=$(dd if="$piddir/mem" bs="$PAGE_SIZE" skip="$skip_pages" count="$read_pages" 2>/dev/null | tr -c '\\040-\\176' '\\012' | awk 'length >= 12 && length <= 4096 && !seen[$0]++' | head -c 32768)
      [ -n "$extracted" ] || continue
      ext_len=$(printf '%s' "$extracted" | wc -c | tr -d ' ')
      case "$ext_len" in ''|*[!0-9]*|0) continue ;; esac
      [ $((MEM_EMIT_BYTES + ext_len)) -le "$MEM_EMIT_CAP" ] || continue
      mem_blob=$(printf '%s' "$extracted" | blob)
      case "$mem_blob" in
        b64:|hex:|'') ;;
        *)
          MEM_EMIT_BYTES=$((MEM_EMIT_BYTES + ext_len))
          echo "PS|SECCAND|proc-mem|$pid|$(enc "$pname")|$(enc "$region_label")|$mem_blob"
          ;;
      esac
    done < "$piddir/maps"
  done
}
scan_proc_mem_pass heap
scan_proc_mem_pass other
`
    : "";
  const pruneTerms = config.ignoreGlobs
    .map((glob) => `-path ${shQuote(glob)}`)
    .join(" -o ");
  const findPrune = pruneTerms ? `\\( ${pruneTerms} \\) -prune -o ` : "";

  return `#!/bin/sh
set +e

# Prefix-encoded blobs: b64:<base64> preferred, hex:<hex> fallback via POSIX od.
blob() {
  if command -v base64 >/dev/null 2>&1; then
    printf 'b64:%s' "$(base64 | tr -d '\\r\\n')"
  elif command -v od >/dev/null 2>&1; then
    printf 'hex:%s' "$(od -An -tx1 | tr -d ' \\n')"
  else
    printf 'b64:'
  fi
}

# Prefix-encoded single metadata field (never emits raw '|', CR/LF or control bytes).
enc() {
  printf '%s' "$1" | blob
}

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" 2>/dev/null | awk '{print $1}'
  elif command -v sha1sum >/dev/null 2>&1; then
    sha1sum < "$1" 2>/dev/null | awk '{print $1}'
  else
    printf 'unavailable'
  fi
}

# Binary detection by NUL byte only, so UTF-8 config files containing secrets are still scanned.
is_binary() {
  if command -v od >/dev/null 2>&1; then
    head -c 512 "$1" 2>/dev/null | od -An -tx1 2>/dev/null | tr -s ' ' '\\012' | grep -qx '00'
  else
    return 1
  fi
}


echo "PS|HOST|$(enc "$(hostname 2>/dev/null || printf unknown)")"
OS_NAME=$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
[ -z "$OS_NAME" ] && OS_NAME=$(uname -s 2>/dev/null || printf unknown)
echo "PS|OS|$(enc "$OS_NAME")"
echo "PS|KERNEL|$(enc "$(uname -r 2>/dev/null || printf unknown)")"
echo "PS|ARCH|$(enc "$(uname -m 2>/dev/null || printf unknown)")"

# --- Air-gap probe (best-effort) ---
DNS_BLOCKED=unknown
if command -v nslookup >/dev/null 2>&1; then
  nslookup -timeout=2 example.com >/dev/null 2>&1 && DNS_BLOCKED=false || DNS_BLOCKED=true
elif command -v getent >/dev/null 2>&1; then
  getent hosts example.com >/dev/null 2>&1 && DNS_BLOCKED=false || DNS_BLOCKED=true
fi
OUT_BLOCKED=unknown
if command -v wget >/dev/null 2>&1; then
  wget -q -T 2 -O /dev/null http://1.1.1.1 >/dev/null 2>&1 && OUT_BLOCKED=false || OUT_BLOCKED=true
elif command -v curl >/dev/null 2>&1; then
  curl -sf --max-time 2 http://1.1.1.1 >/dev/null 2>&1 && OUT_BLOCKED=false || OUT_BLOCKED=true
elif command -v nc >/dev/null 2>&1; then
  nc -z -w 2 1.1.1.1 80 >/dev/null 2>&1 && OUT_BLOCKED=false || OUT_BLOCKED=true
fi
echo "PS|AIRGAP|$DNS_BLOCKED|$OUT_BLOCKED"

# --- Packages ---
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -W -f='\${Package}\\t\${Version}\\n' 2>/dev/null | head -n 1000 | while IFS="$(printf '\\t')" read -r pkg ver; do
    [ -n "$pkg" ] || continue
    echo "PS|PKG|dpkg|$(enc "$pkg")|$(enc "$ver")"
  done
elif command -v apk >/dev/null 2>&1; then
  apk info -v 2>/dev/null | head -n 1000 | while IFS= read -r line; do
    [ -n "$line" ] || continue
    # apk info -v prints pkg-name-version-release (e.g. busybox-1.37.0-r0).
    case "$line" in
      *-*-r[0-9]*) rest=\${line%-r*}; name=\${rest%-*}; ver=\${line#"$name"-} ;;
      *-*) name=\${line%-*}; ver=\${line##*-} ;;
      *) name="$line"; ver="" ;;
    esac
    echo "PS|PKG|apk|$(enc "$name")|$(enc "$ver")"
  done
elif command -v rpm >/dev/null 2>&1; then
  rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null | head -n 1000 | while IFS="$(printf '\\t')" read -r name ver; do
    [ -n "$name" ] || continue
    echo "PS|PKG|rpm|$(enc "$name")|$(enc "$ver")"
  done
fi

# --- Running processes & live env/cmdline ---
for piddir in /proc/[0-9]*; do
  [ -d "$piddir" ] || continue
  pid=\${piddir#/proc/}
  name=$(grep -m1 '^Name:' "$piddir/status" 2>/dev/null | sed 's/^Name:[[:space:]]*//')
  uid=$(grep -m1 '^Uid:' "$piddir/status" 2>/dev/null | awk '{print $2}')
  rss=$(grep -m1 '^VmRSS:' "$piddir/status" 2>/dev/null | awk '{print $2}')
  [ -z "$rss" ] && rss=0
  exe=$(readlink "$piddir/exe" 2>/dev/null || printf '')
  cmd=''
  if [ -r "$piddir/cmdline" ]; then
    cmd=$( { tr '\\0' ' ' < "$piddir/cmdline"; } 2>/dev/null | head -c 1024 )
  fi
  [ -z "$name" ] && continue
  echo "PS|PROC|$pid|$(enc "$name")|\${uid:-0}|$rss|$(enc "$exe")|$(enc "$cmd")"
  # Skip our own collector shell so env noise stays minimal.
  # Do NOT use test -s on /proc/PID/environ: procfs reports st_size=0 for environ even when readable.
  if [ "$pid" != "$$" ] && [ -r "$piddir/environ" ]; then
    env_blob=$(head -c 32768 "$piddir/environ" 2>/dev/null | blob)
    case "$env_blob" in
      b64:|hex:|'') ;;
      *) echo "PS|SECCAND|proc-environ|$pid|$(enc "$name")|$env_blob" ;;
    esac
  fi
done
${procMemSection}
# --- Listening sockets from /proc/net ---
parse_proc_net() {
  proto="$1"
  file="/proc/net/$proto"
  [ -r "$file" ] || return
  tail -n +2 "$file" 2>/dev/null | while read -r _ local_addr _ state _; do
    case "$proto" in
      tcp|tcp6) [ "$state" = "0A" ] || continue ;;
      udp|udp6) [ "$state" = "07" ] || continue ;;
      *) continue ;;
    esac
    echo "PS|PORT|$proto|$local_addr"
  done
}
parse_proc_net tcp
parse_proc_net tcp6
parse_proc_net udp
parse_proc_net udp6

# --- Files, configs, sensitive artifacts ---
COUNT=0
TOTAL_BYTES=0
set --
for root in ${paths}; do
  [ -d "$root" ] && set -- "$@" "$root"
done
if [ "$#" -gt 0 ]; then
  # Prioritize high-value secret/app/user paths before generic system files so maxFiles and
  # maxTotalCandidateBytes caps cannot starve real secrets in large /etc or /usr/local trees.
  find "$@" -xdev ${findPrune}-type f -print 2>/dev/null | while IFS= read -r cand_f; do
    case "$cand_f" in
      *.env|*.env.*|*/.env|*/.env.*|*id_rsa*|*id_ed25519*|*id_ecdsa*|*id_dsa*|*.pem|*.key|*.p12|*.npmrc|*.pypirc|*.netrc|*credentials*|*secrets*|*/.aws/*|*/.kube/*|*/.docker/config.json|*/.ssh/*|/app/*|/opt/*|/root/*|/home/*)
        printf '0|%s\\n' "$cand_f"
        ;;
      *)
        printf '1|%s\\n' "$cand_f"
        ;;
    esac
  done | sort | while IFS= read -r entry; do
    f=\${entry#?|}
    COUNT=$((COUNT + 1))
    [ "$COUNT" -gt ${maxFiles} ] && break
    size=$( { wc -c < "$f"; } 2>/dev/null | tr -d ' ')
    case "$size" in ''|*[!0-9]*) continue ;; esac
    mode=$(stat -c '%a' "$f" 2>/dev/null || ls -ld "$f" 2>/dev/null | awk '{print $1}')
    sha=$( { hash_file "$f"; } 2>/dev/null)
    echo "PS|FILE|$(enc "$f")|$size|$(enc "$mode")|$(enc "$sha")"

    # Candidate secret / config files (bounded per-file and total bytes).
    if [ "$size" -gt 0 ] && [ "$size" -le ${maxBytes} ]; then
      [ $((TOTAL_BYTES + size)) -le ${maxTotalBytes} ] || continue
      case "$f" in
        *.env|*.env.*|*/.env|*/.env.*|*id_rsa*|*id_ed25519*|*id_ecdsa*|*id_dsa*|*.pem|*.key|*.p12|*.npmrc|*.pypirc|*.netrc|*credentials*|*secrets*|*.bash_history|*.zsh_history|*.ash_history|*/.aws/*|*/.kube/*|*/.docker/config.json|*/.ssh/*|/etc/*.conf|/etc/*.cfg|/etc/*.ini|/etc/*.json|/etc/*.yaml|/etc/*.yml|/etc/passwd|/etc/shadow|/etc/group|/etc/gshadow|/etc/sudoers|/etc/sudoers.d/*|/etc/hosts|/etc/hostname|/etc/ssh/*|/app/*|/opt/*)
          if is_binary "$f"; then
            : # Skip binary files
          else
            fb64=$(head -c ${maxBytes} "$f" 2>/dev/null | blob)
            case "$fb64" in
              b64:|hex:|'') ;;
              *)
                TOTAL_BYTES=$((TOTAL_BYTES + size))
                echo "PS|SECCAND|file|$(enc "$f")|$(enc "\${mode:-unknown}")|$fb64"
                ;;
            esac
          fi
          ;;
      esac
    fi
  done
fi

# --- SUID/SGID binaries ---
find /bin /sbin /usr/bin /usr/sbin /usr/local /opt /app -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | head -n 200 | while IFS= read -r s; do
  echo "PS|SUID|$(enc "$s")"
done

# --- SSH authorized_keys count ---
AK_COUNT=0
for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  if [ -f "$ak" ]; then
    n=$(grep -c -E -v '^[[:space:]]*(#|$)' "$ak" 2>/dev/null) || n=0
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    AK_COUNT=$((AK_COUNT + n))
  fi
done
echo "PS|AUTHKEYS|$AK_COUNT"

# --- Cron files ---
for cf in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
  [ -f "$cf" ] && echo "PS|CRON|$(enc "$cf")"
done

echo "PS|DONE|OK"
`;
}
