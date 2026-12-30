import type { PointSafeConfig } from "../config.js";

/**
 * Builds a minimal, self-contained POSIX `sh` collector script that works on both
 * BusyBox/Alpine and Debian/Ubuntu OCI microVMs without requiring Python or Node inside the guest.
 *
 * Output uses tab-separated tagged records prefixed with `PS|`.
 * Raw environment values and sensitive file snippets are only emitted base64-encoded (when
 * available) inside ephemeral `SECCAND|` lines so the host-side scanner can inspect and redact
 * them strictly in memory before discarding raw content.
 */
export function buildCollectorScript(config: PointSafeConfig): string {
  const paths = config.scanPaths.map((p) => `'${p.replace(/'/g, "'\\''")}'`).join(" ");
  const maxBytes = Math.max(1024, Math.floor(config.maxFileBytes));
  const maxFiles = Math.max(50, Math.floor(config.maxFiles));

  return `#!/bin/sh
set +e

b64() {
  if command -v base64 >/dev/null 2>&1; then
    base64 | tr -d '\\r\\n'
  else
    printf ''
  fi
}

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
  elif command -v sha1sum >/dev/null 2>&1; then
    sha1sum "$1" 2>/dev/null | awk '{print $1}'
  else
    printf 'unavailable'
  fi
}

echo "PS|HOST|$(hostname 2>/dev/null || printf unknown)"
OS_NAME=$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
[ -z "$OS_NAME" ] && OS_NAME=$(uname -s 2>/dev/null || printf unknown)
echo "PS|OS|$OS_NAME"
echo "PS|KERNEL|$(uname -r 2>/dev/null || printf unknown)"
echo "PS|ARCH|$(uname -m 2>/dev/null || printf unknown)"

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
  dpkg-query -W -f='PS|PKG|dpkg|\${Package}|\${Version}\\n' 2>/dev/null | head -n 1000
elif command -v apk >/dev/null 2>&1; then
  apk info -v 2>/dev/null | head -n 1000 | while IFS= read -r line; do
    [ -n "$line" ] && echo "PS|PKG|apk|$line|installed"
  done
elif command -v rpm >/dev/null 2>&1; then
  rpm -qa --qf 'PS|PKG|rpm|%{NAME}|%{VERSION}-%{RELEASE}\\n' 2>/dev/null | head -n 1000
fi

# --- Running processes & live env/cmdline ---
for piddir in /proc/[0-9]*; do
  [ -d "$piddir" ] || continue
  pid=\${piddir#/proc/}
  name=$(grep -m1 '^Name:' "$piddir/status" 2>/dev/null | awk '{print $2}')
  uid=$(grep -m1 '^Uid:' "$piddir/status" 2>/dev/null | awk '{print $2}')
  rss=$(grep -m1 '^VmRSS:' "$piddir/status" 2>/dev/null | awk '{print $2}')
  [ -z "$rss" ] && rss=0
  exe=$(readlink "$piddir/exe" 2>/dev/null || printf '')
  cmd=''
  if [ -r "$piddir/cmdline" ]; then
    cmd=$( { tr '\\0' ' ' < "$piddir/cmdline"; } 2>/dev/null | cut -c1-400)
  fi
  [ -z "$name" ] && continue
  cmd_b64=$(printf '%s' "$cmd" | b64)
  echo "PS|PROC|$pid|$name|\${uid:-0}|$rss|$exe|$cmd_b64"
  # Skip our own collector shell so env noise stays minimal
  if [ "$pid" != "$$" ] && [ -r "$piddir/environ" ]; then
    env_b64=$(head -c 32768 "$piddir/environ" 2>/dev/null | b64)
    [ -n "$env_b64" ] && echo "PS|SECCAND|proc-environ|pid=$pid:$name|$env_b64"
  fi
done

# --- Listening sockets from /proc/net ---
parse_proc_net() {
  proto="$1"
  file="/proc/net/$proto"
  [ -r "$file" ] || return
  tail -n +2 "$file" 2>/dev/null | while read -r _ local_addr _ state _; do
    if [ "$proto" = "tcp" ] || [ "$proto" = "tcp6" ]; then
      [ "$state" = "0A" ] || continue
    fi
    echo "PS|PORT|$proto|$local_addr"
  done
}
parse_proc_net tcp
parse_proc_net tcp6
parse_proc_net udp
parse_proc_net udp6

# --- Files, configs, sensitive artifacts ---
COUNT=0
for root in ${paths}; do
  [ -d "$root" ] || continue
  find "$root" -xdev -type f \\( -path '*/node_modules/*' -o -path '*/.git/objects/*' -o -path '/var/cache/*' \\) -prune -o -type f -print 2>/dev/null | while IFS= read -r f; do
    COUNT=$((COUNT + 1))
    [ "$COUNT" -gt ${maxFiles} ] && break
    size=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
    [ -z "$size" ] && continue
    mode=$(stat -c '%a' "$f" 2>/dev/null || ls -ld "$f" 2>/dev/null | awk '{print $1}')
    sha=$(hash_file "$f")
    echo "PS|FILE|$f|$size|\${mode:-unknown}|$sha"

    # Candidate secret / config files (bounded size)
    if [ "$size" -gt 0 ] && [ "$size" -le ${maxBytes} ]; then
      base=\${f##*/}
      case "$f" in
        *.env|*.env.*|*/.env|*/.env.*|*id_rsa*|*id_ed25519*|*id_ecdsa*|*.pem|*.key|*.p12|*.npmrc|*.pypirc|*.netrc|*credentials*|*secrets*|*.bash_history|*.zsh_history|*.ash_history|*/.aws/*|*/.kube/*|*/.docker/config.json|*/.ssh/*|/etc/*.conf|/etc/*.cfg|/etc/*.ini|/etc/*.json|/etc/*.yaml|/etc/*.yml|/etc/passwd|/etc/hosts|/etc/hostname|/etc/ssh/*|/app/*|/opt/*)
          if head -c 512 "$f" 2>/dev/null | LC_ALL=C grep -q '[^[:print:][:space:]]'; then
            : # Skip binary files
          else
            fb64=$(head -c ${maxBytes} "$f" 2>/dev/null | b64)
            [ -n "$fb64" ] && echo "PS|SECCAND|file|$f|\${mode:-unknown}|$fb64"
          fi
          ;;
      esac
    fi
  done
done

# --- SUID/SGID binaries ---
find /bin /sbin /usr/bin /usr/sbin /usr/local /opt /app -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | head -n 200 | while IFS= read -r s; do
  echo "PS|SUID|$s"
done

# --- SSH authorized_keys count ---
AK_COUNT=0
for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  if [ -f "$ak" ]; then
    n=$(grep -c -v '^\\s*\\(#\\|$\\)' "$ak" 2>/dev/null || echo 0)
    AK_COUNT=$((AK_COUNT + n))
  fi
done
echo "PS|AUTHKEYS|$AK_COUNT"

# --- Cron files ---
for cf in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
  [ -f "$cf" ] && echo "PS|CRON|$cf"
done

echo "PS|DONE|OK"
`;
}
