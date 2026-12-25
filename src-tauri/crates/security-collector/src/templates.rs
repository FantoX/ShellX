// The scripts that collect the evidence. The builder functions replace the placeholders.

pub const UNIX_TEMPLATE: &str = r####"set +e
export LC_ALL=C
sx_mode=@@SX_MODE_QUOTED@@
sx_include_udp=@@SX_INCLUDE_UDP@@
sx_active_ports=@@SX_ACTIVE_PORTS_QUOTED@@
sx_target_host=@@SX_TARGET_HOST_QUOTED@@
sx_section() { printf '\n__SHELLX_SECURITY_SECTION__:%s\n' "$1"; }
sx_status() { printf '__SHELLX_SECURITY_STATUS__:%s\n' "$1"; }
sx_clean_one() { head -n 1 | tr '\t\r\n' '   ' | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//'; }
sx_probe_tcp() {
  sx_host="$1"
  sx_port="$2"
  if command -v nc >/dev/null 2>&1; then
    nc -z -w 1 "$sx_host" "$sx_port" >/dev/null 2>&1
    return $?
  fi
  if command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then
    timeout 1 bash -lc 'cat < /dev/null > /dev/tcp/$1/$2' _ "$sx_host" "$sx_port" >/dev/null 2>&1
    return $?
  fi
  sx_python=$(command -v python3 2>/dev/null || command -v python 2>/dev/null)
  if [ -n "$sx_python" ]; then
    "$sx_python" -c 'import socket,sys; s=socket.socket(); s.settimeout(float(sys.argv[3])); code=s.connect_ex((sys.argv[1], int(sys.argv[2]))); s.close(); sys.exit(0 if code == 0 else 1)' "$sx_host" "$sx_port" "0.8" >/dev/null 2>&1
    return $?
  fi
  return 2
}
sx_scan_hosts() {
  printf '%s\n' "127.0.0.1"
  case "$sx_target_host" in
    ""|"localhost"|127.*|"0.0.0.0"|"::"|"::1") ;;
    *) printf '%s\n' "$sx_target_host" ;;
  esac
}

sx_section identity
sx_status available
printf 'hostname\t'; (hostname -f 2>/dev/null || hostname 2>/dev/null || uname -n 2>/dev/null || printf unknown) | sx_clean_one; printf '\n'
printf 'os\t'
if [ -r /etc/os-release ]; then
  sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"' | sx_clean_one
elif command -v sw_vers >/dev/null 2>&1; then
  sw_vers -productName 2>/dev/null | tr '\n' ' '; sw_vers -productVersion 2>/dev/null | sx_clean_one
else
  uname -s 2>/dev/null | sx_clean_one
fi
printf '\n'
printf 'kernel\t'; uname -sr 2>/dev/null | sx_clean_one; printf '\n'
printf 'arch\t'; uname -m 2>/dev/null | sx_clean_one; printf '\n'

sx_section listeners
if command -v ss >/dev/null 2>&1; then
  # With one protocol alone, ss leaves out the column that names it.
  if sx_listeners=$(ss -H -lntup 2>/dev/null); then
    sx_status ss
    printf '%s\n' "$sx_listeners" | awk -v udp="$sx_include_udp" 'NF >= 5 && (udp == 1 || $1 ~ /^tcp/) {
      process=""
      for (i=7; i<=NF; i++) process=process (process=="" ? "" : " ") $i
      print $1 "\t" $5 "\t" process
    }' | head -n 4000
  else
    sx_status unavailable
  fi
elif command -v netstat >/dev/null 2>&1 && netstat -lnt 2>/dev/null >/dev/null; then
  sx_status netstat
  if [ "$sx_include_udp" = "1" ]; then sx_netstat_opts="-lntup"; else sx_netstat_opts="-lntp"; fi
  netstat $sx_netstat_opts 2>/dev/null | awk 'NR > 2 {print $1 "\t" $4 "\t" $7}' | head -n 4000
elif command -v lsof >/dev/null 2>&1; then
  sx_status lsof
  lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 {print "tcp\t" $9 "\t" $1 "/" $2}' | head -n 4000
elif command -v netstat >/dev/null 2>&1; then
  sx_status netstat
  netstat -an -p tcp 2>/dev/null | awk '/LISTEN/ {print "tcp\t" $4 "\t"}' | head -n 4000
  if [ "$sx_include_udp" = "1" ]; then netstat -an -p udp 2>/dev/null | awk 'NR > 2 {print "udp\t" $4 "\t"}' | head -n 1000; fi
else
  sx_status unavailable
fi

sx_section active-scan
if command -v nc >/dev/null 2>&1 || { command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; } || command -v python3 >/dev/null 2>&1 || command -v python >/dev/null 2>&1; then
  sx_status active-tcp-connect
  sx_scan_hosts | while IFS= read -r sx_host; do
    [ -n "$sx_host" ] || continue
    for sx_port in $sx_active_ports; do
      if sx_probe_tcp "$sx_host" "$sx_port"; then
        printf 'tcp\t%s\t%s\topen\tactive-connect\n' "$sx_host" "$sx_port"
      fi
    done
  done
else
  sx_status unavailable
fi

sx_section ssh
sx_sshd=$(command -v sshd 2>/dev/null)
if [ -z "$sx_sshd" ] && [ -x /usr/sbin/sshd ]; then sx_sshd=/usr/sbin/sshd; fi
sx_ssh_facts() {
  awk -v src="$1" '
    tolower($1) == "match" {exit}
    tolower($1) ~ /^(@@SX_POLICY_KEYS@@)$/ {
      key=$1; $1=""; sub(/^[[:space:]]+/, "", $0)
      print key "\t" $0 "\t" src
    }
  '
}
if [ -n "$sx_sshd" ] && sx_ssh_dump=$("$sx_sshd" -G 2>/dev/null) && [ -n "$sx_ssh_dump" ]; then
  sx_status 'sshd -G'
  printf '%s\n' "$sx_ssh_dump" | sx_ssh_facts 'sshd -G'
elif [ -n "$sx_sshd" ] && sx_ssh_dump=$("$sx_sshd" -T 2>/dev/null) && [ -n "$sx_ssh_dump" ]; then
  sx_status 'sshd -T'
  printf '%s\n' "$sx_ssh_dump" | sx_ssh_facts 'sshd -T'
elif [ -r /etc/ssh/sshd_config ]; then
  sx_status 'declared configuration'
  sx_ssh_facts /etc/ssh/sshd_config < /etc/ssh/sshd_config
else
  sx_status unavailable
fi

sx_section hardening
if [ "$(uname -s 2>/dev/null)" = Linux ]; then
  sx_hardening_read=0
  for key in randomize_va_space dmesg_restrict yama/ptrace_scope; do
    path="/proc/sys/kernel/$key"
    if [ -r "$path" ] && read -r value < "$path"; then
      name=$(printf '%s' "$key" | tr '/' '.')
      printf 'kernel.%s\t%s\t%s\n' "$name" "$value" "$path"
      sx_hardening_read=$((sx_hardening_read + 1))
    fi
  done
  case "$sx_hardening_read" in
    3) sx_status /proc/sys/kernel ;;
    0) sx_status unavailable ;;
    *) sx_status partial ;;
  esac
else
  sx_status skipped
fi

sx_section packages
if [ "$sx_mode" = "quick" ]; then
  sx_status skipped
elif command -v apt >/dev/null 2>&1; then
  if sx_apt=$(apt list --upgradable 2>/dev/null); then
    sx_status apt
    printf 'manager\tapt\n'
    printf '%s\n' "$sx_apt" | awk 'NR > 1 && $1 ~ /\// {
      split($1, entry, "/")
      kind=(entry[2] ~ /-security(,|$)/ ? "security-update" : "update")
      current=(match($0, /\[upgradable from: [^]]+\]/) ? substr($0, RSTART + 18, RLENGTH - 19) : "")
      print kind "\tapt\t" entry[1] "\t" current "\t" $2
    }' | head -n 1000
  else
    sx_status unavailable
  fi
elif command -v dnf >/dev/null 2>&1; then
  sx_status dnf
  printf 'manager\tdnf\n'
  dnf -q check-update 2>/dev/null | awk '/^[A-Za-z0-9_.:+-]+[.][^[:space:]]+[[:space:]]+/ {print "update\tdnf\t" $1 "\t\t" $2}' | head -n 1000
elif command -v yum >/dev/null 2>&1; then
  sx_status yum
  printf 'manager\tyum\n'
  yum -q check-update 2>/dev/null | awk '/^[A-Za-z0-9_.:+-]+[.][^[:space:]]+[[:space:]]+/ {print "update\tyum\t" $1 "\t\t" $2}' | head -n 1000
elif command -v zypper >/dev/null 2>&1; then
  sx_status zypper
  printf 'manager\tzypper\n'
  zypper --non-interactive list-updates 2>/dev/null | awk -F'|' 'NR > 4 {gsub(/^ +| +$/, "", $3); gsub(/^ +| +$/, "", $5); if ($3 != "") print "update\tzypper\t" $3 "\t\t" $5}' | head -n 1000
elif command -v apk >/dev/null 2>&1; then
  sx_status apk
  printf 'manager\tapk\n'
  apk version -l '<' 2>/dev/null | awk '{print "update\tapk\t" $1 "\t\t" $NF}' | head -n 1000
elif command -v pacman >/dev/null 2>&1; then
  sx_status pacman
  printf 'manager\tpacman\n'
  pacman -Qu 2>/dev/null | awk '{print "update\tpacman\t" $1 "\t" $2 "\t" $4}' | head -n 1000
elif command -v brew >/dev/null 2>&1; then
  sx_status brew
  printf 'manager\tbrew\n'
  brew outdated --verbose 2>/dev/null | awk '{print "update\tbrew\t" $1 "\t" $2 "\t" $3}' | head -n 1000
else
  sx_status unavailable
fi

sx_section firewall
sx_fw_seen=0
if command -v ufw >/dev/null 2>&1; then
  sx_fw_seen=1
  sx_ufw=$(ufw status 2>/dev/null | head -n 1 | sed 's/Status: //I')
  printf 'ufw\t%s\t%s\n' "$sx_ufw" "$sx_ufw"
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  sx_fw_seen=1
  sx_firewalld=$(firewall-cmd --state 2>/dev/null)
  printf 'firewalld\t%s\t%s\n' "$sx_firewalld" "$sx_firewalld"
fi
if command -v nft >/dev/null 2>&1; then
  sx_fw_seen=1
  sx_rules=$(nft list ruleset 2>/dev/null | wc -l | awk '{print $1}')
  if [ "${sx_rules:-0}" -gt 0 ]; then printf 'nftables\tpartial\t%s ruleset lines; policy not evaluated\n' "$sx_rules"; else printf 'nftables\tunknown\tno readable ruleset\n'; fi
fi
if command -v iptables >/dev/null 2>&1; then
  sx_fw_seen=1
  sx_input=$(iptables -S INPUT 2>/dev/null)
  if printf '%s\n' "$sx_input" | grep -Eq '^-P INPUT (DROP|REJECT)$'; then
    printf 'iptables\tenabled\tIPv4 INPUT policy blocks unmatched traffic\n'
  elif printf '%s\n' "$sx_input" | grep -Eq '^-A INPUT '; then
    printf 'iptables\tpartial\tIPv4 INPUT rules present; policy not evaluated\n'
  else
    printf 'iptables\tunknown\tno restrictive IPv4 INPUT rules confirmed\n'
  fi
fi
if command -v pfctl >/dev/null 2>&1; then
  sx_fw_seen=1
  sx_pf=$(pfctl -s info 2>/dev/null | awk -F: '/Status:/ {gsub(/^ +| +$/, "", $2); print $2; exit}')
  printf 'pf\t%s\t%s\n' "${sx_pf:-unknown}" "${sx_pf:-unknown}"
fi
if [ "$sx_fw_seen" = "0" ]; then sx_status unavailable; else sx_status available; fi

sx_section tls
if [ "$sx_mode" = "deep" ] && command -v openssl >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
  sx_status openssl
  for port in 443 8443 9443 6443; do
    cert=$(timeout 4 sh -c "echo | openssl s_client -connect 127.0.0.1:$port -servername localhost 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null")
    if [ -n "$cert" ]; then
      subject=$(printf '%s\n' "$cert" | sed -n 's/^subject=//p' | sx_clean_one)
      issuer=$(printf '%s\n' "$cert" | sed -n 's/^issuer=//p' | sx_clean_one)
      not_before=$(printf '%s\n' "$cert" | sed -n 's/^notBefore=//p' | sx_clean_one)
      not_after=$(printf '%s\n' "$cert" | sed -n 's/^notAfter=//p' | sx_clean_one)
      printf '%s\t%s\t%s\t%s\t%s\n' "$port" "$subject" "$issuer" "$not_before" "$not_after"
    fi
  done
else
  sx_status skipped
fi
exit 0"####;

pub const WINDOWS_TEMPLATE: &str = r####"$ErrorActionPreference = 'SilentlyContinue'
$mode = '@@SX_MODE@@'
$includeUdp = @@SX_INCLUDE_UDP@@
$activePorts = @(@@SX_ACTIVE_PORTS@@)
$targetHost = '@@SX_TARGET_HOST@@'
$tab = [char]9
function sx_section([string]$name) { Write-Output ""; Write-Output "__SHELLX_SECURITY_SECTION__:$name" }
function sx_status([string]$status) { Write-Output "__SHELLX_SECURITY_STATUS__:$status" }
function sx_clean([object]$value) { if ($null -eq $value) { return "" }; return ([string]$value -replace "[\t\r\n]+", " ").Trim() }
function sx_endpoint([string]$address, [int]$port) {
  if ($address -match ":") { return "[$address]:$port" }
  if ([string]::IsNullOrWhiteSpace($address)) { return "*:$port" }
  return ([string]$address + ":" + [string]$port)
}
function sx_scan_hosts {
  Write-Output "127.0.0.1"
  if (-not [string]::IsNullOrWhiteSpace($targetHost) -and $targetHost -notmatch "^(localhost|127\.|0\.0\.0\.0|::|::1)$") {
    Write-Output $targetHost
  }
}
function sx_probe_tcp([string]$hostName, [int]$port, [int]$timeoutMs) {
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $async = $client.BeginConnect($hostName, $port, $null, $null)
    if (-not $async.AsyncWaitHandle.WaitOne($timeoutMs, $false)) { return $false }
    $client.EndConnect($async)
    return $client.Connected
  } catch {
    return $false
  } finally {
    $client.Close()
  }
}

sx_section identity
sx_status available
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
Write-Output ("hostname" + $tab + (sx_clean $env:COMPUTERNAME))
Write-Output ("os" + $tab + (sx_clean $os.Caption) + " " + (sx_clean $os.Version))
Write-Output ("kernel" + $tab + (sx_clean $os.BuildNumber))
Write-Output ("arch" + $tab + (sx_clean $cs.SystemType))

sx_section listeners
$tcp = Get-NetTCPConnection -State Listen
if ($null -ne $tcp) {
  sx_status Get-NetTCPConnection
  foreach ($row in $tcp) {
    $proc = Get-Process -Id $row.OwningProcess
    $name = if ($proc) { (sx_clean $proc.ProcessName) + "/" + $row.OwningProcess } else { "/" + $row.OwningProcess }
    Write-Output ("tcp" + $tab + (sx_endpoint $row.LocalAddress $row.LocalPort) + $tab + $name)
  }
  if ($includeUdp) {
    foreach ($row in Get-NetUDPEndpoint) {
      $proc = Get-Process -Id $row.OwningProcess
      $name = if ($proc) { (sx_clean $proc.ProcessName) + "/" + $row.OwningProcess } else { "/" + $row.OwningProcess }
      Write-Output ("udp" + $tab + (sx_endpoint $row.LocalAddress $row.LocalPort) + $tab + $name)
    }
  }
} else {
  sx_status netstat
  netstat -ano -p tcp | Select-String "LISTENING" | ForEach-Object {
    $parts = ($_ -replace "^\s+", "") -split "\s+"
    if ($parts.Length -ge 5) { Write-Output ("tcp" + $tab + $parts[1] + $tab + "/" + $parts[4]) }
  }
}

sx_section active-scan
sx_status active-tcp-connect
foreach ($hostName in $(sx_scan_hosts)) {
  foreach ($port in $activePorts) {
    if (sx_probe_tcp $hostName ([int]$port) 800) {
      Write-Output ("tcp" + $tab + (sx_clean $hostName) + $tab + $port + $tab + "open" + $tab + "active-connect")
    }
  }
}

sx_section ssh
function sx_ssh_facts($lines, [string]$source) {
  foreach ($line in $lines) {
    $parts = ([string]$line).Trim() -split "\s+", 2
    if ($parts[0] -eq 'Match') { break }
    if ($parts.Length -eq 2 -and $parts[0] -match "^(@@SX_POLICY_KEYS@@)$") {
      Write-Output ($parts[0] + $tab + (sx_clean $parts[1]) + $tab + $source)
    }
  }
}
$sshd = Get-Command sshd.exe -CommandType Application | Select-Object -First 1
$sshDump = @()
if ($sshd) {
  $sshDump = @(& $sshd.Source -T 2>$null)
  if ($LASTEXITCODE -ne 0) { $sshDump = @() }
}
$sshFile = "$env:ProgramData\ssh\sshd_config"
if ($sshDump.Count -gt 0) {
  sx_status 'sshd -T'
  sx_ssh_facts $sshDump 'sshd -T'
} elseif (Test-Path -LiteralPath $sshFile) {
  sx_status 'declared configuration'
  sx_ssh_facts (Get-Content -LiteralPath $sshFile) $sshFile
} else {
  sx_status unavailable
}

sx_section hardening
sx_status skipped

sx_section packages
sx_status windows-hotfix
Write-Output ("manager" + $tab + "windows-hotfix")
$lastHotFix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($lastHotFix) { Write-Output ("last-hotfix" + $tab + "windows-hotfix" + $tab + (sx_clean $lastHotFix.HotFixID) + $tab + $tab + (sx_clean $lastHotFix.InstalledOn)) }

sx_section firewall
$profiles = Get-NetFirewallProfile
if ($profiles) {
  sx_status Get-NetFirewallProfile
  foreach ($profile in $profiles) {
    $state = if ($profile.Enabled) { "enabled" } else { "disabled" }
    Write-Output ("windows-" + (sx_clean $profile.Name) + $tab + $state + $tab + "DefaultInbound=" + (sx_clean $profile.DefaultInboundAction))
  }
} else {
  sx_status unavailable
}

sx_section tls
sx_status skipped"####;
