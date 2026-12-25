hostname_value=$(hostname 2>/dev/null || printf unknown)
printf "hostname=%s\n" "$hostname_value"
if read uptime_seconds _ < /proc/uptime 2>/dev/null; then printf "uptimeSeconds=%s\n" "$uptime_seconds"; fi
if read load1 load5 load15 _ < /proc/loadavg 2>/dev/null; then printf "load1=%s\nload5=%s\nload15=%s\n" "$load1" "$load5" "$load15"; fi
cpu_count=$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 1)
case "$cpu_count" in ""|*[!0-9]*) cpu_count=1 ;; esac
printf "cpuCount=%s\n" "$cpu_count"
if read cpu_label cpu_user cpu_nice cpu_system cpu_idle cpu_iowait cpu_irq cpu_softirq cpu_steal _ < /proc/stat 2>/dev/null; then
  printf "cpuUser=%s\ncpuNice=%s\ncpuSystem=%s\ncpuIdle=%s\ncpuIowait=%s\ncpuIrq=%s\ncpuSoftirq=%s\ncpuSteal=%s\n" "$cpu_user" "$cpu_nice" "$cpu_system" "$cpu_idle" "$cpu_iowait" "$cpu_irq" "$cpu_softirq" "$cpu_steal"
fi
memTotal=0; memAvailable=0; memFree=0; swapTotal=0; swapFree=0
while read key value _; do
  key=${key%:}
  case "$key" in
    MemTotal) memTotal=$value ;;
    MemAvailable) memAvailable=$value ;;
    MemFree) memFree=$value ;;
    SwapTotal) swapTotal=$value ;;
    SwapFree) swapFree=$value ;;
  esac
done < /proc/meminfo 2>/dev/null
printf "memTotalKb=%s\nmemAvailableKb=%s\nmemFreeKb=%s\nswapTotalKb=%s\nswapFreeKb=%s\n" "$memTotal" "$memAvailable" "$memFree" "$swapTotal" "$swapFree"
df -Pk / 2>/dev/null | {
  read _
  if read _ diskBlocks diskUsed _ diskPercent _; then
    case "$diskPercent" in *%) diskPercent=${diskPercent%?} ;; esac
    printf "diskRootBlocksKb=%s\ndiskRootUsedKb=%s\ndiskRootPercent=%s\n" "$diskBlocks" "$diskUsed" "$diskPercent"
  fi
}
networkRxBytes=0; networkTxBytes=0; networkInterfaceCount=0
while IFS= read -r netLine; do
  case "$netLine" in
    *:*)
      iface=${netLine%%:*}
      set -- $iface
      iface=$1
      netData=${netLine#*:}
      set -- $netData
      if [ -n "$iface" ] && [ "$iface" != "lo" ]; then
        networkRxBytes=$((networkRxBytes + ${1:-0}))
        networkTxBytes=$((networkTxBytes + ${9:-0}))
        networkInterfaceCount=$((networkInterfaceCount + 1))
      fi
    ;;
  esac
done < /proc/net/dev 2>/dev/null
processCount=0
for pid_dir in /proc/[0-9]*; do [ -d "$pid_dir" ] && processCount=$((processCount + 1)); done
loggedInUsers=0
if command -v who >/dev/null 2>&1; then set -- $(who 2>/dev/null | wc -l); loggedInUsers=${1:-0}; fi
printf "processCount=%s\nloggedInUsers=%s\nnetworkRxBytes=%s\nnetworkTxBytes=%s\nnetworkInterfaceCount=%s\n" "$processCount" "$loggedInUsers" "$networkRxBytes" "$networkTxBytes" "$networkInterfaceCount"
