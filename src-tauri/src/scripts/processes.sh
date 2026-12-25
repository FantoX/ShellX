limit=__LIMIT__
sort_opt=__SORT__
format='pid=,ppid=,user=,stat=,pcpu=,pmem=,rss=,vsz=,etime=,comm=,args='
emit_ps() {
  awk -v limit="$limit" '
    BEGIN { count = 0; OFS = "	" }
    count < limit && $1 ~ /^[0-9]+$/ {
      args = "";
      for (i = 11; i <= NF; i++) {
        args = args (args == "" ? "" : " ") $i;
      }
      if (args == "") {
        args = $10;
      }
      gsub(/	/, " ", args);
      gsub(/\r/, " ", args);
      print $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, args;
      count++;
    }
  '
}
if command -v ps >/dev/null 2>&1; then
  if ps -eo "$format" --sort="$sort_opt" >/dev/null 2>&1; then
    ps -eo "$format" --sort="$sort_opt" | emit_ps
    exit 0
  fi
  if ps -eo "$format" >/dev/null 2>&1; then
    ps -eo "$format" | emit_ps
    exit 0
  fi
fi
if [ -d /proc ]; then
  for pid_dir in /proc/[0-9]*; do
    [ -d "$pid_dir" ] || continue
    pid=${pid_dir##*/}
    status_file="$pid_dir/status"
    [ -r "$status_file" ] || continue
    name=$(cat "$pid_dir/comm" 2>/dev/null || printf unknown)
    state=$(awk '/^State:/ { print $2; exit }' "$status_file" 2>/dev/null)
    ppid=$(awk '/^PPid:/ { print $2; exit }' "$status_file" 2>/dev/null)
    uid=$(awk '/^Uid:/ { print $2; exit }' "$status_file" 2>/dev/null)
    rss=$(awk '/^VmRSS:/ { print $2; exit }' "$status_file" 2>/dev/null)
    vsz=$(awk '/^VmSize:/ { print $2; exit }' "$status_file" 2>/dev/null)
    user=$uid
    if command -v getent >/dev/null 2>&1; then
      resolved=$(getent passwd "$uid" 2>/dev/null | awk -F: '{ print $1; exit }')
      [ -n "$resolved" ] && user=$resolved
    fi
    args=$(tr '\000' ' ' < "$pid_dir/cmdline" 2>/dev/null)
    [ -n "$args" ] || args="[$name]"
    printf "%s	%s	%s	%s	0	0	%s	%s	-	%s	%s
" "$pid" "${ppid:-0}" "${user:-unknown}" "${state:-?}" "${rss:-0}" "${vsz:-0}" "$name" "$args"
  done | sort -t "$(printf '	')" -k7,7nr | awk -F '	' -v limit="$limit" 'NR <= limit { print }'
  exit 0
fi
printf "No compatible ps command or /proc filesystem was found.\n" >&2
exit 127
