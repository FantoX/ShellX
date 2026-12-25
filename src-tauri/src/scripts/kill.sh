pid=__PID__
signal=__SIGNAL__
if [ "$pid" -le 1 ]; then
  printf "Refusing to signal protected PID %s.\n" "$pid" >&2
  exit 2
fi
if ! kill -0 "$pid" 2>/dev/null; then
  printf "PID %s is not running or current user has no permission.\n" "$pid" >&2
  exit 1
fi
if kill -s "$signal" "$pid" 2>/dev/null || kill "-$signal" "$pid" 2>/dev/null; then
  sleep 0.2
  if kill -0 "$pid" 2>/dev/null; then
    printf "Signal %s sent to PID %s.\n" "$signal" "$pid"
  else
    printf "PID %s exited after %s.\n" "$pid" "$signal"
  fi
  exit 0
fi
printf "Could not send %s to PID %s.\n" "$signal" "$pid" >&2
exit 1
