#!/bin/bash
set +e

for port in 1080 10808 8388; do
  pid=$(ss -lntup | awk -v suffix=":$port " '$0 ~ suffix {if (match($0, /pid=[0-9]+/)) print substr($0, RSTART + 4, RLENGTH - 4); exit}')
  echo "PORT:$port PID:${pid:-none}"
  if [ -n "$pid" ]; then
    ps -p "$pid" -o pid,ppid,user,lstart,args
    tr '\0' '\n' < "/proc/$pid/environ" | sed -E 's/=.*/=<redacted>/' | sort
    unit=$(ps -p "$pid" -o unit=)
    echo "UNIT:${unit:-none}"
  fi
done
