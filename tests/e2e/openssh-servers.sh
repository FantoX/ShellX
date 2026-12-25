#!/bin/sh
# Starts real SSH servers for openssh.mjs and prints how to reach
# them. It creates users, so run it as root on a throwaway Linux only. Needs
# openssh-server, and dropbear for the fourth server.
set -eu
dir=/tmp/shellx-test-servers
mkdir -p "$dir" /run/sshd
chmod 755 "$dir"
for user in sx-one sx-two sx-three; do
  shell=/bin/bash
  [ "$user" = sx-three ] && shell=/bin/sh
  id "$user" >/dev/null 2>&1 || useradd -m -s "$shell" "$user"
  echo "$user:Fixture-only-1" | chpasswd
done
[ -f "$dir/login" ] || ssh-keygen -q -t ed25519 -N 'key-secret' -C '' -f "$dir/login"
install -d -m 700 -o sx-one -g sx-one /home/sx-one/.ssh
install -m 600 -o sx-one -g sx-one "$dir/login.pub" /home/sx-one/.ssh/authorized_keys

start() { # name port key-type options...
  name=$1 port=$2 type=$3
  shift 3
  [ -f "$dir/$name" ] || ssh-keygen -q -t "$type" -N '' -f "$dir/$name"
  [ -f "$dir/$name.pid" ] && kill "$(cat "$dir/$name.pid")" 2>/dev/null || true
  /usr/sbin/sshd -f /dev/null -h "$dir/$name" -o Port="$port" -o PidFile="$dir/$name.pid" -o UsePAM=no "$@"
}
start one 2201 ed25519 -o 'Subsystem=sftp internal-sftp'
start two 2202 ecdsa -o 'Subsystem=sftp /usr/lib/openssh/sftp-server'
start three 2203 rsa
dropbear=false
if command -v dropbear >/dev/null; then
  [ -f "$dir/four" ] || dropbearkey -t ed25519 -f "$dir/four" >/dev/null 2>&1
  [ -f "$dir/four.pid" ] && kill "$(cat "$dir/four.pid")" 2>/dev/null || true
  dropbear -p 2204 -r "$dir/four" -P "$dir/four.pid"
  dropbear=true
fi
key=$(awk '{printf "%s\\n", $0}' "$dir/login")
printf '%s\n' "{\"password\":\"Fixture-only-1\",\"passphrase\":\"key-secret\",\"dropbear\":$dropbear,\"privateKey\":\"$key\"}"
