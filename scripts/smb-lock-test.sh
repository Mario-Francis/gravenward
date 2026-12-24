#!/usr/bin/env bash
# T21: the audit lock and the owner record (AUD-13, section 7.5) on SMB (cifs) mounts. Linux only, with sudo, Samba and
# cifs-utils. bash 3.2 or later, curl and python3. The usage text below is the documentation.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/smb-lock-test.sh [--gateway-dll <path>] [--cli-dll <path>]

Tests that two gateways never write one audit chain when their audit folder is on one Samba share, served on
127.0.0.1 and mounted twice through cifs as two hosts would mount it (AUD-13, section 7.5). Operating-system locks may
not reach across SMB clients, so the gateway also keeps the owner record, gravenward.owner. Needs root through sudo
(passwordless when not run as root), Samba (smbd, smbpasswd) and cifs-utils (mount.cifs), which it does not install,
and the Release builds of the gateway and the CLI. Nothing is changed or rebuilt.

It starts its own smbd, with its own configuration, user database and share in a temporary folder, on port 4450 (so
that a system smbd on 445 is left alone), and adds the Samba user for the current Unix user with a random password.
It mounts the share several times, each with vers=3.1.1,nosharesock and its own session:

  brl A, brl B      default locking (as Azure Files is mounted): flock is sent to the server as a byte-range lock
  nobrl A, nobrl B  nobrl: locks stay in this machine's kernel, per mount
  two more pairs    a share with oplocks and leases off, and the default share with cache=none

First a python3 probe (flock, POSIX and OFD locks) shows what the kernel itself answers, by errno name: a holder on
mount A, a second open of the file in the holder (as the gateway's own check does), and another process on A and on
B. The probes only report.

Then it runs the built gateway (dotnet Gravenward.Gateway.dll) with a public-only policy, telemetry off and
GRAVENWARD_AUDIT_DIR on the brl mounts, one folder of the share through both, each instance on its own ports, and
checks, with the owner record's stale time of 30 s and the takeover's 10 s:

  1. A on mount A is ready; B on mount B is never ready over 50 s while A runs, and A stays ready. B's log says what
     kept it not ready (the lock, if it reached across the mounts, or the owner record): either passes AUD-13.
  2. After a kill -9 of A, B is ready within 60 s, and not sooner than 33 s: it waited for A's record to go stale
     (30 s from the last change it saw, which A made up to 5 s before the kill) and read it back (10 s), less 2 s
     for the polls and the cifs attribute cache.
  3. A paused holder fences itself: A2 starts on mount A, B is stopped with SIGSTOP until A2 has taken over (more
     than 30 s), then continued with SIGCONT and sent requests. 15 s later B is still running and not ready, has
     logged that it stopped writing (audit_owner_lost, and no audit_failed: it is not failed for good) and waits for
     A2's record as a starting gateway does (audit_owner_held_elsewhere again), nothing was written after A2 took
     over, and A2 is still ready. This needs the lock not to reach across the mounts (the paused B would keep it, and
     A2 could never take over), so it first checks that in step 1 B got past the lock and waited for the owner
     record.
  4. The fenced B takes over by itself: A2 exits 0 after SIGTERM, which removes its record, and B, still running
     and never restarted, is ready within 45 s, sooner than a stale record would allow (30 s), as it finds no record
     and creates its own. It logged audit_owner_rejoined, the chain grew by exactly two entries and ends in A2's
     gateway_stop and then B's gateway_start, and gravenward verify passes on the folder.
  5. Two starters racing on a stale record leave one writer: after a kill -9 of B, C (mount A) and D (mount B) start
     at once; one is ready within 90 s, and 20 s later exactly one of them is ready.
  6. A clean stop removes the record: the one that is ready exits 0 after SIGTERM and gravenward.owner is gone; E on
     mount B is then ready within 20 s.
  7. A clean stop with two waiters on different mounts leaves one writer: F (mount A) and G (mount B) start while E
     runs and are not ready; E exits 0 after SIGTERM; one of F and G is ready within 20 s, and 15 s later exactly
     one is. The other is killed, and the one that is ready exits 0 after SIGTERM.
  8. gravenward verify (the CLI) checks the folder: it exits 0 (so no bad_json and no break in the chain), and the
     chain holds one chain_start, seven gateway_start entries (A, B, A2, B again, the winners of 5 and 7, and E) and
     four gateway_stop entries (A2, those winners and E), so neither the paused B while A2 held the folder nor the
     losers of 5 and 7 wrote anything.

Then the gateways' logs, the CLI's report and a SUMMARY block.

  --gateway-dll <path>  The gateway to run; default src/Gravenward.Gateway/bin/Release/net10.0/Gravenward.Gateway.dll.
  --cli-dll <path>      The CLI for gravenward verify; default src/Gravenward.Cli/bin/Release/net10.0/gravenward.dll.
  --help                Print this help.

Exit codes: 0 every gateway check passed; 1 a gateway check failed (the SUMMARY block says which); 2 usage or setup
error, such as no sudo, a missing build or a share that does not mount. Everything it started is stopped, unmounted
and removed at exit.
EOF
}

usage_error() {
  echo "smb-lock-test: $1 (see 'scripts/smb-lock-test.sh --help')" >&2
  exit 2
}

setup_error() {
  echo "smb-lock-test: $1" >&2
  exit 2
}

gateway_dll=
cli_dll=
while [ $# -gt 0 ]; do
  case $1 in
    --help)
      usage
      exit 0
      ;;
    --gateway-dll | --cli-dll)
      if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#--}" != "$2" ]; then
        usage_error "$1 needs a value"
      fi
      if [ "$1" = --gateway-dll ]; then
        gateway_dll=$2
      else
        cli_dll=$2
      fi
      shift 2
      ;;
    *)
      usage_error "unknown argument '$1'"
      ;;
  esac
done

[ "$(uname -s)" = Linux ] || setup_error "cifs mounts need Linux"
root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." > /dev/null && pwd -P)
if [ -z "$gateway_dll" ]; then
  gateway_dll=$root/src/Gravenward.Gateway/bin/Release/net10.0/Gravenward.Gateway.dll
fi
[ -f "$gateway_dll" ] || setup_error "$gateway_dll is missing: build the gateway first (Release)"
if [ -z "$cli_dll" ]; then
  cli_dll=$root/src/Gravenward.Cli/bin/Release/net10.0/gravenward.dll
fi
[ -f "$cli_dll" ] || setup_error "$cli_dll is missing: build the CLI first (Release)"
for tool in dotnet curl python3; do
  command -v "$tool" > /dev/null || setup_error "$tool is not on the PATH"
done

# as_root <command>...: runs it as root, through sudo unless already root. Never asks for a password.
as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo -n "$@"
  fi
}
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo > /dev/null || setup_error "needs root: run as root or with sudo installed"
  sudo -n true 2> /dev/null || setup_error "needs passwordless sudo"
fi
for tool in smbd smbpasswd mount.cifs; do
  as_root sh -c "command -v $tool" > /dev/null || setup_error "$tool is missing: install samba and cifs-utils"
done

# The gateway gets only the settings below: none of the caller's GRAVENWARD_ or OTEL_ variables, and telemetry off.
for name in $(env | sed -n 's/^\(GRAVENWARD_[A-Za-z0-9_]*\)=.*/\1/p; s/^\(OTEL_[A-Za-z0-9_]*\)=.*/\1/p'); do
  unset "$name"
done
export OTEL_SDK_DISABLED=true

uid=$(id -u)
gid=$(id -g)
smb_user=$(id -un)
smb_port=4450
# Letters and digits only, so that it cannot break the mount options. Used for this run's throwaway share only.
smb_password=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/gravenward-smb.XXXXXX") || setup_error "cannot make a temporary folder"
samba=$work/samba
share=$work/share
conf=$work/smb.conf
mounts=
gateway_pids=
probe_pids=
smbd_started=false

# shellcheck disable=SC2329 # invoked by the EXIT trap below
cleanup() {
  local code=$? pid mount pids
  set +e
  for pid in $gateway_pids $probe_pids; do
    kill -KILL "$pid" 2> /dev/null
    wait "$pid" 2> /dev/null
  done
  for mount in $mounts; do
    as_root umount "$mount" 2> /dev/null || as_root umount -l "$mount" 2> /dev/null \
      || echo "smb-lock-test: could not unmount $mount" >&2
  done
  if $smbd_started; then
    # pgrep runs as this user, so that it cannot match its own sudo; the configuration path is only in this run's smbd.
    pids=$(pgrep -f -- "$conf")
    if [ -n "$pids" ]; then
      # shellcheck disable=SC2086 # one argument per process ID
      as_root kill -TERM $pids 2> /dev/null
      sleep 1
      pids=$(pgrep -f -- "$conf")
      if [ -n "$pids" ]; then
        # shellcheck disable=SC2086 # as above
        as_root kill -KILL $pids 2> /dev/null
      fi
    fi
  fi
  as_root rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

# --- Samba: its own configuration, user database, share and port, all in $work. Its state folders belong to root, as
# smbd expects; the share belongs to this user, whom Samba acts as there.
as_root mkdir -p "$samba/lock" "$samba/state" "$samba/cache" "$samba/run" "$samba/ncalrpc" "$samba/bind-dns" \
  "$samba/log" || setup_error "cannot make the Samba folders"
as_root mkdir -p -m 0700 "$samba/private" || setup_error "cannot make the Samba folders"
mkdir -p "$share/probe-brl" "$share/probe-nobrl" "$share/probe-nolease" "$share/probe-nocache" "$share/brl"
cat > "$conf" <<EOF
[global]
  server role = standalone server
  smb ports = $smb_port
  interfaces = 127.0.0.1
  bind interfaces only = yes
  passdb backend = tdbsam:$samba/private/passdb.tdb
  private dir = $samba/private
  lock directory = $samba/lock
  state directory = $samba/state
  cache directory = $samba/cache
  pid directory = $samba/run
  ncalrpc dir = $samba/ncalrpc
  binddns dir = $samba/bind-dns
  log file = $samba/log/smbd.log
  max log size = 0
  log level = 1
  map to guest = never
  load printers = no
  printing = bsd
  printcap name = /dev/null
  disable spoolss = yes

[audit]
  path = $share
  read only = no
  valid users = $smb_user
  force user = $smb_user

[audit-nolease]
  path = $share
  read only = no
  valid users = $smb_user
  force user = $smb_user
  oplocks = no
  level2 oplocks = no
  smb2 leases = no
  kernel oplocks = no
EOF

printf '%s\n%s\n' "$smb_password" "$smb_password" | as_root smbpasswd -c "$conf" -s -a "$smb_user" > /dev/null \
  || setup_error "smbpasswd could not add the Samba user $smb_user"
smbd_started=true
as_root smbd -D -s "$conf" || setup_error "smbd did not start"
listening=false
for _ in $(seq 1 50); do
  if python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' \
    "$smb_port" 2> /dev/null; then
    listening=true
    break
  fi
  sleep 0.2
done
if ! $listening; then
  as_root cat "$samba/log/smbd.log" >&2 || true
  setup_error "smbd is not listening on 127.0.0.1:$smb_port after 10 s"
fi

# mount_share <mount point> [<more options> [<share>]]
mount_share() {
  local options
  options="port=$smb_port,vers=3.1.1,nosharesock,username=$smb_user,password=$smb_password,uid=$uid,gid=$gid"
  options="$options,file_mode=0640,dir_mode=0750${2:+,$2}"
  mkdir -p "$1"
  if ! as_root mount -t cifs "//127.0.0.1/${3:-audit}" "$1" -o "$options"; then
    as_root cat "$samba/log/smbd.log" >&2 || true
    setup_error "the share did not mount on $1"
  fi
  mounts="$1 $mounts"
}
brl_a=$work/mnt/brl-a
brl_b=$work/mnt/brl-b
nobrl_a=$work/mnt/nobrl-a
nobrl_b=$work/mnt/nobrl-b
mount_share "$brl_a"
mount_share "$brl_b"
mount_share "$nobrl_a" nobrl
mount_share "$nobrl_b" nobrl
# Two more pairs, to see whether byte-range locks reach the server once the client can't cache them under a lease:
# the same folder through a share with oplocks and leases off, and through the default share with cache=none.
nolease_a=$work/mnt/nolease-a
nolease_b=$work/mnt/nolease-b
nocache_a=$work/mnt/nocache-a
nocache_b=$work/mnt/nocache-b
mount_share "$nolease_a" "" audit-nolease
mount_share "$nolease_b" "" audit-nolease
mount_share "$nocache_a" cache=none
mount_share "$nocache_b" cache=none

echo "kernel: $(uname -r)"
echo "samba: $(as_root smbd -V 2> /dev/null || echo unknown)"
echo "dotnet: $(dotnet --version 2> /dev/null || echo unknown)"
echo "gateway: $gateway_dll"
echo "cli: $cli_dll"
echo "mounts (from /proc/mounts):"
for mount in "$brl_a" "$brl_b" "$nobrl_a" "$nobrl_b"; do
  grep -F " $mount cifs " /proc/mounts | sed 's/^/  /' || echo "  $mount: not in /proc/mounts"
done

# --- The kernel's own answers, without .NET.
probe=$work/flock-probe.py
cat > "$probe" <<'PY'
import errno, fcntl, os, struct, sys, time

F_OFD_SETLK = 37  # Linux; not exported by Python's fcntl module


def name(error):
    code = error.errno
    text = errno.errorcode.get(code, str(code))
    return text + " (EWOULDBLOCK)" if code == errno.EWOULDBLOCK else text


def take(fd, kind):
    if kind == "flock":
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    elif kind == "posix":
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:
        fcntl.fcntl(fd, F_OFD_SETLK, struct.pack("@hhqqi", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0))


def lock(path, kind):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o640)
    try:
        take(fd, kind)
        return fd, "ok"
    except OSError as error:
        os.close(fd)
        return None, name(error)


if sys.argv[1] == "hold":
    # hold <kind> <path> <report> <stop>: takes the lock, then opens the file again in this process and tries the same
    # kind of lock, as the gateway's check does, and holds the first lock until <stop> exists.
    kind, path, report, stop = sys.argv[2:6]
    fd, held = lock(path, kind)
    second = "(not tried)"
    if fd is not None:
        fd2, second = lock(path, kind)
        if fd2 is not None:
            os.close(fd2)
    with open(report + ".tmp", "w") as out:
        out.write(held + "\n" + second + "\n")
    os.rename(report + ".tmp", report)
    deadline = time.time() + 300
    while not os.path.exists(stop) and time.time() < deadline:
        time.sleep(0.1)
else:
    # try <kind> <path>: the same kind of lock, while the holder still holds its lock.
    fd, result = lock(sys.argv[3], sys.argv[2])
    if fd is not None:
        os.close(fd)
    print(result)
PY

# probe_kind <label> <kind> <folder on mount A> <the same folder on mount B>: prints the lines and sets probe_second
# (the second open in the holder) and probe_other (another process on mount B).
probe_kind() {
  local report=$work/probe-$2-$1.report stop=$work/probe-$2-$1.stop pid held second same other
  report=$(printf '%s' "$report" | tr ' ()' '___')
  stop=$(printf '%s' "$stop" | tr ' ()' '___')
  python3 -I "$probe" hold "$2" "$3/probe-$2.lock" "$report" "$stop" &
  pid=$!
  probe_pids="$probe_pids $pid"
  for _ in $(seq 1 100); do
    [ -f "$report" ] && break
    sleep 0.1
  done
  if [ -f "$report" ]; then
    held=$(sed -n 1p "$report")
    second=$(sed -n 2p "$report")
  else
    held='(no report in 10 s)'
    second='(no report in 10 s)'
  fi
  same=$(python3 -I "$probe" try "$2" "$3/probe-$2.lock" 2>&1) || same="(the probe failed: $same)"
  other=$(python3 -I "$probe" try "$2" "$4/probe-$2.lock" 2>&1) || other="(the probe failed: $other)"
  touch "$stop"
  wait "$pid" 2> /dev/null || true
  echo "$2 probe, $1:"
  echo "  holder on mount A:                     $held"
  echo "  second open in the holder:             $second"
  echo "  another process on mount A:            $same"
  echo "  another process on mount B:            $other"
  probe_second=$second
  probe_other=$other
}

echo
echo "Lock probes. flock is fcntl.flock LOCK_EX|LOCK_NB, posix is lockf F_SETLK, ofd is F_OFD_SETLK, each on the whole file."
for kind in posix ofd; do
  probe_kind "default mount (brl)" "$kind" "$brl_a/probe-brl" "$brl_b/probe-brl"
  probe_kind "nobrl mount" "$kind" "$nobrl_a/probe-nobrl" "$nobrl_b/probe-nobrl"
done
for kind in flock posix ofd; do
  probe_kind "share with oplocks and leases off" "$kind" "$nolease_a/probe-nolease" "$nolease_b/probe-nolease"
  probe_kind "default share, cache=none" "$kind" "$nocache_a/probe-nocache" "$nocache_b/probe-nocache"
done
probe_kind "default mount (brl)" flock "$brl_a/probe-brl" "$brl_b/probe-brl"
brl_probe_second=$probe_second
brl_probe_other=$probe_other
probe_kind "nobrl mount" flock "$nobrl_a/probe-nobrl" "$nobrl_b/probe-nobrl"
nobrl_probe_second=$probe_second
nobrl_probe_other=$probe_other

# --- The gateway.
policy=$work/policy.yaml
cat > "$policy" <<'YAML'
version: 1
routes:
  - id: records
    match:
      path_prefix: /api/records
    upstream: http://127.0.0.1:9
    protocol: http
    rules:
      - id: health
        effect: allow
        methods: [GET]
        path: /api/records/health
        public: true
YAML
instances=
ready_answer=
held_why=
stopped=

# start_gateway <name> <audit folder> <main port> <health port>: sets gateway_pid.
start_gateway() {
  GRAVENWARD_POLICY_PATH=$policy GRAVENWARD_AUDIT_DIR=$2 GRAVENWARD_LISTEN=127.0.0.1:$3 \
    GRAVENWARD_HEALTH_LISTEN=127.0.0.1:$4 dotnet "$gateway_dll" > "$work/$1.out" 2> "$work/$1.err" &
  gateway_pid=$!
  gateway_pids="$gateway_pids $gateway_pid"
  instances="$instances $1"
}

# is_ready <health port>: 0 when /healthz/ready answers 200 now. Sets ready_answer to the answer.
is_ready() {
  ready_answer=$(curl -s --max-time 1 -w ' %{http_code}' "http://127.0.0.1:$1/healthz/ready" 2> /dev/null) \
    || ready_answer='(no answer)'
  case $ready_answer in
    *' 200') return 0 ;;
  esac
  return 1
}

# wait_ready <pid> <health port> <seconds>: 0 once /healthz/ready answers 200, else 1. Sets ready_answer to the last
# answer.
# shellcheck disable=SC2329 # invoked through succeeds below
wait_ready() {
  local polls=$(($3 * 2)) i=0
  while [ "$i" -lt "$polls" ]; do
    if is_ready "$2"; then
      return 0
    fi
    if ! kill -0 "$1" 2> /dev/null; then
      ready_answer='(the process has exited)'
      return 1
    fi
    sleep 0.5
    i=$((i + 1))
  done
  return 1
}

# stays_not_ready <pid> <health port> <seconds> <holder pid> <holder health port>: 0 when, over that time, the gateway
# runs and never answers ready while the holder runs and always does. Sets held_why when it returns 1.
stays_not_ready() {
  local polls=$(($3 * 2)) i=0
  held_why=
  while [ "$i" -lt "$polls" ]; do
    if is_ready "$2"; then
      held_why="it answered ready after $((i / 2)) s"
      return 1
    fi
    if ! kill -0 "$1" 2> /dev/null; then
      held_why='it exited'
      return 1
    fi
    if ! kill -0 "$4" 2> /dev/null || ! is_ready "$5"; then
      held_why="the holder was not ready after $((i / 2)) s (last answer: $ready_answer)"
      return 1
    fi
    sleep 0.5
    i=$((i + 1))
  done
  return 0
}

# kill_gateway <pid> <signal>: sends it and waits up to 30 s for the exit. Sets stopped to how it ended.
kill_gateway() {
  local i=0 code=0
  kill "-$2" "$1" 2> /dev/null || true
  while kill -0 "$1" 2> /dev/null && [ "$i" -lt 60 ]; do
    sleep 0.5
    i=$((i + 1))
  done
  if kill -0 "$1" 2> /dev/null; then
    kill -KILL "$1" 2> /dev/null || true
    wait "$1" 2> /dev/null || true
    stopped='still running after 30 s, killed'
    return
  fi
  wait "$1" 2> /dev/null || code=$?
  stopped="exited with $code"
}

# logged <name> <text>: whether the instance's log holds the text.
logged() {
  grep -qF -- "$2" "$work/$1.err"
}

# logged_line <name> <text> <more text>: whether one line of the instance's log holds both.
# shellcheck disable=SC2329 # called through succeeds below
logged_line() {
  awk -v a="$2" -v b="$3" 'index($0, a) && index($0, b) { found = 1 } END { exit !found }' "$work/$1.err"
}

# guard_of <name>: what kept the instance not ready, by its log: the owner record, the lock, or both.
guard_of() {
  local lock=no owner=no
  if logged "$1" '"event":"audit_lock_held_elsewhere"'; then
    lock=yes
  fi
  if logged "$1" '"event":"audit_owner_held_elsewhere"'; then
    owner=yes
  fi
  case $lock$owner in
    yesyes) echo 'the lock, then the owner record' ;;
    yesno) echo 'the lock only (the lock reached across the mounts)' ;;
    noyes) echo 'the owner record (the lock did not reach across the mounts)' ;;
    *) echo 'neither (see its log)' ;;
  esac
}

# audit_lines <name>: the instance's log lines about the lock, the owner record and the writer's failure.
audit_lines() {
  local lines
  lines=$(grep -E '"event":"audit_(lock_[a-z_]+|owner_[a-z_]+|failed|faulted|still_faulted)"' "$work/$1.err" \
    | head -n 12 || true)
  if [ -n "$lines" ]; then
    printf '%s\n' "$lines" | sed 's/^/    /'
  else
    echo '    (no audit lines)'
  fi
}

# line_count: the lines in the chain's log files, read through mount A.
line_count() {
  local total=0 file lines
  for file in "$chain_a"/audit-*.jsonl; do
    [ -f "$file" ] || continue
    lines=$(wc -l < "$file" | tr -d ' ')
    total=$((total + lines))
  done
  echo "$total"
}

# owner_record: the owner record, read through mount A, for the log.
owner_record() {
  if [ -f "$chain_a/gravenward.owner" ]; then
    tr -d '\n' < "$chain_a/gravenward.owner" 2> /dev/null || echo '(gone)'
  else
    echo '(none)'
  fi
}

# check <yes|no> <what>: one of the gateway checks; any no fails the run.
checks=
failed=0
check() {
  local verdict=PASS
  if [ "$1" != yes ]; then
    verdict=FAIL
    failed=$((failed + 1))
  fi
  echo "  $verdict  $2"
  checks="$checks
  $verdict  $2"
}

# succeeds <command>...: runs it in this shell, so that what it sets stays set, and sets ok to yes when it succeeds,
# else to no. fails <command>...: the same, the other way round.
ok=
succeeds() {
  if "$@"; then
    ok=yes
  else
    ok=no
  fi
}
fails() {
  if "$@"; then
    ok=no
  else
    ok=yes
  fi
}

# Counts chain_start, gateway_start and gateway_stop in the complete lines of a folder's log files.
counter=$work/count-entries.py
cat > "$counter" <<'PY'
import glob, json, os, sys

counts = {"chain_start": 0, "gateway_start": 0, "gateway_stop": 0}
for path in sorted(glob.glob(os.path.join(sys.argv[1], "audit-*.jsonl"))):
    with open(path, "rb") as log:
        for line in log:
            if line.endswith(b"\n"):
                kind = json.loads(line).get("type")
                if kind in counts:
                    counts[kind] += 1
print("%d %d %d" % (counts["chain_start"], counts["gateway_start"], counts["gateway_stop"]))
PY

# Prints the types of the last N complete lines of a folder's log files, in file order, separated by spaces.
tail_types=$work/tail-types.py
cat > "$tail_types" <<'PY'
import glob, json, os, sys

types = []
for path in sorted(glob.glob(os.path.join(sys.argv[1], "audit-*.jsonl"))):
    with open(path, "rb") as log:
        for line in log:
            if line.endswith(b"\n"):
                types.append(str(json.loads(line).get("type")))
print(" ".join(types[-int(sys.argv[2]):]))
PY

chain_a=$brl_a/brl
chain_b=$brl_b/brl
guard_b=
guard_cd=
guard_fg=

echo
echo "gateway, default mounts (brl), audit folder brl/ on the share, through mount A ($chain_a) and mount B ($chain_b):"

echo "1. one holder: B is never ready while A runs"
start_gateway A "$chain_a" 18201 18202
pid_a=$gateway_pid
succeeds wait_ready "$pid_a" 18202 30
check "$ok" "A on mount A ready within 30 s (last answer: $ready_answer)"
start_gateway B "$chain_b" 18211 18212
pid_b=$gateway_pid
if stays_not_ready "$pid_b" 18212 50 "$pid_a" 18202; then
  check yes "B on mount B never ready over 50 s while A runs, and A ready throughout"
else
  check no "B on mount B never ready over 50 s while A runs, and A ready throughout: $held_why"
fi
guard_b=$(guard_of B)
# Either guard passes AUD-13 here: what matters is that B was kept not ready. Which one it was is reported, and step 3
# checks the one it needs.
case $guard_b in
  neither*) ok=no ;;
  *) ok=yes ;;
esac
check "$ok" "B kept not ready by the lock or the owner record: $guard_b"
b_passed_lock=no
if logged B '"event":"audit_owner_held_elsewhere"'; then
  b_passed_lock=yes
fi
echo "  owner record: $(owner_record)"

echo "2. a crashed holder: B is ready once A's record is stale"
kill_gateway "$pid_a" KILL
echo "  kill -9 of A: $stopped"
killed_at=$SECONDS
succeeds wait_ready "$pid_b" 18212 60
b_ready=$ok
waited=$((SECONDS - killed_at))
check "$b_ready" "B ready within 60 s of the kill (after $waited s; last answer: $ready_answer)"
# 30 s stale and 10 s read back, from the last change of A's record that B saw: up to 5 s before the kill (A's
# heartbeat), less 2 s for B's 1 s poll and the other mount's attribute cache.
ok=no
if [ "$b_ready" = yes ] && [ "$waited" -ge 33 ]; then
  ok=yes
fi
check "$ok" "B waited for the record to go stale: ready $waited s after the kill, not sooner than 33 s"
echo "  owner record: $(owner_record)"

echo "3. a paused holder fences itself: B is stopped while A2 takes over, then continued"
# The premise: the lock does not reach across the mounts. If it did, the paused B would keep it, A2 (on the other
# mount) could never take over, and this step would not test the owner record at all. In step 1, B got past the lock
# that A held and waited for A's owner record only if the lock did not reach.
premise="the lock did not reach across the mounts, as this step needs: in step 1 B got past A's lock and waited"
check "$b_passed_lock" "$premise for the owner record ($guard_b)"
start_gateway A2 "$chain_a" 18221 18222
pid_a2=$gateway_pid
sleep 5
fails is_ready 18222
check "$ok" "A2 on mount A not ready while B runs (answer: $ready_answer)"
kill -STOP "$pid_b" 2> /dev/null || true
stopped_at=$SECONDS
succeeds wait_ready "$pid_a2" 18222 60
check "$ok" "A2 ready within 60 s of the SIGSTOP to B (after $((SECONDS - stopped_at)) s)"
lines_at_takeover=$(line_count)
paused=$((SECONDS - stopped_at))
if [ "$paused" -lt 35 ]; then
  sleep $((35 - paused))
fi
echo "  B paused for $((SECONDS - stopped_at)) s; the chain has $lines_at_takeover lines; owner record: $(owner_record)"
kill -CONT "$pid_b" 2> /dev/null || true
for _ in 1 2 3; do
  curl -s --max-time 2 -o /dev/null "http://127.0.0.1:18211/api/records/health" 2> /dev/null || true
done
sleep 15
fails is_ready 18212
check "$ok" "B not ready 15 s after the SIGCONT (answer: $ready_answer)"
succeeds kill -0 "$pid_b"
check "$ok" "B still running, so its readiness was its own answer"
succeeds logged_line B '"event":"audit_owner_lost"' 'another gateway may have taken over the audit folder'
check "$ok" "B logged audit_owner_lost: another gateway may have taken over the audit folder, so it stopped writing"
fails logged B '"event":"audit_failed"'
check "$ok" "B did not fail for good (no audit_failed in its log)"
# Once in step 1, while A ran, and once more after the fence: B waits for A2's record as a starting gateway does.
waits_b=$(grep -cF '"event":"audit_owner_held_elsewhere"' "$work/B.err" || true)
succeeds [ "${waits_b:-0}" -ge 2 ]
check "$ok" "B waits for A2's owner record again (audit_owner_held_elsewhere logged $waits_b times in all)"
lines_now=$(line_count)
succeeds [ "$lines_now" = "$lines_at_takeover" ]
check "$ok" "nothing written after A2 took over ($lines_at_takeover lines then, $lines_now now)"
succeeds is_ready 18222
check "$ok" "A2 still ready (answer: $ready_answer)"

echo "4. the holder stops cleanly: the fenced B takes over by itself"
lines_before_stop=$(line_count)
kill_gateway "$pid_a2" TERM
succeeds [ "$stopped" = 'exited with 0' ]
check "$ok" "A2 exits 0 after SIGTERM ($stopped)"
a2_stopped_at=$SECONDS
succeeds wait_ready "$pid_b" 18212 45
b_ready=$ok
rejoined=$((SECONDS - a2_stopped_at))
check "$b_ready" "B ready by itself within 45 s of A2's stop (after $rejoined s; last answer: $ready_answer)"
# A clean stop removes the record, so B finds none and creates its own at once; a record left behind would only be
# taken once stale, 40 s on.
ok=no
if [ "$b_ready" = yes ] && [ "$rejoined" -lt 30 ]; then
  ok=yes
fi
check "$ok" "B found A2's record removed, not stale: ready $rejoined s after the stop, sooner than 30 s"
succeeds logged B '"event":"audit_owner_rejoined"'
check "$ok" "B logged audit_owner_rejoined: it read the chain again from disk and wrote gateway_start"
lines_now=$(line_count)
succeeds [ "$lines_now" = "$((lines_before_stop + 2))" ]
check "$ok" "two entries since: A2's gateway_stop and B's gateway_start ($lines_before_stop lines, now $lines_now)"
last_two=$(python3 -I "$tail_types" "$chain_a" 2 2> "$work/tail.err") \
  || last_two="(the read failed: $(cat "$work/tail.err"))"
succeeds [ "$last_two" = 'gateway_stop gateway_start' ]
check "$ok" "the chain ends in A2's gateway_stop, then B's gateway_start (last two: $last_two)"
verify_code=0
dotnet "$cli_dll" verify "$chain_a" --json > "$work/verify-rejoin.json" 2> "$work/verify-rejoin.err" || verify_code=$?
succeeds [ "$verify_code" -eq 0 ]
check "$ok" "gravenward verify exits 0 on the folder B continued (exit $verify_code)"
echo "  owner record: $(owner_record)"

echo "5. two starters racing on a stale record leave one writer"
kill_gateway "$pid_b" KILL
echo "  kill -9 of B: $stopped"
start_gateway C "$chain_a" 18231 18232
pid_c=$gateway_pid
start_gateway D "$chain_b" 18241 18242
pid_d=$gateway_pid
raced_at=$SECONDS
ok=no
while [ $((SECONDS - raced_at)) -lt 90 ]; do
  if is_ready 18232 || is_ready 18242; then
    ok=yes
    break
  fi
  sleep 0.5
done
check "$ok" "C or D ready within 90 s (after $((SECONDS - raced_at)) s)"
sleep 20
succeeds is_ready 18232
c_ready=$ok
succeeds is_ready 18242
d_ready=$ok
case $c_ready$d_ready in
  yesno | noyes) ok=yes ;;
  *) ok=no ;;
esac
check "$ok" "exactly one ready 20 s later (C: $c_ready, D: $d_ready)"
if [ "$c_ready" = yes ]; then
  winner=C pid_winner=$pid_c loser=D pid_loser=$pid_d
else
  winner=D pid_winner=$pid_d loser=C pid_loser=$pid_c
fi
guard_cd="C: $(guard_of C); D: $(guard_of D)"
echo "  ready: $winner; kept not ready: $guard_cd; owner record: $(owner_record)"

echo "6. a clean stop removes the record, so the next start does not wait"
# The other one first: it watches the record, and would take the folder as soon as the record is gone.
kill_gateway "$pid_loser" KILL
echo "  kill -9 of $loser: $stopped"
kill_gateway "$pid_winner" TERM
succeeds [ "$stopped" = 'exited with 0' ]
check "$ok" "$winner exits 0 after SIGTERM ($stopped)"
# Past the cifs attribute cache (actimeo, 1 s by default) of the other mount.
sleep 2
succeeds [ ! -e "$chain_a/gravenward.owner" ]
check "$ok" "gravenward.owner gone after the clean stop"
start_gateway E "$chain_b" 18251 18252
pid_e=$gateway_pid
succeeds wait_ready "$pid_e" 18252 20
check "$ok" "E on mount B ready within 20 s (last answer: $ready_answer)"

echo "7. a clean stop with two waiters on different mounts leaves one writer"
start_gateway F "$chain_a" 18261 18262
pid_f=$gateway_pid
start_gateway G "$chain_b" 18271 18272
pid_g=$gateway_pid
if stays_not_ready "$pid_f" 18262 5 "$pid_e" 18252; then
  check yes "F on mount A not ready over 5 s while E runs, and E ready throughout"
else
  check no "F on mount A not ready over 5 s while E runs, and E ready throughout: $held_why"
fi
fails is_ready 18272
check "$ok" "G on mount B not ready while E runs (answer: $ready_answer)"
kill_gateway "$pid_e" TERM
succeeds [ "$stopped" = 'exited with 0' ]
check "$ok" "E exits 0 after SIGTERM ($stopped)"
released_at=$SECONDS
ok=no
while [ $((SECONDS - released_at)) -lt 20 ]; do
  if is_ready 18262 || is_ready 18272; then
    ok=yes
    break
  fi
  sleep 0.5
done
check "$ok" "F or G ready within 20 s of E's stop (after $((SECONDS - released_at)) s)"
sleep 15
succeeds is_ready 18262
f_ready=$ok
succeeds is_ready 18272
g_ready=$ok
case $f_ready$g_ready in
  yesno | noyes) ok=yes ;;
  *) ok=no ;;
esac
check "$ok" "exactly one ready 15 s later (F: $f_ready, G: $g_ready)"
if [ "$f_ready" = yes ]; then
  winner=F pid_winner=$pid_f loser=G pid_loser=$pid_g
else
  winner=G pid_winner=$pid_g loser=F pid_loser=$pid_f
fi
guard_fg="F: $(guard_of F); G: $(guard_of G)"
echo "  ready: $winner; kept not ready: $guard_fg; owner record: $(owner_record)"
kill_gateway "$pid_loser" KILL
echo "  kill -9 of $loser: $stopped"
kill_gateway "$pid_winner" TERM
succeeds [ "$stopped" = 'exited with 0' ]
check "$ok" "$winner exits 0 after SIGTERM ($stopped)"

echo "8. the chain"
verify_code=0
dotnet "$cli_dll" verify "$chain_a" --json > "$work/verify.json" 2> "$work/verify.err" || verify_code=$?
succeeds [ "$verify_code" -eq 0 ]
check "$ok" "gravenward verify exits 0 (exit $verify_code)"
fails grep -q bad_json "$work/verify.json"
check "$ok" "the report names no bad_json"
counts=$(python3 -I "$counter" "$chain_a" 2> "$work/count.err") || counts="(the count failed: $(cat "$work/count.err"))"
succeeds [ "$counts" = '1 7 4' ]
check "$ok" "one chain_start, seven gateway_start and four gateway_stop entries (counted: $counts)"

echo
for name in $instances; do
  echo "--- audit lines of $name"
  audit_lines "$name"
done
for name in $instances; do
  echo "--- stderr of $name"
  cat "$work/$name.err"
  if [ -s "$work/$name.out" ]; then
    echo "--- stdout of $name"
    cat "$work/$name.out"
  fi
done
echo "--- gravenward verify --json, after B continued the chain (step 4)"
cat "$work/verify-rejoin.json" 2> /dev/null || echo '(none)'
if [ -s "$work/verify-rejoin.err" ]; then
  echo "--- gravenward verify stderr (step 4)"
  cat "$work/verify-rejoin.err"
fi
echo "--- gravenward verify --json"
cat "$work/verify.json"
if [ -s "$work/verify.err" ]; then
  echo "--- gravenward verify stderr"
  cat "$work/verify.err"
fi
echo "--- smbd log (last 30 lines)"
as_root tail -n 30 "$samba/log/smbd.log" 2> /dev/null || echo '(none)'

echo
echo "SUMMARY"
echo "  kernel, default mount: second flock in the holder:     $brl_probe_second"
echo "  kernel, default mount: flock from another mount:       $brl_probe_other"
echo "  kernel, nobrl mount:   second flock in the holder:     $nobrl_probe_second"
echo "  kernel, nobrl mount:   flock from another mount:       $nobrl_probe_other"
echo "  B, while A ran, was kept not ready by:                 $guard_b"
echo "  B, fenced, was ready after A2's clean stop in:         ${rejoined:-?} s"
echo "  the racing starters were kept not ready by:            $guard_cd"
echo "  the waiters at the clean stop were kept not ready by:  $guard_fg"
echo "  gateway checks:$checks"
if [ "$failed" -gt 0 ]; then
  echo "  result: $failed gateway check(s) failed"
  exit 1
fi
echo "  result: every gateway check passed"
exit 0
