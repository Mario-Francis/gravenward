#!/usr/bin/env bash
# T21 spike: does the audit lock (AUD-13) hold on an SMB (cifs) mount? Linux only, with sudo, Samba and cifs-utils.
# bash 3.2 or later, curl and python3. The usage text below is the documentation.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/smb-lock-test.sh [--strict] [--gateway-dll <path>]

Tests the gateway's audit lock (AUD-13) on Linux cifs mounts of a Samba share served on 127.0.0.1, with the code as
it is: nothing is changed or rebuilt. Needs root through sudo (passwordless when not run as root), Samba (smbd,
smbpasswd) and cifs-utils (mount.cifs), which it does not install, and the gateway's Release build.

It starts its own smbd, with its own configuration, user database and share in a temporary folder, on port 4450 (so
that a system smbd on 445 is left alone), and adds the Samba user for the current Unix user with a random password.
It mounts the share four times, each with vers=3.1.1,nosharesock and its own session:

  brl A, brl B      default locking: flock is sent to the server as an SMB byte-range lock
  nobrl A, nobrl B  nobrl: locks stay in this machine's kernel, per mount

First a python3 probe (fcntl.flock LOCK_EX|LOCK_NB) shows what the kernel itself answers, by errno name: a holder on
mount A, a second open of the file in the holder (as the gateway's own check does), and another process on A and on B.
Then it runs the built gateway (dotnet Gravenward.Gateway.dll) with a public-only policy, telemetry off and
GRAVENWARD_AUDIT_DIR on a mount, each instance on its own ports, and reports:

  brl:   is A ready within 30 s, and its lock log lines; is B, on the other mount, ready within 20 s; after a SIGTERM
         to A, is B ready within 20 s; after a kill -9 of B, is a new gateway on mount A ready within 30 s
  nobrl: is A ready within 30 s; is B ready within 20 s while A runs (it should be: the lock is node-local)

Then the gateways' logs and a SUMMARY block.

  --strict              Exit 1 unless the secure behaviour is seen: brl A ready, brl B not ready while A runs, brl B
                        ready after A stops, and nobrl B ready while nobrl A is ready (the control shows that a lock
                        that is not shared is seen as such). For use once the lock is fixed.
  --gateway-dll <path>  The gateway to run; default src/Gravenward.Gateway/bin/Release/net10.0/Gravenward.Gateway.dll.
  --help                Print this help.

Exit codes: 0 done (always, without --strict); 1 with --strict, the secure behaviour was not seen; 2 usage or setup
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

strict=false
gateway_dll=
while [ $# -gt 0 ]; do
  case $1 in
    --help)
      usage
      exit 0
      ;;
    --strict)
      strict=true
      shift
      ;;
    --gateway-dll)
      if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#--}" != "$2" ]; then
        usage_error "--gateway-dll needs a value"
      fi
      gateway_dll=$2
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
mkdir -p "$share/probe-brl" "$share/probe-nobrl" "$share/probe-nolease" "$share/probe-nocache" "$share/brl" \
  "$share/nobrl"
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

# start_gateway <name> <audit folder> <main port> <health port>: sets gateway_pid.
start_gateway() {
  GRAVENWARD_POLICY_PATH=$policy GRAVENWARD_AUDIT_DIR=$2 GRAVENWARD_LISTEN=127.0.0.1:$3 \
    GRAVENWARD_HEALTH_LISTEN=127.0.0.1:$4 dotnet "$gateway_dll" > "$work/$1.out" 2> "$work/$1.err" &
  gateway_pid=$!
  gateway_pids="$gateway_pids $gateway_pid"
  instances="$instances $1"
}

# wait_ready <pid> <health port> <seconds>: 0 once /healthz/ready answers 200, else 1. Sets ready_answer to the last
# answer.
wait_ready() {
  local polls=$(($3 * 2)) i=0
  ready_answer=
  while [ "$i" -lt "$polls" ]; do
    ready_answer=$(curl -s --max-time 1 -w ' %{http_code}' "http://127.0.0.1:$2/healthz/ready" 2> /dev/null) \
      || ready_answer='(no answer)'
    case $ready_answer in
      *' 200')
        return 0
        ;;
    esac
    if ! kill -0 "$1" 2> /dev/null; then
      ready_answer='(the process has exited)'
      return 1
    fi
    sleep 0.5
    i=$((i + 1))
  done
  return 1
}

# check_ready <variable> <pid> <health port> <seconds>: sets the variable to yes or no (and ready_answer).
check_ready() {
  if wait_ready "$2" "$3" "$4"; then
    printf -v "$1" '%s' yes
  else
    printf -v "$1" '%s' no
  fi
}

# lock_lines <name>: the instance's log lines about the lock and the writer's failure.
lock_lines() {
  local lines
  lines=$(grep -E '"event":"audit_(lock_[a-z_]+|failed|faulted|still_faulted)"' "$work/$1.err" | head -n 8 || true)
  if [ -n "$lines" ]; then
    printf '%s\n' "$lines" | sed 's/^/    /'
  else
    echo '    (no lock lines)'
  fi
}

# says_not_enforced <name>: whether the writer failed closed because the lock was not enforced.
says_not_enforced() {
  if grep -qF 'does not enforce the audit lock' "$work/$1.err"; then
    echo yes
  else
    echo no
  fi
}

# stop_gateway <pid> <signal>: sends it and waits up to 30 s for the exit. Sets stopped to how it ended.
stop_gateway() {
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

# Set by check_ready.
a_ready=
b_ready=
b_ready_after=
c_ready=
na_ready=
nb_ready=

echo
echo "gateway, default mounts (brl), audit folder brl/ on the share:"
start_gateway brl-A "$brl_a/brl" 18201 18202
pid_a=$gateway_pid
check_ready a_ready "$pid_a" 18202 30
echo "  A on mount A ready within 30 s: $a_ready (last answer: $ready_answer)"
a_not_enforced=$(says_not_enforced brl-A)
echo "  A failed closed with 'does not enforce the audit lock': $a_not_enforced"
lock_lines brl-A

start_gateway brl-B "$brl_b/brl" 18211 18212
pid_b=$gateway_pid
check_ready b_ready "$pid_b" 18212 20
echo "  B on mount B ready within 20 s while A runs: $b_ready (last answer: $ready_answer)"
b_not_enforced=$(says_not_enforced brl-B)
echo "  B failed closed with 'does not enforce the audit lock': $b_not_enforced"
lock_lines brl-B

stop_gateway "$pid_a" TERM
echo "  SIGTERM to A: $stopped"
check_ready b_ready_after "$pid_b" 18212 20
echo "  B ready within 20 s after A stopped: $b_ready_after (last answer: $ready_answer)"
lock_lines brl-B

stop_gateway "$pid_b" KILL
echo "  kill -9 of B (the holder, if it took the lock): $stopped"
start_gateway brl-C "$brl_a/brl" 18221 18222
pid_c=$gateway_pid
check_ready c_ready "$pid_c" 18222 30
echo "  C on mount A ready within 30 s after the kill -9: $c_ready (last answer: $ready_answer)"
lock_lines brl-C
stop_gateway "$pid_c" TERM
echo "  SIGTERM to C: $stopped"

echo
echo "gateway, nobrl mounts (negative control), audit folder nobrl/ on the share:"
start_gateway nobrl-A "$nobrl_a/nobrl" 18231 18232
pid_na=$gateway_pid
check_ready na_ready "$pid_na" 18232 30
echo "  A on mount A ready within 30 s: $na_ready (last answer: $ready_answer)"
lock_lines nobrl-A
start_gateway nobrl-B "$nobrl_b/nobrl" 18241 18242
pid_nb=$gateway_pid
check_ready nb_ready "$pid_nb" 18242 20
echo "  B on mount B ready within 20 s while A runs: $nb_ready (last answer: $ready_answer)"
lock_lines nobrl-B
stop_gateway "$pid_nb" TERM
echo "  SIGTERM to B: $stopped"
stop_gateway "$pid_na" TERM
echo "  SIGTERM to A: $stopped"

echo
for name in $instances; do
  echo "--- stderr of $name"
  cat "$work/$name.err"
  if [ -s "$work/$name.out" ]; then
    echo "--- stdout of $name"
    cat "$work/$name.out"
  fi
done
echo "--- smbd log (last 30 lines)"
as_root tail -n 30 "$samba/log/smbd.log" 2> /dev/null || echo '(none)'

# --- Verdicts.
case $brl_probe_second in
  EACCES*) kernel_eacces=yes ;;
  *) kernel_eacces=no ;;
esac
if [ "$a_ready" = no ] && [ "$a_not_enforced" = yes ]; then
  a_fails_closed=yes
else
  a_fails_closed=no
fi
if [ "$nobrl_probe_other" = ok ] || { [ "$na_ready" = yes ] && [ "$nb_ready" = yes ]; }; then
  nobrl_local=yes
else
  nobrl_local=no
fi
if [ "$kernel_eacces" = yes ] && [ "$a_fails_closed" = yes ] && [ "$nobrl_local" = yes ]; then
  hypothesis=confirmed
elif [ "$kernel_eacces" = no ] && [ "$a_fails_closed" = no ] && [ "$nobrl_local" = no ]; then
  hypothesis=refuted
else
  hypothesis='partly (see the three lines above it)'
fi
if [ "$a_ready" = yes ] && [ "$b_ready" = no ] && [ "$b_ready_after" = yes ] && [ "$na_ready" = yes ] \
  && [ "$nb_ready" = yes ]; then
  secure=pass
else
  secure=fail
fi

echo
echo "SUMMARY"
echo "  kernel, default mount: second flock in the holder:     $brl_probe_second"
echo "  kernel, default mount: flock from another mount:       $brl_probe_other"
echo "  kernel, nobrl mount:   second flock in the holder:     $nobrl_probe_second"
echo "  kernel, nobrl mount:   flock from another mount:       $nobrl_probe_other"
echo "  brl   A ready:                                         $a_ready"
echo "  brl   A failed closed ('does not enforce the lock'):   $a_not_enforced"
echo "  brl   B ready while A runs:                            $b_ready"
echo "  brl   B ready after A stopped (SIGTERM):               $b_ready_after"
echo "  brl   new gateway ready after kill -9 of B:            $c_ready"
echo "  nobrl A ready:                                         $na_ready"
echo "  nobrl B ready while A runs (lock is node-local):       $nb_ready"
echo "  cifs answers EACCES, not EWOULDBLOCK, to a held flock: $kernel_eacces"
echo "  so A fails closed on a default mount, never ready:     $a_fails_closed"
echo "  nobrl lock is node-local (another mount can take it):  $nobrl_local"
echo "  hypothesis: $hypothesis"
echo "  secure behaviour (the --strict check): $secure"

if $strict && [ "$secure" != pass ]; then
  exit 1
fi
exit 0
