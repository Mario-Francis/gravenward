#!/usr/bin/env bash
# T17 (TST-5): tampers with copies of an audit chain and checks that `gravenward verify` catches each change.
# Linux and macOS: bash 3.2 or later, coreutils and python3. The usage text below is the documentation.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/tamper-test.sh [--audit-dir <dir> [--anchors <file>]] [--no-build]

Tampers with copies of an audit chain in each way TST-5 names, runs gravenward verify --anchors --json on each copy,
and checks that it reports the problem type (VER-2) or anchor category (VER-3) that the change must give, not just
any failure:

  control         the untouched copy verifies (exit 0) with every anchor matched; warnings are allowed
  field change    one value changed in an entry in the middle of the first file: changed_entry
  deleted line    one entry removed from the middle of a file: missing_entry
  swapped lines   two neighbouring entries swapped: reordered_entry
  cut-off end     the last 100 entries of the newest file removed: an anchored seq is missing_from_chain
  replaced file   the second file replaced with the second file of another chain: break_between_files, and every
                  anchor after the first file not_checked
  rewritten tail  one value changed near the end of the newest file, with that entry's hash and every later prev_hash
                  and hash recomputed by the writer's own hash rules, so that the chain itself checks out: only an
                  anchor catches it, as hash_differs (section 10.1)

With no options it builds the CLI and the test tools (Release), and writes a fresh chain of a few thousand entries
across at least 3 files (rotation at 1 MiB) with tests/tools/Gravenward.AuditStress, and a second chain for the
replaced file. Before any change it writes an anchor file (section 7.8) from the untouched chain: the last entry of
each file, the newest entry among them.

  --audit-dir <dir>  Use a real instance folder instead of a fresh chain. It is never changed: its files (links
                     followed) are copied once to a temporary folder, and each case runs on its own copy of that; all
                     are removed at exit. A check at exit that the folder's files still start with the bytes they had
                     fails the run (exit 2) if one was changed. Stop the gateway first: copying the folder of a running
                     gateway can catch a partly written last line, which verify reports only as a warning, but also a
                     rotation half done, which fails the control case. The copy is made again once if the log files
                     changed while it was made; if the control still fails, stop the gateway or rerun.
  --anchors <file>   With --audit-dir: anchors exported from the monitoring system (JSON Lines, as gravenward verify
                     --anchors reads them), instead of anchors written from the copy. Export them before running, or
                     after the gateway stopped. The cut-off end and the rewritten tail must reach an anchored entry
                     to be caught; if no anchor of the export matches the untouched chain, or none is one that they
                     can reach, those cases are not checkable, and the others still run.
  --no-build         Use the Release outputs already built, as by dotnet build Gravenward.slnx --configuration Release.
  --help             Print this help.

Prints one line per case: ok or FAILED for the control; caught, MISSED or skipped (not checkable) for the others.
Exit codes: 0 the control passed and every case was caught; 1 the control failed, or a case was missed or not
checkable; 2 usage or setup error, or the folder given with --audit-dir was changed.
EOF
}

usage_error() {
  echo "tamper-test: $1 (see 'scripts/tamper-test.sh --help')" >&2
  exit 2
}

setup_error() {
  echo "tamper-test: $1" >&2
  exit 2
}

progress() {
  echo "tamper-test: $1" >&2
}

audit_dir=
anchors_in=
build=true
while [ $# -gt 0 ]; do
  case $1 in
    --help)
      usage
      exit 0
      ;;
    --audit-dir | --anchors)
      if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#--}" != "$2" ]; then
        usage_error "$1 needs a value"
      fi
      if [ "$1" = --audit-dir ]; then
        [ -z "$audit_dir" ] || usage_error "--audit-dir may be given only once"
        audit_dir=$2
      else
        [ -z "$anchors_in" ] || usage_error "--anchors may be given only once"
        anchors_in=$2
      fi
      shift 2
      ;;
    --no-build)
      build=false
      shift
      ;;
    *)
      usage_error "unknown argument '$1'"
      ;;
  esac
done

if [ -n "$anchors_in" ]; then
  [ -n "$audit_dir" ] || usage_error "--anchors needs --audit-dir: a fresh chain has no exported anchors"
  [ -f "$anchors_in" ] || setup_error "$anchors_in is not a file"
fi
if [ -n "$audit_dir" ]; then
  [ -d "$audit_dir" ] || setup_error "$audit_dir is not a folder"
  logs=0
  for log in "$audit_dir"/audit-[0-9][0-9][0-9][0-9][0-9][0-9].jsonl; do
    if [ -f "$log" ]; then
      logs=$((logs + 1))
    fi
  done
  [ "$logs" -gt 0 ] || setup_error "$audit_dir holds no audit log files (audit-NNNNNN.jsonl)"
fi
command -v dotnet > /dev/null || setup_error "dotnet is not on the PATH"
command -v python3 > /dev/null || setup_error "python3 is not on the PATH"

root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." > /dev/null && pwd -P)
edit=(python3 -I "$root/scripts/tamper-edit.py")
cli_dll=$root/src/Gravenward.Cli/bin/Release/net10.0/gravenward.dll
stress_dll=$root/tests/tools/Gravenward.AuditStress/bin/Release/net10.0/Gravenward.AuditStress.dll
rewrite_dll=$root/tests/tools/Gravenward.ChainRewrite/bin/Release/net10.0/Gravenward.ChainRewrite.dll

work=$(mktemp -d "${TMPDIR:-/tmp}/gravenward-tamper.XXXXXX") || setup_error "cannot make a temporary folder"
stress_pid=
source_snapshot=

# stop_stress <tenths>: waits that long for AuditStress to exit, then kills it. Returns its exit code, or 124 if it had
# to be killed.
stop_stress() {
  local polls=0 code=0
  while kill -0 "$stress_pid" 2> /dev/null; do
    polls=$((polls + 1))
    if [ "$polls" -gt "$1" ]; then
      kill "$stress_pid" 2> /dev/null || true
      sleep 1
      kill -9 "$stress_pid" 2> /dev/null || true
      wait "$stress_pid" 2> /dev/null || true
      stress_pid=
      return 124
    fi
    sleep 0.1
  done
  wait "$stress_pid" || code=$?
  stress_pid=
  return "$code"
}

cleanup() {
  local code=$? changed
  exec 3>&-
  if [ -n "$stress_pid" ]; then
    kill "$stress_pid" 2> /dev/null || true
    stop_stress 50 || true
  fi
  if [ -n "$source_snapshot" ]; then
    if ! changed=$("${edit[@]}" unchanged "$audit_dir" "$source_snapshot" 2>&1); then
      echo "tamper-test: ERROR: files in $audit_dir changed during the run (it must never be written):" >&2
      echo "$changed" >&2
      code=2
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

if $build; then
  for project in src/Gravenward.Cli/Gravenward.Cli.csproj \
    tests/tools/Gravenward.AuditStress/Gravenward.AuditStress.csproj \
    tests/tools/Gravenward.ChainRewrite/Gravenward.ChainRewrite.csproj; do
    progress "building $project"
    # No build servers, so that no MSBuild node or compiler server outlives the script.
    if ! dotnet build "$root/$project" --configuration Release --disable-build-servers > "$work/build.log" 2>&1; then
      cat "$work/build.log" >&2
      setup_error "the build of $project failed"
    fi
  done
fi
for dll in "$cli_dll" "$stress_dll" "$rewrite_dll"; do
  [ -f "$dll" ] || setup_error "$dll is missing: build first, or leave out --no-build"
done

# Prints the number of log files in a folder, their complete lines in all, and the complete lines of the newest one.
count_logs() {
  local files=0 total=0 newest=0 log
  for log in "$1"/audit-[0-9][0-9][0-9][0-9][0-9][0-9].jsonl; do
    [ -f "$log" ] || continue
    newest=$(wc -l < "$log")
    newest=$((newest))
    files=$((files + 1))
    total=$((total + newest))
  done
  echo "$files $total $newest"
}

newest_log() {
  local log newest=
  for log in "$1"/audit-[0-9][0-9][0-9][0-9][0-9][0-9].jsonl; do
    if [ -f "$log" ]; then
      newest=$log
    fi
  done
  echo "$newest"
}

stress_failed() {
  cat "$work/stress-err" >&2 2> /dev/null || true
  setup_error "Gravenward.AuditStress $1"
}

# make_chain <folder> <files> <newest-lines>: runs AuditStress, rotating at 1 MiB, until the folder holds at least
# <files> log files and the newest has at least <newest-lines> complete lines, and every entry written by then is
# forced to disk (it prints "synced <seq>"); then closes its standard input, which stops it. A file it began after
# that point is too short for the cases, so it is removed again: the chain then simply ends one file earlier.
make_chain() {
  local folder=$1 want_files=$2 want_lines=$3
  local fifo=$work/stress-in out=$work/stress-out
  local target=-1 polls=0 files total newest synced code=0
  if ! { mkdir -p "$folder" && rm -f "$fifo" && mkfifo "$fifo"; }; then
    setup_error "cannot set up $folder"
  fi
  dotnet "$stress_dll" "$folder" 1 < "$fifo" > "$out" 2> "$work/stress-err" &
  stress_pid=$!
  exec 3> "$fifo"
  while :; do
    kill -0 "$stress_pid" 2> /dev/null || stress_failed "stopped before the chain was long enough"
    read -r files total newest <<< "$(count_logs "$folder")"
    if [ "$target" -lt 0 ] && [ "$files" -ge "$want_files" ] && [ "$newest" -ge "$want_lines" ]; then
      # seq starts at 0 and has no gaps, so the last complete line holds seq total - 1.
      target=$((total - 1))
    fi
    if [ "$target" -ge 0 ]; then
      synced=$(grep -E '^synced [0-9]+$' "$out" | tail -n 1) || true
      synced=${synced#synced }
      if [ -n "$synced" ] && [ "$synced" -ge "$target" ]; then
        break
      fi
    fi
    polls=$((polls + 1))
    [ "$polls" -le 900 ] || stress_failed "did not write $want_files files within 90 s"
    sleep 0.1
  done
  exec 3>&-
  stop_stress 300 || code=$?
  rm -f "$fifo"
  [ "$code" -ne 124 ] || stress_failed "did not stop within 30 s of its standard input closing, so it was killed"
  [ "$code" -eq 0 ] || stress_failed "exited with code $code"
  read -r files total newest <<< "$(count_logs "$folder")"
  while [ "$files" -gt "$want_files" ] && [ "$newest" -lt "$want_lines" ]; do
    rm "$(newest_log "$folder")"
    read -r files total newest <<< "$(count_logs "$folder")"
  done
  [ "$newest" -ge "$want_lines" ] || stress_failed "left $newest complete lines in the newest file"
}

# Prints the name and size of each log file in a folder, one per line.
log_sizes() {
  local log size
  for log in "$1"/audit-[0-9][0-9][0-9][0-9][0-9][0-9].jsonl; do
    [ -f "$log" ] || continue
    size=$(wc -c < "$log") || return 1
    echo "${log##*/} $((size))"
  done
}

# Copies the files of the folder given with --audit-dir to $base, following links, so that no edit can reach the folder
# through one.
copy_audit_dir() {
  local links
  rm -rf "$base"
  if ! { mkdir "$base" && cp -RL "$audit_dir/." "$base/"; }; then
    setup_error "cannot copy $audit_dir"
  fi
  links=$(find "$base" -type l -print) || setup_error "cannot read the copy of $audit_dir"
  [ -z "$links" ] || setup_error "the copy of $audit_dir still holds links, so it is not edited: $links"
}

base=$work/base
if [ -n "$audit_dir" ]; then
  source_snapshot=$work/source.json
  progress "recording $audit_dir, to check at exit that it was not changed"
  if ! "${edit[@]}" snapshot "$audit_dir" "$source_snapshot"; then
    source_snapshot=
    setup_error "cannot read $audit_dir"
  fi
  progress "copying $audit_dir"
  sizes=$(log_sizes "$audit_dir") || setup_error "cannot read $audit_dir"
  copy_audit_dir
  # A gateway that wrote or rotated during the copy can leave it with a file that ends early, or a newest file that
  # starts a rotation the copy of the file before it does not show. Copying again once makes that much less likely.
  sizes_after=$(log_sizes "$audit_dir") || setup_error "cannot read $audit_dir"
  if [ "$sizes" != "$sizes_after" ]; then
    progress "the log files changed while they were copied (is the gateway running?): copying again"
    copy_audit_dir
    sizes=$(log_sizes "$audit_dir") || setup_error "cannot read $audit_dir"
    if [ "$sizes" != "$sizes_after" ]; then
      progress "they changed again: if the control fails, stop the gateway first, or rerun"
    fi
  fi
else
  progress "writing a chain of at least 3 files"
  # The newest file needs more entries than the cut-off end removes.
  make_chain "$base" 3 300
fi
progress "writing another chain, for the replaced file"
make_chain "$work/other" 2 1

anchors=$work/anchors.jsonl
if [ -n "$anchors_in" ]; then
  cp "$anchors_in" "$anchors" || setup_error "cannot copy $anchors_in"
  expected_anchors=null
else
  expected_anchors=$("${edit[@]}" anchors "$base" "$anchors") || setup_error "cannot write the anchors"
fi

caught=0
missed=0
skipped=0
copies=0

# verify_case <name> <copy> <expect>: verifies the copy and judges the report against what the edit should give. The
# judge's exit code: 0 as expected, 1 not, 3 a control that passed with no anchor matched.
verify_case() {
  local name=$1 copy=$2 expect=$3 code=0
  dotnet "$cli_dll" verify "$copy" --anchors "$anchors" --json > "$work/verify.json" 2> "$work/verify.err" || code=$?
  rm -rf "$copy"
  if [ "$code" -eq 2 ]; then
    cat "$work/verify.err" >&2
  fi
  "${edit[@]}" judge "$name" "$code" "$work/verify.json" "$expect"
}

# run_case <name> <edit> [<argument>...]: edits a fresh copy of the chain, then verifies it. The rewritten tail also
# runs the rewrite tool on the entry and change that its edit chose.
run_case() {
  local name=$1 step=$2 copy expect rc=0 seq member value
  shift 2
  if ! $anchor_cases && { [ "$step" = cut-end ] || [ "$step" = rewrite-target ]; }; then
    printf '%-8s%-16s%s\n' skipped "$name" "not checkable: no anchor in $anchors_in matched the untouched chain"
    skipped=$((skipped + 1))
    return
  fi
  copies=$((copies + 1))
  copy=$work/case-$copies
  cp -R "$base" "$copy" || setup_error "cannot copy the chain"
  expect=$("${edit[@]}" "$step" "$copy" "$@") || rc=$?
  if [ "$rc" -eq 3 ]; then
    printf '%-8s%-16s%s\n' skipped "$name" "not checkable: $expect"
    skipped=$((skipped + 1))
    rm -rf "$copy"
    return
  fi
  [ "$rc" -eq 0 ] || setup_error "the $name edit failed"
  if [ "$step" = rewrite-target ]; then
    { IFS= read -r expect; IFS= read -r seq; IFS= read -r member; IFS= read -r value; } <<< "$expect"
    if ! dotnet "$rewrite_dll" "$copy" "$seq" "$member" "$value" > "$work/rewrite.log" 2>&1; then
      cat "$work/rewrite.log" >&2
      setup_error "Gravenward.ChainRewrite failed"
    fi
  fi
  if verify_case "$name" "$copy" "$expect"; then
    caught=$((caught + 1))
  else
    missed=$((missed + 1))
  fi
}

copies=$((copies + 1))
cp -R "$base" "$work/case-$copies" || setup_error "cannot copy the chain"
anchor_cases=true
control=0
verify_case control "$work/case-$copies" "{\"control\":true,\"anchors\":$expected_anchors}" || control=$?
if [ "$control" -eq 3 ]; then
  anchor_cases=false
elif [ "$control" -ne 0 ]; then
  progress "the untouched chain does not verify with its anchors, so no tamper case was run"
  exit 1
fi
run_case "field change" field-change
run_case "deleted line" delete-line
run_case "swapped lines" swap-lines
run_case "cut-off end" cut-end 100 "$anchors"
run_case "replaced file" replace-file "$work/other" "$anchors"
run_case "rewritten tail" rewrite-target "$anchors"

progress "$caught of $((caught + missed + skipped)) cases caught, $missed missed, $skipped not checkable"
if [ "$missed" -gt 0 ] || [ "$skipped" -gt 0 ]; then
  exit 1
fi
