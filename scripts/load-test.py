#!/usr/bin/env python3
"""The measuring and the arithmetic of scripts/load-test.sh (T24: NFR-1, NFR-3, NFR-4, TST-4). Standard library only.

Run with python3 -I. The script calls it as:
    load-test.py token <status> <response> <token-out> <meta-out> <min-remaining-s>
        read Keycloak's client-credentials response for records-reader; check the client (azp), the records.read scope,
        the permits-gateway audience and that the token has at least <min-remaining-s> left; only then write the bare
        token to <token-out> (a new file, mode 0600) and what was checked, never the token, to <meta-out>
    load-test.py sample <container> <out.jsonl> <stop-file>
        start `docker stats --no-stream` for <container> once a second, on a fixed schedule whatever each call takes,
        until <stop-file> exists; one JSON line per reading (when it was started and when it came back, the memory)
    load-test.py startup <container> <keycloak-container> <ready-url> <count> <out.json>
        <count> times: stop <container> (docker stop, SIGTERM, 60 s grace), check that Keycloak is healthy, then time
        `docker start` until the first 200 from <ready-url>, a poll started every 50 ms in a thread of its own
    load-test.py decisions <audit-folder> <out.json>
        count the entries of a copy of the audit folder by type (whole lines only) and the decision entries that are
        the load test's request: allow, route records-rest, rule read-records, GET /api/records/R-2001
    load-test.py hardware <out.json>
        CPU model and count (/proc/cpuinfo, nproc), memory (free -m), docker info, kernel, and the runner's image
    load-test.py summarize <out-dir> <runs>
        read everything above from <out-dir> and write results.json and summary.md there

Exit codes: 0 done (summarize: every check passed); 1 a check failed (summarize: the run does not count, and
summary.md says why); 2 usage or setup error. Nothing written or printed holds the token or any part of it (IDN-8).
"""

import base64
import http.client
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

LOG_NAME = re.compile(r"audit-[0-9]{6}\.jsonl", re.ASCII)
# The method of docs/performance.md; scripts/load-test.sh and tests/load/records.js use the same values.
RATE = 200
WARMUP_S = 30
MEASURED_S = 60
LAST_WINDOW_S = 30
TARGETS = ("direct", "gateway")
CLIENT = "records-reader"
SCOPE = "records.read"
AUDIENCE = "permits-gateway"
REQUEST = {"decision": "allow", "route_id": "records-rest", "rule_id": "read-records", "method": "GET",
           "path": "/api/records/R-2001"}
POLL_INTERVAL_S = 0.05
# Each poll's own timeout; polls overlap, so it never holds up the next one.
POLL_TIMEOUT_S = 2.0
MAX_POLL_GAP_MS = 100.0
START_TIMEOUT_S = 60.0
# A docker stats reading is started once a second; the last 30 s of the measured minute must hold at least this many.
MIN_LAST_WINDOW_SAMPLES = 25
EXPECTED_NANO_CPUS = 2_000_000_000
EXPECTED_MEMORY = 4 * 1024 ** 3


def fail(message):
    print("load-test.py: %s" % message, file=sys.stderr)
    return 2


def plain(value):
    text = value if isinstance(value, str) else json.dumps(value)
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# --- token -------------------------------------------------------------------------------------------------------

def token_claims(token):
    """The token's payload, read without any check, only to see what it holds."""
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def token(status, response_path, token_path, meta_path, min_remaining):
    response = read_json(response_path)
    if not isinstance(response, dict):
        response = {}
    access = response.get("access_token")
    if status != "200" or not isinstance(access, str) or not access:
        # An error response holds Keycloak's error code and description, never a token.
        print("the token request was answered %s: %s" % (plain(status), plain(response.get("error", "no error code"))))
        return 1
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", access, re.ASCII):
        print("the token response holds an access_token that is not a compact JWT")
        return 1
    claims = token_claims(access)
    now = time.time()
    scopes = claims.get("scope", "").split() if isinstance(claims.get("scope"), str) else []
    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    exp = claims.get("exp")
    iat = claims.get("iat")
    problems = []
    if claims.get("azp") != CLIENT:
        problems.append("the token is from client %s, not %s" % (plain(claims.get("azp", "none")), CLIENT))
    if SCOPE not in scopes:
        problems.append("the token has no %s scope" % SCOPE)
    if AUDIENCE not in audiences:
        problems.append("the token's audience has no %s" % AUDIENCE)
    if not isinstance(exp, int):
        problems.append("the token has no exp")
        remaining = None
    else:
        remaining = exp - now
        if remaining < min_remaining:
            problems.append("the token has %.0f s left, less than the %d s a k6 run needs" % (remaining, min_remaining))
    if problems:
        print("; ".join(problems))
        return 1
    try:
        os.unlink(token_path)
    except FileNotFoundError:
        pass
    descriptor = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(access + "\n")
    meta = {"client": CLIENT, "scope": SCOPE, "audience": AUDIENCE, "fetched_at": round(now, 3),
            "lifetime_s": exp - iat if isinstance(iat, int) else None, "remaining_s": round(remaining, 1),
            "min_remaining_s": min_remaining}
    write_json(meta_path, meta)
    print("token for %s (%s): lifetime %s s, %.0f s left, at least %d s needed" % (
        CLIENT, SCOPE, meta["lifetime_s"], remaining, min_remaining))
    return 0


# --- docker stats ------------------------------------------------------------------------------------------------

UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4,
         "kB": 1000, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4}
SIZE = re.compile(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)\s*")


def parse_size(text):
    match = SIZE.fullmatch(text)
    if not match or match.group(2) not in UNITS:
        return None
    return int(float(match.group(1)) * UNITS[match.group(2)])


def one_sample(container, started, lock, handle):
    try:
        done = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", container],
                              capture_output=True, text=True, timeout=30, check=False)
        output, code = done.stdout.strip(), done.returncode
    except subprocess.TimeoutExpired:
        output, code = "", -1
    finished = time.time()
    record = {"started": round(started, 3), "finished": round(finished, 3), "exit": code}
    try:
        stats = json.loads(output.splitlines()[-1]) if output else {}
    except ValueError:
        stats = {}
    usage = stats.get("MemUsage") if isinstance(stats, dict) else None
    if isinstance(usage, str):
        record["mem_usage"] = usage
        record["mem_bytes"] = parse_size(usage.split("/")[0])
        record["cpu_perc"] = stats.get("CPUPerc")
    with lock:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


def sample(container, out_path, stop_path):
    lock = threading.Lock()
    threads = []
    deadline = time.monotonic() + 600
    with open(out_path, "a", encoding="utf-8") as handle:
        tick = time.monotonic()
        while not os.path.exists(stop_path) and time.monotonic() < deadline:
            thread = threading.Thread(target=one_sample, args=(container, time.time(), lock, handle))
            thread.start()
            threads.append(thread)
            tick += 1.0
            time.sleep(max(0.0, tick - time.monotonic()))
        for thread in threads:
            thread.join()
    return 0


# --- startup -----------------------------------------------------------------------------------------------------

def docker(*args, timeout=120):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False)


def ready_once(url):
    """The status of one GET, or None when there is no HTTP answer (refused, reset, timed out)."""
    try:
        with urllib.request.urlopen(url, timeout=POLL_TIMEOUT_S) as answer:
            return answer.status
    except urllib.error.HTTPError as error:
        return error.code
    except (OSError, ValueError, http.client.HTTPException):
        return None


def poll(url, polls, lock):
    started = time.monotonic()
    status = ready_once(url)
    ended = time.monotonic()
    with lock:
        polls.append((started, ended, status))


def one_start(container, keycloak, url, number):
    """Stops the gateway, then times docker start until the first 200 from url. A poll starts every 50 ms on a fixed
    schedule, each in its own thread, so that a slow answer never delays the next poll; the time is when the first 200
    came back."""
    stopped = docker("stop", "--time", "60", container, timeout=90)
    if stopped.returncode != 0:
        raise SetupError("docker stop %s failed: %s" % (container, stopped.stderr.strip()))
    running = docker("inspect", "-f", "{{.State.Running}}", container).stdout.strip()
    if running != "false":
        raise SetupError("%s still runs after docker stop" % container)
    health = docker("inspect", "-f", "{{.State.Health.Status}}", keycloak).stdout.strip()
    if health != "healthy":
        raise SetupError("Keycloak (%s) is %s, not healthy, before start %d" % (keycloak, health or "unknown", number))
    if ready_once(url) == 200:
        raise SetupError("%s answers 200 while the gateway is stopped" % url)
    polls = []
    lock = threading.Lock()
    threads = []
    t0 = time.monotonic()
    process = subprocess.Popen(["docker", "start", container], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               text=True)
    start_returned = None
    tick = t0
    while True:
        thread = threading.Thread(target=poll, args=(url, polls, lock), daemon=True)
        thread.start()
        threads.append(thread)
        if start_returned is None and process.poll() is not None:
            start_returned = time.monotonic()
            if process.returncode != 0:
                raise SetupError("docker start %s failed: %s" % (container, process.stderr.read().strip()))
        with lock:
            ready = [ended for _, ended, status in polls if status == 200]
        if ready:
            break
        if time.monotonic() - t0 > START_TIMEOUT_S:
            process.kill()
            raise SetupError("start %d: no 200 from %s within %.0f s" % (number, url, START_TIMEOUT_S))
        tick += POLL_INTERVAL_S
        time.sleep(max(0.0, tick - time.monotonic()))
    for thread in threads:
        thread.join(timeout=5)
    process.wait(timeout=60)
    if process.returncode != 0:
        raise SetupError("docker start %s failed: %s" % (container, process.stderr.read().strip()))
    if start_returned is None:
        start_returned = time.monotonic()
    with lock:
        starts = sorted(started for started, _, _ in polls)
        ready_at = min(ended for _, ended, status in polls if status == 200)
    gaps = [later - earlier for earlier, later in zip(starts, starts[1:])]
    return {"start": number, "ready_ms": round((ready_at - t0) * 1000, 1),
            "docker_start_returned_ms": round((start_returned - t0) * 1000, 1), "polls": len(starts),
            "first_poll_ms": round((starts[0] - t0) * 1000, 1),
            "max_poll_gap_ms": round(max(gaps) * 1000, 1) if gaps else 0.0}


class SetupError(Exception):
    pass


def startup(container, keycloak, url, count, out_path):
    # The polls go to 127.0.0.1 only, never through a proxy.
    urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
    starts = []
    for number in range(1, count + 1):
        try:
            entry = one_start(container, keycloak, url, number)
        except SetupError as error:
            return fail(str(error))
        starts.append(entry)
        print("start %d: ready after %.1f ms (%d polls, the longest gap between two %.1f ms)" % (
            number, entry["ready_ms"], entry["polls"], entry["max_poll_gap_ms"]))
    write_json(out_path, {"starts": starts, "poll_interval_ms": POLL_INTERVAL_S * 1000,
                          "poll_timeout_ms": POLL_TIMEOUT_S * 1000, "url": url})
    return 0


# --- audit -------------------------------------------------------------------------------------------------------

def decisions(folder, out_path):
    files = sorted(path for path in Path(folder).iterdir() if LOG_NAME.fullmatch(path.name))
    by_type = {}
    total = 0
    matching = 0
    partial = 0
    last_seq = None
    for path in files:
        data = path.read_bytes()
        lines = data.split(b"\n")
        # A live copy can end in a line still being written: only whole lines count.
        if lines and lines[-1]:
            partial += 1
        for line in lines[:-1]:
            if not line:
                continue
            entry = json.loads(line)
            kind = entry.get("type")
            by_type[kind] = by_type.get(kind, 0) + 1
            last_seq = entry.get("seq", last_seq)
            if kind == "decision":
                total += 1
                if all(entry.get(key) == value for key, value in REQUEST.items()):
                    matching += 1
    result = {"files": [path.name for path in files], "by_type": by_type, "decision_entries": total,
              "matching_decision_entries": matching, "completion_entries": by_type.get("completion", 0),
              "partial_last_lines": partial, "last_seq": last_seq}
    write_json(out_path, result)
    print("%d decision entries (%d of them the load test's request), %d completion entries, in %d files" % (
        total, matching, result["completion_entries"], len(files)))
    return 0


# --- hardware ----------------------------------------------------------------------------------------------------

def command_text(*args):
    try:
        return subprocess.run(list(args), capture_output=True, text=True, timeout=60, check=False).stdout.strip()
    except OSError:
        return ""


def hardware(out_path):
    models = []
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition(":")
            if key.strip() == "model name":
                models.append(value.strip())
    except OSError:
        pass
    try:
        info = json.loads(command_text("docker", "info", "--format", "{{json .}}"))
    except ValueError:
        info = {}
    keep = ("ServerVersion", "NCPU", "MemTotal", "KernelVersion", "OperatingSystem", "OSType", "Architecture",
            "CgroupVersion", "CgroupDriver", "Driver")
    result = {
        "cpu_models": sorted(set(models)),
        "cpuinfo_processors": len(models),
        "nproc": command_text("nproc"),
        "free_m": command_text("free", "-m"),
        "uname": command_text("uname", "-srm"),
        "docker_info": {key: info.get(key) for key in keep},
        "docker_compose": command_text("docker", "compose", "version", "--short"),
        "runner": {key: os.environ.get(key) for key in ("RUNNER_NAME", "RUNNER_OS", "RUNNER_ARCH",
                                                         "RUNNER_ENVIRONMENT", "ImageOS", "ImageVersion")},
    }
    write_json(out_path, result)
    print("hardware: %s, %s processors (nproc %s), docker %s" % (
        "; ".join(result["cpu_models"]) or "unknown CPU", len(models), result["nproc"],
        result["docker_info"].get("ServerVersion")))
    return 0


# --- summary -----------------------------------------------------------------------------------------------------

def metric(summary, name, field):
    values = summary.get("metrics", {}).get(name, {}).get("values", {})
    value = values.get(field)
    return value if isinstance(value, (int, float)) else None


def load_target(out, number, target, problems):
    where = "run %d %s" % (number, target)
    try:
        k6_exit = (out / "k6" / ("run-%d-%s.exit" % (number, target))).read_text(encoding="utf-8").strip()
    except OSError:
        k6_exit = None
    if k6_exit != "0":
        problems.append("%s: k6 exited %s" % (where, plain(k6_exit or "without an exit code")))
    summary = read_json(out / "k6" / ("run-%d-%s.json" % (number, target)))
    if not isinstance(summary, dict):
        problems.append("%s: no k6 summary" % where)
        return None
    sent = {}
    errors = 0
    dropped = 0
    for scenario in ("warmup", "measured"):
        sent[scenario] = int(metric(summary, "http_reqs{scenario:%s}" % scenario, "count") or 0)
        errors += int(metric(summary, "request_errors{scenario:%s}" % scenario, "count") or 0)
        # A scenario without dropped iterations may have no submetric at all.
        dropped += int(metric(summary, "dropped_iterations{scenario:%s}" % scenario, "count") or 0)
    errors_metric = metric(summary, "request_errors", "count")
    if errors_metric is None:
        problems.append("%s: the k6 summary has no request_errors metric" % where)
    duration = "http_req_duration{scenario:measured}"
    result = {
        "sent_total": sent["warmup"] + sent["measured"],
        "sent_warmup": sent["warmup"],
        "sent_measured": sent["measured"],
        "reached_rate_rps": round(sent["measured"] / MEASURED_S, 2),
        "errors": errors,
        "dropped_iterations": dropped,
        "p50_ms": metric(summary, duration, "p(50)"),
        "p95_ms": metric(summary, duration, "p(95)"),
        "p99_ms": metric(summary, duration, "p(99)"),
        "avg_ms": metric(summary, duration, "avg"),
        "max_ms": metric(summary, duration, "max"),
        "k6_run_ms": summary.get("state", {}).get("testRunDurationMs"),
        "started_ms": (summary.get("setup_data") or {}).get("started_ms"),
    }
    if errors:
        problems.append("%s: %d requests failed (not a 200 with the record)" % (where, errors))
    if dropped:
        problems.append("%s: %d dropped iterations" % (where, dropped))
    if sent["measured"] == 0 or None in (result["p50_ms"], result["p95_ms"], result["p99_ms"]):
        problems.append("%s: no measured requests" % where)
    meta = read_json(out / "tokens" / ("run-%d-%s.json" % (number, target)))
    result["token_remaining_s"] = meta.get("remaining_s") if isinstance(meta, dict) else None
    return result


def load_memory(out, number, target, started_ms, problems):
    where = "run %d %s" % (number, target)
    path = out / "stats" / ("run-%d-%s.jsonl" % (number, target))
    samples = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                samples.append(json.loads(line))
    except (OSError, ValueError):
        problems.append("%s: no docker stats samples" % where)
        return None
    if not isinstance(started_ms, (int, float)):
        problems.append("%s: the k6 summary has no start time to place the samples by" % where)
        return None
    start = started_ms / 1000
    good = [s for s in samples if isinstance(s.get("mem_bytes"), int)]
    run = [s["mem_bytes"] for s in good if start <= s["finished"] <= start + WARMUP_S + MEASURED_S]
    measured = [s["mem_bytes"] for s in good if start + WARMUP_S <= s["finished"] <= start + WARMUP_S + MEASURED_S]
    last = [s["mem_bytes"] for s in good
            if start + WARMUP_S + MEASURED_S - LAST_WINDOW_S <= s["finished"] <= start + WARMUP_S + MEASURED_S]
    result = {
        "samples": len(samples),
        "failed_samples": len(samples) - len(good),
        "samples_in_run": len(run),
        "samples_in_last_window": len(last),
        "peak_bytes": max(run) if run else None,
        "peak_measured_bytes": max(measured) if measured else None,
        "mean_last_window_bytes": round(statistics.fmean(last)) if last else None,
    }
    if target == "gateway" and len(last) < MIN_LAST_WINDOW_SAMPLES:
        problems.append("%s: %d docker stats samples in the last %d s of the measured minute, fewer than %d" % (
            where, len(last), LAST_WINDOW_S, MIN_LAST_WINDOW_SAMPLES))
    return result


def mib(value):
    return "%.1f MiB" % (value / 1024 ** 2) if isinstance(value, (int, float)) else "n/a"


def ms(value):
    return "%.2f ms" % value if isinstance(value, (int, float)) else "n/a"


def signed_ms(value):
    return "%+.2f ms" % value if isinstance(value, (int, float)) else "n/a"


def summarize(out_dir, runs):
    out = Path(out_dir)
    problems = []
    meta = read_json(out / "meta.json") or {}
    limits = read_json(out / "limits.json") or {}
    if limits.get("nano_cpus") != EXPECTED_NANO_CPUS or limits.get("memory") != EXPECTED_MEMORY:
        problems.append("the gateway container's limits are %s CPUs and %s bytes, not 2 and 4 GiB" % (
            plain(limits.get("nano_cpus")), plain(limits.get("memory"))))

    startup_data = read_json(out / "startup.json")
    startup_result = None
    if not isinstance(startup_data, dict) or not startup_data.get("starts"):
        problems.append("no startup measurement")
    else:
        times = [s["ready_ms"] for s in startup_data["starts"]]
        gaps = [s["max_poll_gap_ms"] for s in startup_data["starts"]]
        startup_result = {"starts_ms": times, "median_ms": round(statistics.median(times), 1),
                          "slowest_ms": max(times), "max_poll_gap_ms": max(gaps),
                          "poll_interval_ms": startup_data.get("poll_interval_ms")}
        if max(gaps) > MAX_POLL_GAP_MS:
            problems.append("readiness was not polled at least every %.0f ms (the longest gap was %.1f ms)" % (
                MAX_POLL_GAP_MS, max(gaps)))

    run_results = []
    previous = read_json(out / "audit" / "baseline.json")
    if not isinstance(previous, dict):
        problems.append("no decision count before the first run")
        previous = {"decision_entries": 0}
    sent_through_gateway = 0
    for number in range(1, runs + 1):
        run_problems = []
        entry = {"run": number}
        for target in TARGETS:
            result = load_target(out, number, target, run_problems)
            if result is not None:
                result["memory"] = load_memory(out, number, target, result.pop("started_ms"), run_problems)
            entry[target] = result
            counted = read_json(out / "audit" / ("run-%d-%s.json" % (number, target)))
            if not isinstance(counted, dict):
                run_problems.append("run %d %s: no decision count after it" % (number, target))
                continue
            delta = counted["decision_entries"] - previous["decision_entries"]
            expected = (result or {}).get("sent_total", 0) if target == "gateway" else 0
            entry["%s_decision_entries_added" % target] = delta
            if delta != expected:
                run_problems.append("run %d %s: %d decision entries were added, %d requests went through the gateway"
                                    % (number, target, delta, expected))
            previous = counted
        if entry.get("gateway"):
            sent_through_gateway += entry["gateway"]["sent_total"]
        if entry.get("direct") and entry.get("gateway"):
            entry["added_latency_estimate_ms"] = {
                key: (round(entry["gateway"][key] - entry["direct"][key], 3)
                      if None not in (entry["gateway"][key], entry["direct"][key]) else None)
                for key in ("p50_ms", "p95_ms", "p99_ms")}
        entry["counts"] = not run_problems
        entry["problems"] = run_problems
        problems.extend(run_problems)
        run_results.append(entry)

    final = read_json(out / "audit" / "final.json")
    verify_report = None
    try:
        verify_report = json.loads((out / "verify.json").read_text(encoding="utf-8").strip().splitlines()[0])
    except (OSError, ValueError, IndexError):
        pass
    verify_exit = (out / "verify.exit").read_text(encoding="utf-8").strip() if (out / "verify.exit").exists() else None
    verify_ok = (verify_exit == "0" and isinstance(verify_report, dict) and verify_report.get("result") == "ok"
                 and verify_report.get("problem") is None)
    if not verify_ok:
        problems.append("gravenward verify did not pass (exit %s)" % plain(verify_exit))
    audit = {"sent_through_gateway": sent_through_gateway, "verify_exit": verify_exit, "verify_ok": verify_ok,
             "verify_checked": (verify_report or {}).get("checked") if isinstance(verify_report, dict) else None,
             "verify_warning_count": verify_report.get("warning_count") if isinstance(verify_report, dict) else None}
    if not isinstance(final, dict):
        problems.append("no decision count after the gateway stopped")
    else:
        audit.update({"decision_entries": final["decision_entries"],
                      "matching_decision_entries": final["matching_decision_entries"],
                      "completion_entries": final["completion_entries"], "by_type": final["by_type"],
                      "files": len(final["files"])})
        if final["decision_entries"] != sent_through_gateway:
            problems.append("the chain holds %d decision entries; k6 sent %d requests through the gateway" % (
                final["decision_entries"], sent_through_gateway))
        if final["matching_decision_entries"] != final["decision_entries"]:
            problems.append("%d decision entries are not the load test's allowed request" % (
                final["decision_entries"] - final["matching_decision_entries"]))
        if final["partial_last_lines"]:
            problems.append("the stopped gateway's log ends in a partly written line")

    results = {
        "ok": not problems,
        "problems": problems,
        "meta": meta,
        "method": {"rate_rps": RATE, "warmup_s": WARMUP_S, "measured_s": MEASURED_S,
                   "memory_last_window_s": LAST_WINDOW_S, "request": "GET /api/records/R-2001 with a records-reader "
                   "client-credentials token (scope records.read)", "gateway_limits": limits},
        "hardware": read_json(out / "hardware.json"),
        "startup": startup_result,
        "runs": run_results,
        "audit": audit,
    }
    write_json(out / "results.json", results)
    (out / "summary.md").write_text(markdown(results), encoding="utf-8")
    print("results.json and summary.md written; %s" % ("every check passed" if not problems else
                                                       "%d problems" % len(problems)))
    for problem in problems:
        print("  - %s" % problem)
    return 0 if not problems else 1


def markdown(results):
    meta = results["meta"]
    hw = results.get("hardware") or {}
    info = hw.get("docker_info") or {}
    lines = ["## Load test (T24: NFR-1, NFR-3, NFR-4, TST-4)", ""]
    lines.append("**%s.** %s" % (
        "Every check passed" if results["ok"] else "This run does not count",
        "Shared GitHub-hosted runner numbers: they say how this runner did, not what a dedicated host does."))
    if meta.get("run_url"):
        lines += ["", "Run: %s (commit `%s`, k6 image `%s`)" % (meta["run_url"], meta.get("commit", "?"),
                                                                  meta.get("k6_image", "?"))]
    if results["problems"]:
        lines += ["", "Problems:"] + ["- %s" % plain(problem) for problem in results["problems"]]
    lines += ["", "### Hardware", "",
              "- CPU: %s; %s processors in /proc/cpuinfo, nproc %s" % (
                  "; ".join(hw.get("cpu_models") or ["unknown"]), hw.get("cpuinfo_processors"), hw.get("nproc")),
              "- Docker: %s, %s CPUs, %s total memory, %s, cgroup v%s (%s)" % (
                  info.get("ServerVersion"), info.get("NCPU"), mib(info.get("MemTotal")),
                  info.get("OperatingSystem"), info.get("CgroupVersion"), info.get("CgroupDriver")),
              "- Kernel: %s; runner image: %s %s" % (hw.get("uname"), (hw.get("runner") or {}).get("ImageOS"),
                                                      (hw.get("runner") or {}).get("ImageVersion")),
              "", "```", hw.get("free_m") or "free -m: n/a", "```"]
    lines += ["", "### Latency at %d requests per second (measured minute, after %d s of warm-up)" % (
        RATE, WARMUP_S), "",
        "| Run | Target | Sent (warm-up + measured) | Rate reached | Errors | Dropped | p50 | p95 | p99 |",
        "|---|---|---|---|---|---|---|---|---|"]
    for run in results["runs"]:
        for target in TARGETS:
            r = run.get(target)
            if not r:
                lines.append("| %d | %s | n/a | | | | | | |" % (run["run"], target))
                continue
            lines.append("| %d | %s | %d + %d | %.2f/s | %d | %d | %s | %s | %s |" % (
                run["run"], target, r["sent_warmup"], r["sent_measured"], r["reached_rate_rps"], r["errors"],
                r["dropped_iterations"], ms(r["p50_ms"]), ms(r["p95_ms"]), ms(r["p99_ms"])))
    lines += ["", "Estimate of added latency (gateway minus direct, two separate k6 runs, so an estimate):", "",
              "| Run | Counts | p50 | p95 | p99 |", "|---|---|---|---|---|"]
    for run in results["runs"]:
        added = run.get("added_latency_estimate_ms") or {}
        lines.append("| %d | %s | %s | %s | %s |" % (run["run"], "yes" if run["counts"] else "**no**",
                                                    signed_ms(added.get("p50_ms")), signed_ms(added.get("p95_ms")),
                                                    signed_ms(added.get("p99_ms"))))
    lines += ["", "### Gateway memory (docker stats, one reading started each second)", "",
              "| Run | Peak (warm-up + measured) | Mean, last %d s of the measured minute | Readings in that window |"
              % LAST_WINDOW_S, "|---|---|---|---|"]
    for run in results["runs"]:
        memory = (run.get("gateway") or {}).get("memory") or {}
        lines.append("| %d | %s | %s | %s |" % (run["run"], mib(memory.get("peak_bytes")),
                                                 mib(memory.get("mean_last_window_bytes")),
                                                 memory.get("samples_in_last_window", "n/a")))
    startup_result = results.get("startup")
    lines += ["", "### Startup (NFR-4): `docker start` to the first 200 on /healthz/ready", ""]
    if startup_result:
        lines += ["- Median of %d starts: %.1f ms; slowest: %.1f ms" % (
            len(startup_result["starts_ms"]), startup_result["median_ms"], startup_result["slowest_ms"]),
            "- All starts: %s ms" % ", ".join("%.1f" % value for value in startup_result["starts_ms"]),
            "- Polled every %.0f ms; the longest gap between two polls was %.1f ms" % (
                startup_result["poll_interval_ms"], startup_result["max_poll_gap_ms"])]
    else:
        lines.append("- not measured")
    audit = results["audit"]
    checked = audit.get("verify_checked") or {}
    lines += ["", "### Audit chain (TST-4, AUD-8)", "",
              "- Requests k6 sent through the gateway (warm-up and measured, every run): %d" % (
                  audit["sent_through_gateway"]),
              "- Decision entries in the chain: %s (of them the load test's allowed request: %s); completion entries: "
              "%s; log files: %s" % (
                  audit.get("decision_entries", "n/a"), audit.get("matching_decision_entries", "n/a"),
                  audit.get("completion_entries", "n/a"), audit.get("files", "n/a")),
              "- `gravenward verify`: exit %s, %s entries in %s files checked, %s warnings" % (
                  audit.get("verify_exit"), checked.get("entries", "?"), checked.get("files", "?"),
                  audit.get("verify_warning_count", "?")), ""]
    return "\n".join(lines)


def main(args):
    commands = {
        "token": 5,
        "sample": 3,
        "startup": 5,
        "decisions": 2,
        "hardware": 1,
        "summarize": 2,
    }
    if not args or args[0] not in commands or len(args) - 1 != commands[args[0]]:
        print(__doc__, file=sys.stderr)
        return 2
    command, rest = args[0], args[1:]
    if command == "token":
        if not rest[4].isdigit():
            return fail("min-remaining-s must be a whole number")
        return token(rest[0], rest[1], rest[2], rest[3], int(rest[4]))
    if command == "sample":
        return sample(*rest)
    if command == "startup":
        if not rest[3].isdigit() or int(rest[3]) < 1:
            return fail("count must be a whole number of 1 or more")
        return startup(rest[0], rest[1], rest[2], int(rest[3]), rest[4])
    if command == "decisions":
        return decisions(*rest)
    if command == "hardware":
        return hardware(*rest)
    if not rest[1].isdigit() or int(rest[1]) < 1:
        return fail("runs must be a whole number of 1 or more")
    return summarize(rest[0], int(rest[1]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
