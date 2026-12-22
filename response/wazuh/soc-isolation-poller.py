#!/usr/bin/env python3
"""
SOC lab - on-prem bridge between Tines (cloud) and Wazuh active response (lab network).

Tines cannot reach the lab network, so this service on the Wazuh manager pulls instead:
  every POLL_SECONDS it reads new events of the Tines actions "Isolation approved" and
  "Release approved" through the Tines API, runs the matching Wazuh active response on the
  agent with agent_control, and posts the result (with timings) back to a Tines webhook.

Configuration: environment variables, normally from /etc/soc-lab/poller.env (root only):
  TINES_TENANT          e.g. https://example-tenant.tines.com
  TINES_API_KEY         Tines API key (personal key of the story owner)
  ISOLATE_ACTION_ID     id of the "Isolation approved" action
  RELEASE_ACTION_ID     id of the "Release approved" action
  RESULT_WEBHOOK        Tines webhook URL of "Receive isolation result"
  POLL_SECONDS          optional, default 10

Usage:  soc-isolation-poller.py            run forever (systemd)
        soc-isolation-poller.py --check    test the Tines API and the Wazuh side once, then exit
Only the Python standard library is used.
"""
import datetime as dt
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

AGENT_CONTROL = "/var/ossec/bin/agent_control"
AR_CONF = "/var/ossec/etc/shared/ar.conf"
STATE_FILE = "/var/lib/soc-lab/poller-state.json"
JOBS = {
    # job name: (env var with the Tines action id, payload key of that action, Wazuh command name)
    "isolate": ("ISOLATE_ACTION_ID", "isolation_approved", "soc-isolate"),
    "release": ("RELEASE_ACTION_ID", "release_approved", "soc-release"),
}


def log(msg):
    print(f"{dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}", flush=True)


def cfg(name, default=None):
    val = os.environ.get(name, default)
    if val is None or val == "":
        sys.exit(f"missing setting {name} (see /etc/soc-lab/poller.env)")
    return val


def _tls_context():
    # Wazuh's bundled Python has no CA store of its own: use the system bundle.
    for ca in (os.environ.get("SSL_CERT_FILE"), "/etc/pki/tls/certs/ca-bundle.crt",
               "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"):
        if ca and os.path.isfile(ca):
            return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


TLS = _tls_context()


def http(method, url, body=None, api=False, timeout=20):
    headers = {"Content-Type": "application/json", "User-Agent": "soc-lab-isolation-poller"}
    if api:
        headers["Authorization"] = "Bearer " + cfg("TINES_API_KEY")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=TLS) as resp:
        raw = resp.read().decode() or "{}"
        return resp.status, json.loads(raw)


def action_events(action_id, since_id):
    """New events of one Tines action, oldest first."""
    url = f"{cfg('TINES_TENANT').rstrip('/')}/api/v1/agents/{int(action_id)}/events?per_page=100"
    if since_id:
        url += f"&since_id={int(since_id)}"
    _, body = http("GET", url, api=True)
    events = body.get("events", [])
    return sorted(events, key=lambda e: int(e["id"]))


def find_job(payload, key):
    """The action's own output: payload[key], or payload itself; searched recursively as a fallback."""
    if isinstance(payload, dict):
        if isinstance(payload.get(key), dict):
            return payload[key]
        if "agent_id" in payload and "job" in payload:
            return payload
        for v in payload.values():
            found = find_job(v, key)
            if found:
                return found
    return None


def ar_name(command):
    """agent_control -f wants '<command><timeout>', e.g. soc-isolate0. Read it from ar.conf."""
    try:
        with open(AR_CONF) as fh:
            for line in fh:
                first = line.split(" ", 1)[0].strip()
                if re.fullmatch(re.escape(command) + r"\d+", first):
                    return first
    except OSError:
        pass
    return command + "0"


def parse_time(text):
    if not text:
        return None
    t = str(text).strip().replace("Z", "+0000")
    t = re.sub(r"([+-]\d\d):(\d\d)$", r"\1\2", t)  # +00:00 -> +0000
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            return dt.datetime.strptime(t, fmt)
        except ValueError:
            continue
    return None


def seconds_between(a, b):
    if a and b:
        return round((b - a).total_seconds(), 1)
    return None


def run_job(job_name, job):
    agent_id = str(job.get("agent_id", ""))
    if not re.fullmatch(r"\d{3,5}", agent_id):
        raise ValueError(f"bad agent_id {agent_id!r}")
    agent_ip = str(job.get("agent_ip", ""))
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", agent_ip):
        agent_ip = "127.0.0.1"  # -b needs an IP; the soc-* scripts ignore it
    command = JOBS[job_name][2]
    name = ar_name(command)
    cmd = [AGENT_CONTROL, "-b", agent_ip, "-f", name, "-u", agent_id]
    log(f"{job_name}: running {' '.join(cmd)} (case {job.get('case_id')})")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    executed = dt.datetime.now(dt.timezone.utc)
    out = (proc.stdout + proc.stderr).strip()
    ok = proc.returncode == 0 and "error" not in out.lower()
    log(f"{job_name}: agent_control rc={proc.returncode} ok={ok} output={out[:300]!r}")

    alert_t, approved_t = parse_time(job.get("alert_time")), parse_time(job.get("approved_at"))
    return {
        "job": job_name,
        "status": "ok" if ok else "failed",
        "case_id": job.get("case_id"),
        "agent_id": agent_id,
        "agent_name": job.get("agent_name"),
        "agent_ip": job.get("agent_ip"),
        "alert_time": job.get("alert_time"),
        "approved_at": job.get("approved_at"),
        "executed_at": executed.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "seconds_alert_to_approval": seconds_between(alert_t, approved_t),
        "seconds_approval_to_executed": seconds_between(approved_t, executed),
        "seconds_alert_to_executed": seconds_between(alert_t, executed),
        "active_response": name,
        "agent_control_output": out[:500],
    }


def load_state():
    try:
        with open(STATE_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE_FILE)


def latest_event_id(action_id):
    """Highest existing event id (walks the pages), so old approvals are never replayed."""
    top, page = 0, 1
    while page <= 50:
        url = f"{cfg('TINES_TENANT').rstrip('/')}/api/v1/agents/{int(action_id)}/events?per_page=500&page={page}"
        _, body = http("GET", url, api=True)
        ids = [int(e["id"]) for e in body.get("events", [])]
        if ids:
            top = max(top, max(ids))
        if not (body.get("meta") or {}).get("next_page"):
            break
        page += 1
    return top


def check():
    print(f"Tines tenant: {cfg('TINES_TENANT')}")
    for job_name, (env, _, command) in JOBS.items():
        action_id = cfg(env)
        try:
            events = action_events(action_id, None)
            print(f"[OK]   Tines API: action {job_name} ({action_id}) readable, {len(events)} recent event(s)")
        except urllib.error.HTTPError as e:
            print(f"[FAIL] Tines API: action {job_name} ({action_id}) -> HTTP {e.code} (401 = bad key, 404 = wrong id or no access)")
            return 1
        print(f"[OK]   Wazuh active response name for {command}: {ar_name(command)}")
    with open(AR_CONF) as fh:
        if "soc-isolate" not in fh.read():
            print(f"[FAIL] soc-isolate is not in {AR_CONF} - is the <command>/<active-response> block in ossec.conf and the manager restarted?")
            return 1
    print("[OK]   ar.conf contains the soc-isolate / soc-release responses")
    print("CHECK-OK")
    return 0


def main():
    if "--check" in sys.argv:
        sys.exit(check())
    poll = max(5, int(os.environ.get("POLL_SECONDS", "10")))
    result_url = cfg("RESULT_WEBHOOK")
    state = load_state()
    for job_name, (env, _, _) in JOBS.items():
        if job_name not in state:
            state[job_name] = latest_event_id(cfg(env))
            log(f"{job_name}: starting after existing event id {state[job_name]}")
    save_state(state)
    log(f"polling Tines every {poll}s")
    while True:
        for job_name, (env, key, _) in JOBS.items():
            try:
                events = action_events(cfg(env), state.get(job_name))
            except Exception as e:  # network / API problems: try again next round
                log(f"{job_name}: Tines API error: {e}")
                continue
            for ev in events:
                state[job_name] = int(ev["id"])
                save_state(state)  # advance first: a failing job is reported once, never retried in a loop
                job = find_job(ev.get("payload") or {}, key)
                if not job:
                    log(f"{job_name}: event {ev['id']} has no job payload, skipped")
                    continue
                try:
                    result = run_job(job_name, job)
                except Exception as e:
                    log(f"{job_name}: event {ev['id']} failed: {e}")
                    result = {"job": job_name, "status": "failed", "case_id": job.get("case_id"),
                              "agent_id": job.get("agent_id"), "agent_name": job.get("agent_name"),
                              "error": str(e)[:300]}
                try:
                    status, _ = http("POST", result_url, body=result)
                    log(f"{job_name}: result for {result.get('case_id')} sent to Tines (HTTP {status})")
                except Exception as e:
                    log(f"{job_name}: could not send result to Tines: {e}")
        time.sleep(poll)


if __name__ == "__main__":
    main()
