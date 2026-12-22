#!/usr/bin/env python3
"""
SOC lab - push variant of the Tines -> Wazuh isolation bridge (no Tines API key needed).

A Cloudflare quick tunnel (cloudflared) publishes this receiver, which listens on 127.0.0.1 only.
When an analyst approves, the Tines story POSTs the job here:

  POST /job   header X-SOC-Token: <shared token>
              body {"job": "isolate"|"release", "agent_id": "001", "agent_ip": "...", "agent_name": "...",
                    "case_id": "...", "alert_time": "...", "approved_at": "..."}
  GET  /health   -> {"status": "ok"}   (no token, used to test the tunnel)

The job is answered with 202 at once, then run in the background with agent_control (same code as the
pull variant, soc-isolation-poller.py) and the result with timings is posted to RESULT_WEBHOOK.

Settings (environment, from /etc/soc-lab/receiver.env and /etc/soc-lab/poller.env):
  SOC_TOKEN        shared secret, also stored in Tines as the credential soc_lab_token
  RESULT_WEBHOOK   Tines webhook of "Receive isolation result"
  LISTEN_PORT      optional, default 8787
"""
import hmac
import importlib.util
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("bridge", os.path.join(HERE, "soc-isolation-poller.py"))
bridge = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bridge)

TOKEN = os.environ.get("SOC_TOKEN", "")
RESULT_WEBHOOK = os.environ.get("RESULT_WEBHOOK", "")
PORT = int(os.environ.get("LISTEN_PORT", "8787"))
MAX_BODY = 16 * 1024
_lock = threading.Lock()  # one active response at a time


def process(job_name, job):
    with _lock:
        try:
            result = bridge.run_job(job_name, job)
        except Exception as e:  # noqa: BLE001 - report every failure back to Tines
            bridge.log(f"{job_name}: failed: {e}")
            result = {"job": job_name, "status": "failed", "case_id": job.get("case_id"),
                      "agent_id": job.get("agent_id"), "agent_name": job.get("agent_name"), "error": str(e)[:300]}
    try:
        status, _ = bridge.http("POST", RESULT_WEBHOOK, body=result)
        bridge.log(f"{job_name}: result for {result.get('case_id')} sent to Tines (HTTP {status})")
    except Exception as e:  # noqa: BLE001
        bridge.log(f"{job_name}: could not send result to Tines: {e}")


class Handler(BaseHTTPRequestHandler):
    server_version = "soc-lab-receiver"

    def _reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):  # keep journald readable, never log headers (token)
        bridge.log(f"http {self.command} {self.path.split('?')[0]} -> {args[1] if len(args) > 1 else ''}")

    def do_GET(self):
        if self.path.split("?")[0] == "/health":
            return self._reply(200, {"status": "ok"})
        return self._reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/job":
            return self._reply(404, {"error": "not found"})
        given = self.headers.get("X-SOC-Token", "")
        if not TOKEN or not hmac.compare_digest(given.encode(), TOKEN.encode()):
            bridge.log("rejected a job with a missing or wrong token")
            return self._reply(401, {"error": "unauthorized"})
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            return self._reply(400, {"error": "bad body size"})
        try:
            job = json.loads(self.rfile.read(length))
        except ValueError:
            return self._reply(400, {"error": "body is not JSON"})
        job_name = str(job.get("job", ""))
        if job_name not in bridge.JOBS:
            return self._reply(400, {"error": "job must be isolate or release"})
        if not re.fullmatch(r"\d{3,5}", str(job.get("agent_id", ""))):
            return self._reply(400, {"error": "bad agent_id"})
        bridge.log(f"{job_name}: accepted job for agent {job['agent_id']} (case {job.get('case_id')})")
        threading.Thread(target=process, args=(job_name, job), daemon=True).start()
        return self._reply(202, {"accepted": True, "job": job_name, "agent_id": job["agent_id"]})


def main():
    if len(TOKEN) < 24:
        raise SystemExit("SOC_TOKEN missing or too short (see /etc/soc-lab/receiver.env)")
    if not RESULT_WEBHOOK:
        raise SystemExit("RESULT_WEBHOOK missing (see /etc/soc-lab/poller.env)")
    bridge.log(f"receiver listening on 127.0.0.1:{PORT}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
