#!/usr/bin/env python3
"""Sample webhook handlers for local testing: idempotent vs naive.

Both verify the Stripe-Signature header and expose GET /state with a
"side_effects" counter so the fixture runner can judge duplicate
processing. The naive handler applies side effects on every delivery;
the idempotent one dedupes on event id.

  python3 handlers.py --mode idempotent --port 8001
  python3 handlers.py --mode naive      --port 8002

Local simulation only. Not affiliated with Stripe.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

for _cand in (os.path.join(os.path.dirname(__file__), "..", "free"),
              os.path.join(os.path.dirname(__file__), "..")):
    if os.path.exists(os.path.join(_cand, "stripe_webhook_fixtures.py")):
        sys.path.insert(0, _cand)
        break
from stripe_webhook_fixtures import DEFAULT_SECRET, verify_signature  # noqa: E402


def make_server(mode: str, port: int, secret: str = DEFAULT_SECRET,
                slow_first: bool = False) -> ThreadingHTTPServer:
    state = {"side_effects": 0, "processed_event_ids": [],
             "deliveries": 0}
    lock = threading.Lock()
    seen_deliveries: set[str] = set()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, code: int, obj: dict):
            payload = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path == "/state":
                with lock:
                    self._reply(200, dict(state))
            else:
                self._reply(404, {"error": "not found"})

        def do_POST(self):
            body = self.rfile.read(
                int(self.headers.get("Content-Length", 0)))
            if not verify_signature(
                    body, self.headers.get("Stripe-Signature", ""), secret):
                self._reply(400, {"error": "invalid signature"})
                return
            event = json.loads(body)
            delivery_id = self.headers.get("X-Test-Delivery-Id", "")
            with lock:
                state["deliveries"] += 1
                first_time = delivery_id not in seen_deliveries
                seen_deliveries.add(delivery_id)
                duplicate_event = event["id"] in state["processed_event_ids"]
                if mode == "idempotent" and duplicate_event:
                    self._reply(200, {"received": True, "duplicate": True})
                    return
                # The "side effect": e.g. fulfilling an order, sending mail.
                state["side_effects"] += 1
                if not duplicate_event:
                    state["processed_event_ids"].append(event["id"])
            if slow_first and first_time:
                # Simulate a handler that processes, then responds so
                # slowly that the sender times out and retries.
                time.sleep(2.0)
            self._reply(200, {"received": True, "duplicate": False})

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--mode", choices=["idempotent", "naive"],
                   default="idempotent")
    p.add_argument("--port", type=int, default=8001)
    p.add_argument("--secret", default=DEFAULT_SECRET)
    p.add_argument("--slow-first", action="store_true",
                   help="delay the first response per delivery by 2s")
    args = p.parse_args()
    server = make_server(args.mode, args.port, args.secret, args.slow_first)
    print(f"{args.mode} handler on http://127.0.0.1:{args.port}/webhook "
          f"(state: /state)")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
