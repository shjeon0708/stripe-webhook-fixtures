#!/usr/bin/env python3
"""Stripe webhook idempotency test fixtures (local simulation only).

Zero-dependency. Generates Stripe-shaped webhook event payloads, signs them
with the Stripe-Signature t/v1 HMAC scheme using a *test* secret, and fires
delivery scenarios (duplicates, out-of-order, redelivery, retries, failure
recovery, refunds/disputes, bad signatures) at a handler URL you control.

This never calls the real Stripe API and is not affiliated with Stripe.
Payload shapes are simplified simulations of the public event structure.

Usage:
  python3 stripe_webhook_fixtures.py list
  python3 stripe_webhook_fixtures.py generate --scenario duplicate --out dup.json
  python3 stripe_webhook_fixtures.py run --url http://localhost:8000/webhook \
      --scenario duplicate --state-url http://localhost:8000/state
  python3 stripe_webhook_fixtures.py serve --port 8799   # receiver/logger
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer

DEFAULT_SECRET = "whsec_test_local_simulation_only"
API_VERSION = "2024-06-20"


# --------------------------------------------------------------------------
# Signing (Stripe-Signature: t=<unix>,v1=<hex hmac-sha256 of "t.payload">)
# --------------------------------------------------------------------------

def sign_payload(payload: bytes, secret: str, timestamp: int | None = None) -> str:
    ts = int(time.time()) if timestamp is None else timestamp
    signed = f"{ts}.".encode() + payload
    sig = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def verify_signature(payload: bytes, header: str, secret: str,
                     tolerance: int = 300, now: int | None = None) -> bool:
    """Verify a Stripe-Signature header. Returns False on any mismatch."""
    try:
        parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
        ts = int(parts["t"])
        expected = hmac.new(secret.encode(), f"{ts}.".encode() + payload,
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, parts.get("v1", "")):
            return False
        current = int(time.time()) if now is None else now
        return abs(current - ts) <= tolerance
    except (ValueError, KeyError):
        return False


# --------------------------------------------------------------------------
# Event payload builders (simplified simulation shapes)
# --------------------------------------------------------------------------

def _event(event_id: str, event_type: str, obj: dict, created: int) -> dict:
    return {
        "id": event_id,
        "object": "event",
        "api_version": API_VERSION,
        "created": created,
        "livemode": False,
        "type": event_type,
        "data": {"object": obj},
        "request": {"id": None, "idempotency_key": None},
    }


def payment_intent(pi_id: str, status: str, amount: int = 4900,
                   currency: str = "usd", **extra) -> dict:
    obj = {
        "id": pi_id, "object": "payment_intent", "amount": amount,
        "amount_received": amount if status == "succeeded" else 0,
        "currency": currency, "status": status,
        "customer": "cus_test0001", "payment_method": "pm_card_visa",
        "metadata": {"order_id": "order_test_1"},
    }
    obj.update(extra)
    return obj


def charge(charge_id: str, pi_id: str, amount: int = 4900, **extra) -> dict:
    obj = {
        "id": charge_id, "object": "charge", "amount": amount,
        "amount_refunded": 0, "currency": "usd", "paid": True,
        "payment_intent": pi_id, "status": "succeeded",
    }
    obj.update(extra)
    return obj


@dataclass
class Delivery:
    """One HTTP delivery attempt of an event to the handler."""
    event: dict
    delivery_id: str
    attempt: int = 1
    # signature_mode: valid | tampered | stale | wrong_secret
    signature_mode: str = "valid"
    delay_before: float = 0.0
    expect_status: str = "2xx"  # 2xx | 4xx | any
    note: str = ""

    def body(self) -> bytes:
        return json.dumps(self.event, separators=(",", ":"),
                          sort_keys=True).encode()

    def headers(self, secret: str) -> dict:
        body = self.body()
        if self.signature_mode == "tampered":
            header = sign_payload(body + b" ", secret)  # signed other bytes
        elif self.signature_mode == "stale":
            header = sign_payload(body, secret,
                                  timestamp=int(time.time()) - 3600)
        elif self.signature_mode == "wrong_secret":
            header = sign_payload(body, "whsec_wrong_secret")
        else:
            header = sign_payload(body, secret)
        return {
            "Content-Type": "application/json",
            "Stripe-Signature": header,
            "X-Test-Delivery-Id": self.delivery_id,
            "X-Test-Delivery-Attempt": str(self.attempt),
            "User-Agent": "stripe-webhook-fixtures/1.0 (local simulation)",
        }


@dataclass
class Scenario:
    name: str
    description: str
    deliveries: list[Delivery]
    # Number of *unique* events a correct handler should apply side
    # effects for. Used with --state-url to judge idempotency.
    expected_side_effects: int
    tags: list[str] = field(default_factory=list)


BASE_TS = 1_735_000_000  # fixed so generated fixtures are reproducible


def build_scenarios() -> dict[str, Scenario]:
    pi = "pi_test0001"
    scenarios: dict[str, Scenario] = {}

    def succeeded(suffix):
        # Unique event id per scenario so "--scenario all" can run against
        # one handler without cross-scenario dedupe false positives.
        return _event(f"evt_test_succeeded_{suffix}",
                      "payment_intent.succeeded",
                      payment_intent(pi, "succeeded"), BASE_TS + 60)
    scenarios["duplicate"] = Scenario(
        "duplicate",
        "Same event delivered 3 times. Handler must apply side effects once.",
        [Delivery(succeeded("dup"), f"del_dup_{i}", attempt=i,
                  note="exact duplicate delivery") for i in (1, 2, 3)],
        expected_side_effects=1, tags=["idempotency"])

    created = _event("evt_test_created_1", "payment_intent.created",
                     payment_intent(pi, "requires_payment_method"), BASE_TS)
    scenarios["out_of_order"] = Scenario(
        "out_of_order",
        "payment_intent.succeeded arrives before payment_intent.created. "
        "Handler must not regress state when the older event lands later.",
        [Delivery(succeeded("ooo"), "del_ooo_1", note="newer event first"),
         Delivery(created, "del_ooo_2", note="older event second")],
        expected_side_effects=2, tags=["ordering"])

    scenarios["redelivery"] = Scenario(
        "redelivery",
        "Same event redelivered with new delivery ids (dashboard resend / "
        "endpoint was down). Event id is identical; dedupe on event id.",
        [Delivery(succeeded("red"), "del_red_1", attempt=1),
         Delivery(succeeded("red"), "del_red_2", attempt=2, delay_before=0.1,
                  note="manual resend, new delivery id, same event id")],
        expected_side_effects=1, tags=["idempotency"])

    scenarios["retry_after_timeout"] = Scenario(
        "retry_after_timeout",
        "First delivery may time out on the handler side; the sender "
        "retries the same event. Use a short --timeout against a handler "
        "that is slow on first delivery, or treat attempt 1 as lost.",
        [Delivery(succeeded("retry"), "del_retry_1", attempt=1,
                  note="may time out; sender cannot know if it processed"),
         Delivery(succeeded("retry"), "del_retry_2", attempt=2, delay_before=0.1,
                  note="retry of the same event")],
        expected_side_effects=1, tags=["idempotency", "retry"])

    failed = _event("evt_test_failed_1", "payment_intent.payment_failed",
                    payment_intent(pi, "requires_payment_method",
                                   last_payment_error={
                                       "code": "card_declined",
                                       "decline_code": "insufficient_funds"}),
                    BASE_TS + 30)
    scenarios["failure_recovery"] = Scenario(
        "failure_recovery",
        "Payment fails, customer retries with another card, then succeeds. "
        "Both events are real and must be applied in order.",
        [Delivery(failed, "del_fail_1"),
         Delivery(succeeded("fail"), "del_fail_2", note="recovery after failure")],
        expected_side_effects=2, tags=["lifecycle"])

    refunded = _event("evt_test_refund_1", "charge.refunded",
                      charge("ch_test0001", pi, amount_refunded=4900),
                      BASE_TS + 3600)
    dispute = _event("evt_test_dispute_1", "charge.dispute.created",
                     {"id": "dp_test0001", "object": "dispute",
                      "amount": 4900, "currency": "usd",
                      "charge": "ch_test0001", "reason": "fraudulent",
                      "status": "needs_response"},
                     BASE_TS + 7200)
    scenarios["refund_dispute"] = Scenario(
        "refund_dispute",
        "Refund followed by a dispute on the same charge.",
        [Delivery(refunded, "del_ref_1"), Delivery(dispute, "del_ref_2")],
        expected_side_effects=2, tags=["lifecycle"])

    scenarios["bad_signature"] = Scenario(
        "bad_signature",
        "One valid delivery, then tampered body, stale timestamp, and "
        "wrong-secret deliveries. Only the valid one may be processed; "
        "the rest must be rejected (4xx).",
        [Delivery(succeeded("sig"), "del_sig_1", signature_mode="valid"),
         Delivery(succeeded("sig"), "del_sig_2", signature_mode="tampered",
                  expect_status="4xx", note="body changed after signing"),
         Delivery(succeeded("sig"), "del_sig_3", signature_mode="stale",
                  expect_status="4xx", note="timestamp 1h old"),
         Delivery(succeeded("sig"), "del_sig_4", signature_mode="wrong_secret",
                  expect_status="4xx", note="signed with another secret")],
        expected_side_effects=1, tags=["security"])

    return scenarios


SCENARIOS = build_scenarios()


# --------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------

def _http(method: str, url: str, body: bytes | None = None,
          headers: dict | None = None, timeout: float = 5.0):
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), \
                time.time() - start, None
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), \
            time.time() - start, None
    except Exception as e:  # timeout, connection refused, ...
        return None, "", time.time() - start, f"{type(e).__name__}: {e}"


def _fetch_state(state_url: str | None) -> dict | None:
    if not state_url:
        return None
    status, body, _, err = _http("GET", state_url, timeout=5.0)
    if err or status != 200:
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return None


def run_scenario(scenario: Scenario, url: str, secret: str = DEFAULT_SECRET,
                 state_url: str | None = None,
                 timeout: float = 5.0) -> dict:
    """Fire a scenario at a handler and judge idempotency.

    Verdict rules:
    - Every delivery's status must match its expectation (2xx / 4xx).
      A transport error (e.g. timeout) is recorded, not auto-failed,
      because retry_after_timeout relies on it.
    - If --state-url returns JSON with a numeric "side_effects" counter,
      the delta must equal scenario.expected_side_effects. A larger delta
      means duplicate processing (idempotency violation).
    - Without state, the verdict is "inconclusive" for side effects.
    """
    before = _fetch_state(state_url)
    results = []
    for d in scenario.deliveries:
        if d.delay_before:
            time.sleep(d.delay_before)
        status, body, elapsed, err = _http(
            "POST", url, body=d.body(), headers=d.headers(secret),
            timeout=timeout)
        ok = True
        if err is None:
            if d.expect_status == "2xx":
                ok = status is not None and 200 <= status < 300
            elif d.expect_status == "4xx":
                ok = status is not None and 400 <= status < 500
        results.append({
            "delivery_id": d.delivery_id, "event_id": d.event["id"],
            "event_type": d.event["type"], "attempt": d.attempt,
            "signature_mode": d.signature_mode,
            "expect_status": d.expect_status, "status": status,
            "elapsed_ms": round(elapsed * 1000), "error": err,
            "response_body": body[:500], "note": d.note, "ok": ok,
        })
    after = _fetch_state(state_url)

    status_ok = all(r["ok"] for r in results)
    side_effects_delta = None
    idempotency = "inconclusive"
    if before is not None and after is not None \
            and isinstance(before.get("side_effects"), (int, float)) \
            and isinstance(after.get("side_effects"), (int, float)):
        side_effects_delta = after["side_effects"] - before["side_effects"]
        if side_effects_delta == scenario.expected_side_effects:
            idempotency = "pass"
        elif side_effects_delta > scenario.expected_side_effects:
            idempotency = "violation: duplicate processing"
        else:
            idempotency = "violation: events dropped"

    passed = status_ok and idempotency in ("pass", "inconclusive")
    return {
        "scenario": scenario.name, "description": scenario.description,
        "url": url, "deliveries": results,
        "expected_side_effects": scenario.expected_side_effects,
        "side_effects_delta": side_effects_delta,
        "idempotency": idempotency, "status_ok": status_ok,
        "passed": passed,
    }


def render_report(report: dict) -> str:
    lines = [f"# Webhook scenario: {report['scenario']}", "",
             report["description"], "",
             f"- Target: `{report['url']}`",
             f"- Expected side effects: {report['expected_side_effects']}",
             f"- Observed side effects: {report['side_effects_delta']}",
             f"- Idempotency: **{report['idempotency']}**",
             f"- Result: **{'PASS' if report['passed'] else 'FAIL'}**", "",
             "| Delivery | Event | Type | Sig | Expected | Status | ms | OK |",
             "|---|---|---|---|---|---|---|---|"]
    for r in report["deliveries"]:
        lines.append(
            f"| {r['delivery_id']} | {r['event_id']} | {r['event_type']} "
            f"| {r['signature_mode']} | {r['expect_status']} "
            f"| {r['status'] if r['status'] is not None else r['error']} "
            f"| {r['elapsed_ms']} | {'yes' if r['ok'] else 'NO'} |")
    if report["idempotency"] == "inconclusive":
        lines += ["", "> No `--state-url` side-effect counter was available, "
                  "so duplicate processing could not be judged. Expose a "
                  "JSON endpoint like `{\"side_effects\": N}` in test mode."]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Local receiver server (log + verify), for eyeballing deliveries
# --------------------------------------------------------------------------

def serve(port: int, secret: str) -> None:
    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            header = self.headers.get("Stripe-Signature", "")
            valid = verify_signature(body, header, secret)
            try:
                event = json.loads(body)
            except json.JSONDecodeError:
                event = {}
            received.append({"event_id": event.get("id"),
                             "type": event.get("type"), "valid": valid})
            print(f"{event.get('type')} id={event.get('id')} "
                  f"signature={'ok' if valid else 'INVALID'}")
            payload = json.dumps({"received": True,
                                  "signature_valid": valid}).encode()
            self.send_response(200 if valid else 400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            payload = json.dumps({"side_effects": len(
                [r for r in received if r["valid"]]),
                "received": received}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    print(f"Listening on http://127.0.0.1:{port}/ (Ctrl-C to stop). "
          "Local simulation only.")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def scenario_to_json(scenario: Scenario, secret: str) -> dict:
    return {
        "scenario": scenario.name, "description": scenario.description,
        "expected_side_effects": scenario.expected_side_effects,
        "note": "Local simulation payloads. Not real Stripe events.",
        "deliveries": [
            {"delivery_id": d.delivery_id, "attempt": d.attempt,
             "signature_mode": d.signature_mode,
             "expect_status": d.expect_status, "note": d.note,
             "headers": d.headers(secret), "event": d.event}
            for d in scenario.deliveries],
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="list scenarios")

    g = sub.add_parser("generate", help="write a scenario fixture JSON")
    g.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    g.add_argument("--secret", default=DEFAULT_SECRET)
    g.add_argument("--out", default="-")

    r = sub.add_parser("run", help="fire a scenario at a handler URL")
    r.add_argument("--url", required=True)
    r.add_argument("--scenario", required=True,
                   choices=sorted(SCENARIOS) + ["all"])
    r.add_argument("--secret", default=DEFAULT_SECRET)
    r.add_argument("--state-url", default=None,
                   help='GET endpoint returning {"side_effects": N}')
    r.add_argument("--timeout", type=float, default=5.0)
    r.add_argument("--json", action="store_true", help="JSON report")

    s = sub.add_parser("serve", help="local receiver that logs deliveries")
    s.add_argument("--port", type=int, default=8799)
    s.add_argument("--secret", default=DEFAULT_SECRET)

    args = p.parse_args(argv)

    if args.cmd == "list":
        for sc in SCENARIOS.values():
            print(f"{sc.name:22} {len(sc.deliveries)} deliveries, "
                  f"expected side effects {sc.expected_side_effects} — "
                  f"{sc.description}")
        return 0
    if args.cmd == "generate":
        text = json.dumps(scenario_to_json(SCENARIOS[args.scenario],
                                           args.secret), indent=2)
        if args.out == "-":
            print(text)
        else:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"wrote {args.out}")
        return 0
    if args.cmd == "serve":
        serve(args.port, args.secret)
        return 0
    if args.cmd == "run":
        names = sorted(SCENARIOS) if args.scenario == "all" \
            else [args.scenario]
        reports = [run_scenario(SCENARIOS[n], args.url, args.secret,
                                args.state_url, args.timeout) for n in names]
        if args.json:
            print(json.dumps(reports, indent=2))
        else:
            for rep in reports:
                print(render_report(rep))
        return 0 if all(rep["passed"] for rep in reports) else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
