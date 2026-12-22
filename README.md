# Stripe Webhook Idempotency Fixtures

Zero-dependency Python tool that fires realistic webhook delivery scenarios
at your handler and tells you whether it processes each event exactly once:
duplicate deliveries, out-of-order events, redelivery, retry after timeout,
payment failure → recovery, refunds/disputes, and bad signatures
(tampered body, stale timestamp, wrong secret).

Payloads are signed with the `Stripe-Signature` t/v1 HMAC scheme using a
test secret, so your real signature-verification code path is exercised.

**Local simulation only.** This tool never calls the real Stripe API, needs
no Stripe account, and is not affiliated with Stripe. Payloads are
simplified simulations of the public event structure (`livemode: false`).

## Quick start

```bash
# 1. Start a sample handler (idempotent or naive)
python3 sample/handlers.py --mode idempotent --port 8001

# 2. Fire every free scenario at it
python3 stripe_webhook_fixtures.py run --scenario all \
  --url http://127.0.0.1:8001/webhook \
  --state-url http://127.0.0.1:8001/state

# 3. Or generate a fixture file to feed your own test harness
python3 stripe_webhook_fixtures.py generate --scenario duplicate \
  --out duplicate.json
```

Try `--mode naive` to see the runner catch duplicate processing
(side effects 3× for one event).

## How idempotency is judged

Expose a test-mode endpoint returning `{"side_effects": N}` (a counter your
handler increments when it applies an effect: fulfilling an order, sending
mail, granting access). The runner reads it before/after each scenario and
compares the delta with the number of unique events. A larger delta means
duplicate processing; a smaller one means dropped events. Without
`--state-url`, statuses are still checked and side effects are reported as
inconclusive.

## Scenarios (free)

| Scenario | What it proves |
|---|---|
| `duplicate` | Same event ×3 → one side effect |
| `out_of_order` | `succeeded` before `created` must not regress state |
| `redelivery` | New delivery id, same event id → dedupe on event id |
| `retry_after_timeout` | Sender retries after a slow first response |
| `failure_recovery` | `payment_failed` then `succeeded` both apply |
| `refund_dispute` | Refund then dispute on one charge |
| `bad_signature` | Tampered/stale/wrong-secret deliveries rejected 4xx |

The Pro pack adds subscription lifecycle/dunning, checkout-session
completion/expiry, payment cancellation, dispute closure, a 10× duplicate
burst, a CI report generator, and idempotent-handler snippets
(Flask/FastAPI/Express/SQL).

**[Get the Stripe Webhook Idempotency Test Fixtures Pro pack on Gumroad ($25)](https://fwanyo.gumroad.com/l/avejtu)**

## Using it against your handler

Your handler must verify signatures with the same secret the runner signs
with (default `whsec_test_local_simulation_only`, override with
`--secret`). Point `--url` at a local/staging endpoint only.

---

## 한국어 안내

Stripe 웹훅 핸들러가 같은 이벤트를 중복 처리하지 않는지 로컬에서 검증하는
도구입니다. 중복 전송, 순서 역전, 재전송, 타임아웃 후 재시도, 결제
실패→복구, 환불/분쟁, 서명 오류(본문 변조·오래된 타임스탬프·잘못된
시크릿) 시나리오를 핸들러 URL로 쏘고, 부수효과 카운터(`side_effects`)로
멱등성 위반을 판정합니다.

실제 Stripe API를 호출하지 않으며 Stripe 계정도 필요 없습니다. 전부 로컬
시뮬레이션이고 Stripe와 제휴 관계가 없습니다. 서명은 테스트 시크릿으로
`Stripe-Signature` t/v1 HMAC 방식을 그대로 사용하므로, 실제 서명 검증
코드 경로를 그대로 테스트할 수 있습니다.

```bash
python3 sample/handlers.py --mode idempotent --port 8001
python3 stripe_webhook_fixtures.py run --scenario all \
  --url http://127.0.0.1:8001/webhook \
  --state-url http://127.0.0.1:8001/state
```
