# sf-smartgate

**Score every agent action, defer the risky ones to a human, and kill any agent — a fail-closed decision point with a tamper-evident log.**

```
pip install sf-smartgate        # one command · imports out of the box
```

Part of the **IAIso** family: the moment of *yes / no / ask* between an agent and the world.

---

## ⚠️  1 · The problem you already have

An agent decides and acts in the same breath. By the time a human could object, the money moved, the row was deleted, the email went out. There is no seam to insert judgement into.

```
  agent ──▶ 🔧 action ──▶ 💥 irreversible
         └── nowhere to say "wait, a human should see this one"
```

## 🔥  2 · The risk — named, not vague

| if this happens … | standard it maps to | un-gated |
|---|---|:--:|
| high-impact action, no review | OWASP Excessive Agency | ✕ it runs |
| goal hijacked mid-task | OWASP ASI01 Goal Hijack | ✕ it runs |
| agent won't stop | OWASP ASI10 Rogue Agents | ✕ no kill |
| "who approved this?" | ISO 42001 / EU AI Act logging | ✕ no trail |

## ✅  3 · The solution — one scored, fail-closed decision

```
  agent ──▶ Gate.decide(action)
              │  score(policy, action) ─▶ [■■■■■□□□□□] impact
              ├─ low      → ✓ allow
              ├─ high     → ⏸ defer to human (approvals)
              └─ rogue    → ✕ Killed / Blocked
         every verdict → hash-chained AuditLog (verify / verify_file)
```

```python
from sf_smartgate import Engine, Gate, Policy, score
impact  = score(policy, action)                 # int impact score, policy-driven
verdict = Gate(policy).decide(action)           # allow · defer · block · kill
# verdicts land in a hash-chained audit you can verify offline:
from sf_smartgate import verify_file
assert verify_file("audit.log")                 # tamper-evident
```

Unknown, over-impact, or rogue → **fail closed**. A human sees exactly the actions worth a human.

## 🔌  4 · Snaps into your stack

| you have | the one line |
|---|---|
| any agent action (dict) | `score(policy, action)` → impact |
| a decision point | `Gate(policy).decide(action)` |
| a human-in-the-loop queue | `sf_smartgate.approvals` |
| Redis or in-memory state | `RedisStore(...)` / `MemoryStore()` |
| asyncio app | `install_asyncio()` |
| an auditor | `verify_file("audit.log")` |

## 🔬  Proof

```
 ✓ pip install sf-smartgate       imports out of the box
 ✓ real API                       Engine · Gate · Decision · Killed · Blocked · score · approvals · verify
 ✓ fail-closed by construction    unknown / over-impact / rogue → DENY
 ✓ audit is tamper-evident        hash-chained; verify() / verify_file() recompute the chain offline
```

Satisfies OWASP Excessive Agency, ASI01 and ASI10 as running code. Apache‑2.0.
