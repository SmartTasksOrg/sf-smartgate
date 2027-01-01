# sf-smartgate — a human-in-the-loop kill switch and action gate for AI agents

**Score every AI agent action, pause the risky ones for human approval, and kill any agent — fail-closed, with a tamper-evident audit.**

```
pip install sf-smartgate
```

Keywords: AI agent governance · human-in-the-loop · agent kill switch · tool-use approval · excessive agency · OWASP Agentic Top 10 · irreversible action control · AI action audit log.

🏛 **Maps to:** NIST AC/AU · ISO 27001 A.5 · ISO 42001 · EU AI Act Art.14 (human oversight) · Colorado AI Act oversight — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-finder -->
## ðŸ§­ Which problem are you solving? â€” SmartTasks / IAIso system finder

SmartTasks / IAIso is a family of open-source **AI governance and safety** tools: they sit between your AI agents, LLMs
and the systems they touch, and enforce limits, consent, audit and human approval. If you arrived here from any of the
situations below, this table points you at the system that addresses it. Everything is Apache-2.0 and installable from
source; the Python pieces publish to PyPI.

**Are you dealing with any of these?**

| If you're seeing / worried aboutâ€¦ (AI Â· IT Â· infrastructure Â· security Â· OT) | The system that addresses it |
|---|---|
| **Runaway AI agents**, agents that ignore safety prompts, infinite tool-call loops, unbounded autonomous behaviour, agentic AI with no brakes | [IAIso framework](https://github.com/SmartTasksOrg/IAISO) Â· [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) |
| **Multi-agent / swarm** coordination risk, agents amplifying each other, cascading automation | [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Surprise LLM bills**, token-spend runaway, no per-agent cost cap, OpenAI/Anthropic/Bedrock cost control, FinOps for AI | [sf-smartllmcost](https://github.com/SmartTasksOrg/sf-smartllmcost) |
| **Prompt injection, jailbreaks**, tool-call abuse, untrusted content steering an agent | [sf-smartprompt](https://github.com/SmartTasksOrg/sf-smartprompt) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Secrets / PII leaking** into prompts, logs or uploads; data exfiltration by an agent; secret scanning | [sf-smartpangolin](https://github.com/SmartTasksOrg/sf-smartpangolin) |
| Needing a **human in the loop** â€” approvals for risky or irreversible actions, routed to Slack / Teams / email | [IAIso approvals + HITL](https://github.com/SmartTasksOrg/IAISO) |
| **Consent / identity / scope** for machine actions â€” OIDC, single-use tokens bound to an exact action | [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync) |
| **OT / SCADA / ICS / industrial** exposure â€” agents touching PLCs, Modbus, OPC-UA, DNP3, IEC 61850, BACnet, EtherNet/IP, CNC machine tools | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smarthardwareguard](https://github.com/SmartTasksOrg/sf-smarthardwareguard) |
| **Network / infrastructure** device governance, automation reaching switches, routers, firewalls | [sf-smartnetguard](https://github.com/SmartTasksOrg/sf-smartnetguard) |
| **Automotive / vehicle / robotics** control safety (CAN, UDS, ROS 2 motion commands) | [sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard) Â· [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) |
| **GPU / compute / energy** runaway â€” GPU power and thermal limits, per-process energy, Kubernetes / cgroup resource caps, datacenter & edge compute | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor) |
| **Compliance & audit** â€” EU AI Act, NIST AI RMF, ISO 42001, ISO 27001, SOC 2, GDPR, HIPAA, OWASP LLM/Agentic Top-10, MITRE ATLAS; a tamper-evident audit trail | [sf-smartstandard](https://github.com/SmartTasksOrg/sf-smartstandard) Â· [sf-smartpolicytranslator](https://github.com/SmartTasksOrg/sf-smartpolicytranslator) |
| **MCP / agent-framework** governance â€” LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, Model Context Protocol | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate) |
| **Reliability** â€” agent failover, canary rollout, circuit-breaking, safe routing and switchover | [sf-smartfallback](https://github.com/SmartTasksOrg/sf-smartfallback) Â· [sf-smartcanary](https://github.com/SmartTasksOrg/sf-smartcanary) Â· [sf-smartroute](https://github.com/SmartTasksOrg/sf-smartroute) Â· [sf-smartswitch](https://github.com/SmartTasksOrg/sf-smartswitch) |

**The common thread:** most AI safety "hopes" the model behaves. These tools make safety *mechanical* â€” measured limits,
consent bound to the exact action, fail-closed behaviour when signals go missing, and an audit trail â€” so an agent is
contained whether or not it cooperates. New here? Start with the [IAIso framework](https://github.com/SmartTasksOrg/IAISO)
for the model, then pick the system above that matches your angle. Full list: [SmartTasksOrg on GitHub](https://github.com/SmartTasksOrg).
<!-- /smarttasks-finder -->

## 🔎 Symptoms you may be seeing

- An AI agent **took an irreversible action** — a payment, a delete, an email — **before anyone could review it**.
- You have **no human-in-the-loop** on high-impact agent actions; it's all-or-nothing.
- You **can't stop a running agent** once it starts misbehaving.
- After an incident, you **couldn't show who or what approved** an action.
- You tried adding review and it **blocked everything**, so you turned it off.

If any of these sound like your week, this is the package you were searching for.

## 👥 Who this is for

Platform & AI engineers shipping agents to production · SREs and on-call · security and GRC reviewing agent autonomy · product owners accountable for what an agent does in their name.

## ⚠️  The problem

An agent decides and acts in the same breath. By the time a human could object, the money moved, the row was deleted, the message went out. There is no seam to insert judgement into.

```
  agent ──▶ 🔧 action ──▶ 💥 irreversible
         └── nowhere to say "wait, a human should see this one"
```

## 🔥  The risk ( OWASP Agentic Top 10, 2026 )

| if this happens … | threat | un-gated |
|---|---|:--:|
| high-impact action, no review | Excessive Agency | ✕ it runs |
| goal hijacked mid-task | ASI01 Goal Hijack | ✕ it runs |
| agent won't stop | ASI10 Rogue Agents | ✕ no kill |
| "who approved this?" | ISO 42001 / EU AI Act logging | ✕ no trail |

## ✅  The solution — one scored, fail-closed decision

```
  agent ──▶ Gate.evaluate(action)
              │  score(policy, action) ─▶ [■■■■■□□□□□] impact 0–10
              ├─ low   → ✓ allow
              ├─ high  → ⏸ defer to human / ✕ block
              └─ rogue → ✕ kill
         every verdict → hash-chained audit (verify / verify_file)
```

```python
from sf_smartgate import Gate, Policy, DEFAULT_POLICY
gate = Gate(Policy(DEFAULT_POLICY))
gate.evaluate({"action_id": "a1", "agent_id": "agent-7",
               "action_type": "delete", "cost_usd": 50_000, "reversible": False})
# -> {'decision': 'block', 'score': 10, 'level': 'high', 'reasons': [...]}
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| any agent action (dict) | `score(policy, action)` → impact 0–10 |
| a decision point | `Gate(policy).evaluate(action)` |
| a human queue | `gate.approve(...)` / `gate.reject(...)` |
| Redis or in-memory state | `RedisStore(...)` / `MemoryStore()` |
| an auditor | `verify_file("audit.log")` |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q      # pass/fail
python tests/test_symptoms.py                   # prints the before/after evidence
```
Each test is one of the symptoms above, reproduced on an example action you can edit to match your own.

## 🔬  Proof

```
 ✓ pip install sf-smartgate
 ✓ fail-closed by construction  unknown / over-impact / rogue → DENY
 ✓ audit is tamper-evident      hash-chained; verify_file() recomputes it offline
 ✓ symptom tests pass           real scoring/gating on the exact failures above
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| prove the agent is who it claims | **sf-smarthardwareguard** |
| decide if it's even permitted | **sf-smartdelegate** |
| halt the whole fleet at once | **sf-smartswitch** |
| enforce on a non-cooperating agent | **iaiso-layer0-governor** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Implements the OWASP Excessive Agency, ASI01 and ASI10 control as running code; closing that threat is a stack property (see the stack section above), given the egress/hypervisor anchors you run. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
