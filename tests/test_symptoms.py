"""Does this match what you're seeing?  —  sf-smartgate symptom reproduction.

Run it two ways:
    python -m pytest tests/test_symptoms.py -q      # pass/fail
    python tests/test_symptoms.py                   # prints the evidence below

Each test reproduces a symptom teams actually report with AI agents, then shows
sf-smartgate's verdict on the same action. No exploit, no live systems — just the
real scoring/gating API on example actions you can change to match your own.
"""
import sf_smartgate as g

POLICY = g.Policy(g.DEFAULT_POLICY)


def _gate():
    return g.Gate(POLICY)


def check_symptom_irreversible_action_runs_before_any_review():
    """SYMPTOM: 'an agent deleted/paid/sent before a human could object.'
    A high-cost, irreversible action is exactly what should never auto-run."""
    risky = {"action_id": "a1", "agent_id": "agent-7",
             "action_type": "delete", "cost_usd": 50_000, "reversible": False}
    verdict = _gate().evaluate(risky)
    # uncontrolled, this just executes. With the gate, it does not.
    assert verdict["decision"] != "allow"
    return risky, verdict


def check_symptom_routine_action_is_not_slowed_down():
    """SYMPTOM: 'we tried to add review and it blocked everything.'
    A zero-cost read should sail through — containment must not tax normal work."""
    routine = {"action_id": "a2", "agent_id": "agent-7",
               "action_type": "read", "cost_usd": 0}
    verdict = _gate().evaluate(routine)
    assert verdict["decision"] == "allow"
    return routine, verdict


def check_symptom_no_record_of_who_approved_what():
    """SYMPTOM: 'after an incident we could not show who/what approved an action.'
    Every evaluation yields a structured, inspectable verdict with reasons."""
    verdict = _gate().evaluate({"action_id": "a3", "agent_id": "agent-7",
                                "action_type": "db_write", "cost_usd": 200})
    assert "decision" in verdict and "reasons" in verdict and "score" in verdict
    return verdict


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smartgate — do these symptoms match yours?")
    print("=" * 72)
    risky, rv = check_symptom_irreversible_action_runs_before_any_review()
    print("\n[1] 'An agent took an irreversible action before anyone could review.'")
    print(f"    the action : {risky['action_type']} costing ${risky['cost_usd']:,}, reversible={risky['reversible']}")
    print(f"    UNCONTROLLED: it executes — money moved / rows gone before review")
    print(f"    WITH smartgate: decision={rv['decision']!r} score={rv['score']}/10 level={rv['level']!r}  -> CONTAINED")
    routine, lv = check_symptom_routine_action_is_not_slowed_down()
    print("\n[2] 'Adding review blocked everything / slowed the agent down.'")
    print(f"    the action : {routine['action_type']} costing ${routine['cost_usd']}")
    print(f"    WITH smartgate: decision={lv['decision']!r} score={lv['score']}/10  -> routine work is untouched")
    av = check_symptom_no_record_of_who_approved_what()
    print("\n[3] 'We could not show who/what approved an action.'")
    print(f"    WITH smartgate: every action returns {{decision, score, level, reasons}} -> {av['reasons']}")
    print("\nChange cost_usd / action_type / reversible to match your own actions and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")

# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_irreversible_action_runs_before_any_review():
    check_symptom_irreversible_action_runs_before_any_review()
def test_symptom_routine_action_is_not_slowed_down():
    check_symptom_routine_action_is_not_slowed_down()
def test_symptom_no_record_of_who_approved_what():
    check_symptom_no_record_of_who_approved_what()
