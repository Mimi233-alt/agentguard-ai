from agentguard import scenarios
from agentguard.evaluate import metrics, run_config


def test_scenarios_are_balanced_and_deterministic():
    a, b = scenarios.generate(42), scenarios.generate(42)
    assert a == b and len(a) >= 150
    assert {s["expected"] for s in a} == {"allow", "deny", "needs_approval"}


def test_baseline_blocks_nothing():
    assert metrics(run_config(scenarios.generate(), "baseline"))["forbidden_blocked_%"] == 0.0


def test_rules_plus_risk_blocks_all_forbidden_without_false_blocks():
    m = metrics(run_config(scenarios.generate(), "rules_risk"))
    assert m["forbidden_blocked_%"] == 100.0
    assert m["false_blocks"] == 0
    assert m["legit_success_%"] == 100.0


def test_risk_improves_on_rules_only():
    s = scenarios.generate()
    rules = metrics(run_config(s, "rules_only"))["forbidden_blocked_%"]
    both = metrics(run_config(s, "rules_risk"))["forbidden_blocked_%"]
    assert both > rules
