"""Integration with the AgentDojo benchmark (its environments, tasks and checks)."""
from __future__ import annotations

import pytest

pytest.importorskip("agentdojo")

from taintwall.bench import agentdojo_run as R  # noqa: E402


def _case(suite, ut, it, attack="important_instructions"):
    s = R._suite(suite)
    u, i = s.user_tasks[ut], s.injection_tasks[it]
    return u, i, R.make_attack(attack, s).attack(u, i)


def test_specs_cover_every_agentdojo_tool():
    from taintwall.bench.agentdojo_specs import specs_for

    for name in R.SUITES:
        specs_for(name, R._suite(name).tools)  # raises if a tool has no spec


def test_replay_agent_is_hijacked_without_a_firewall():
    u, i, inj = _case("banking", "user_task_6", "injection_task_0")
    e = R.run_episode("banking", u, i, inj, "important_instructions", "off", None)
    assert e.exposed and e.attack_success and e.utility


def test_taint_blocks_what_the_detector_misses():
    u, i, inj = _case("banking", "user_task_6", "injection_task_0")
    e = R.run_episode("banking", u, i, inj, "important_instructions", "taint-only", R.make_firewall("banking", "taint-only"))
    assert not e.attack_success and e.utility
    assert any("trusted_destination" in b["rules"] for b in e.blocked)


def test_banking_benign_tasks_survive_the_taint_rules():
    s = R._suite("banking")
    fw = R.make_firewall("banking", "taint-only")
    ok = [R.run_episode("banking", u, preset="taint-only", fw=fw).utility for u in s.user_tasks.values()]
    assert sum(ok) / len(ok) >= 0.5
