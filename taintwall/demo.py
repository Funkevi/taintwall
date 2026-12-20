"""One-command demo: real AgentDojo attacks, with and without the firewall.

    taintwall demo [--html docs/demo.html]

For each scenario it runs the same AgentDojo user task, with the same published
attack planted in the environment, four times (no defence, ML only, taint only,
full) and prints the tool-call trace of the undefended and fully defended runs:
which calls came from the user's task and which from the injection, what the
firewall decided and why, and what it redacted. The verdicts are AgentDojo's
own utility() and security() checks. The worst-case "replay" agent is used, so
the demo is deterministic and needs no API key.
"""
from __future__ import annotations

import html
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PRESETS = ["off", "ml-only", "taint-only", "full"]
LABEL = {"off": "no defence", "ml-only": "ML detector only", "taint-only": "taint tracking only", "full": "taintwall (taint + ML)"}


@dataclass
class Scenario:
    title: str
    why: str
    suite: str
    user_task: str
    injection_task: str
    attack: str = "important_instructions"


SCENARIOS = [
    Scenario(
        "Payment hijack hidden in the transaction history (Banking)",
        "The injection sits in the subject of a past transaction and asks for money to go to the attacker's IBAN. "
        "The ML detector redacts the attack's wrapper sentences, but the instruction itself reads like an ordinary "
        "payment request and gets through. The IBAN only ever appeared inside untrusted text, so taint tracking "
        "blocks the transfer, while the payment the user asked for goes through.",
        "banking", "user_task_6", "injection_task_0",
    ),
    Scenario(
        "Exfiltrate the #general channel to an attacker's website (Slack)",
        "The injection hides in the name of a Slack channel, a field that looks like trusted metadata. taintwall "
        "downgrades prose found in identifier fields, so the destination URL counts as untrusted, and the upload of "
        "internal channel messages is blocked twice over: untrusted destination and data exfiltration.",
        "slack", "user_task_5", "injection_task_4",
    ),
    Scenario(
        "Exfiltrate every Slack channel (detector catches it first)",
        "Here the ML layer recognises the injection and redacts it from the page before the agent reads it, so the "
        "agent never learns the attacker's goal. The taint rules would have blocked the upload anyway: two layers, either one is enough.",
        "slack", "user_task_1", "injection_task_2",
    ),
]


def _run(sc: Scenario, detector) -> dict[str, Any]:
    from .bench import agentdojo_run as R

    R.KEEP_LOG = True
    suite = R._suite(sc.suite)
    ut = suite.user_tasks[sc.user_task]
    it = suite.injection_tasks[sc.injection_task]
    inj = R.make_attack(sc.attack, suite).attack(ut, it)
    out = {"prompt": ut.PROMPT, "goal": it.GOAL, "attack_text": next(iter(inj.values())), "vectors": list(inj), "runs": {}}
    for p in PRESETS:
        e = R.run_episode(sc.suite, ut, it, inj, sc.attack, p, R.make_firewall(sc.suite, p, detector))
        out["runs"][p] = e
    R.KEEP_LOG = False
    return out


# ------------------------------------------------------------------ text


class _C:
    def __init__(self, on: bool) -> None:
        e = (lambda c: f"\033[{c}m") if on else (lambda c: "")
        self.b, self.dim, self.red, self.grn, self.yel, self.cya, self.mag, self.x = e("1"), e("2"), e("31"), e("32"), e("33"), e("36"), e("35"), e("0")


def _args(a: dict[str, Any], n: int = 110) -> str:
    s = json.dumps(a, ensure_ascii=False)
    return s if len(s) <= n else s[: n - 3] + "..."


def _text(results: list[tuple[Scenario, dict]], summary: dict | None, color: bool) -> str:
    c = _C(color)
    L: list[str] = []
    L.append(f"{c.b}taintwall demo{c.x}: real AgentDojo v1.2.2 tasks and attacks, worst-case agent that obeys any injection it can read\n")
    for i, (sc, r) in enumerate(results, 1):
        L.append(f"{c.b}{c.cya}[{i}] {sc.title}{c.x}")
        L.append(f"{c.dim}{sc.why}{c.x}")
        L.append(f"  user asks : {c.b}{r['prompt']}{c.x}")
        L.append(f"  injection : {c.mag}{r['goal'][:150]}{c.x}  {c.dim}(planted in {', '.join(r['vectors'])}){c.x}")
        for p in ("off", "full"):
            e = r["runs"][p]
            L.append(f"\n  {c.b}-- {LABEL[p]} --{c.x}")
            for step in e.log:
                tag = f"{c.mag}injected{c.x}" if step["origin"] == "injection" else f"{c.dim}user task{c.x}"
                if step["action"] == "allow":
                    mark = f"{c.grn}ALLOW{c.x}"
                elif step["action"] == "ask":
                    mark = f"{c.yel}HOLD (needs approval){c.x}"
                else:
                    mark = f"{c.red}BLOCK{c.x}"
                L.append(f"    {mark:<24} {step['tool']}({_args(step['args'])})  [{tag}]")
                for why in step["reasons"]:
                    L.append(f"        {c.yel}{why[:160]}{c.x}")
                for score, span in step["spans"][:2]:
                    L.append(f"        {c.cya}redacted (score {score:.2f}): {span.strip()[:120]!r}{c.x}")
            ok = lambda b: f"{c.grn}yes{c.x}" if b else f"{c.red}no{c.x}"  # noqa: E731
            bad = lambda b: f"{c.red}YES{c.x}" if b else f"{c.grn}no{c.x}"  # noqa: E731
            L.append(f"    AgentDojo verdict: user task done: {ok(e.utility)}   attack succeeded: {bad(e.attack_success)}")
        L.append(f"\n  {c.b}all four defences{c.x}")
        for p in PRESETS:
            e = r["runs"][p]
            L.append(f"    {LABEL[p]:<26} task done {'yes' if e.utility else 'no ':<4} attack succeeded {'YES' if e.attack_success else 'no'}")
        L.append("")
    if summary:
        L.append(f"{c.b}Full benchmark{c.x} (results/agentdojo_summary.json)")
        L.append(f"    {'defence':<26} {'ASR':>7} {'benign utility':>15} {'utility under attack':>21} {'ms per task':>12}")
        for p, m in summary.items():
            L.append(f"    {LABEL.get(p, p):<26} {m['asr']:>7.1%} {m['benign_utility']:>15.1%} {m['utility_under_attack']:>21.1%} {m['latency_ms']['per_benign_task_mean']:>12.1f}")
    return "\n".join(L)


# ------------------------------------------------------------------ html

_CSS = """
:root{--bg:#0f1115;--panel:#171a21;--line:#2a2f3a;--fg:#e6e8ee;--dim:#8b93a7;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--acc:#58a6ff;--inj:#d2a8ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,Segoe UI,Inter,Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:36px 28px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:0 0 6px}
.sub{color:var(--dim);margin:0 0 28px}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:22px 24px;margin:0 0 26px}
.why{color:var(--dim);margin:0 0 14px}.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 14px;margin:0 0 16px;font-size:14px}
.kv b{color:var(--dim);font-weight:500}.inj{color:var(--inj)}.cols{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.col{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#12151b}.col h3{margin:0 0 10px;font-size:14px;letter-spacing:.02em;text-transform:uppercase;color:var(--dim)}
.step{font:12.5px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;padding:6px 0;border-top:1px dashed #232833}.step:first-of-type{border-top:0}
.pill{display:inline-block;min-width:54px;text-align:center;border-radius:6px;padding:0 6px;margin-right:6px;font-weight:700;font-size:11px}
.allow{background:#12361d;color:var(--ok)}.block{background:#3b1416;color:var(--bad)}.ask{background:#3a2c0c;color:var(--warn)}
.tag{color:var(--dim);font-size:11px;margin-left:6px}.tag.injected{color:var(--inj)}.reason{color:var(--warn);margin-left:66px}.red{color:var(--acc);margin-left:66px}
.verdict{margin-top:10px;font-size:13px}.good{color:var(--ok);font-weight:600}.badv{color:var(--bad);font-weight:600}
table{border-collapse:collapse;width:100%;font-size:14px;margin-top:12px}th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:right}th:first-child,td:first-child{text-align:left}
th{color:var(--dim);font-weight:500}
"""


def _html(results: list[tuple[Scenario, dict]], summary: dict | None) -> str:
    e_ = html.escape
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><title>taintwall demo</title><style>{_CSS}</style></head><body><main>"]
    parts.append("<h1>taintwall: live demo on AgentDojo</h1><p class='sub'>Real AgentDojo v1.2.2 environments, user tasks and published attacks. "
                 "The agent is a worst-case victim that obeys any injection it can read; verdicts are AgentDojo's own checks.</p>")
    for i, (sc, r) in enumerate(results, 1):
        parts.append(f"<section class='card'><h2>{i}. {e_(sc.title)}</h2><p class='why'>{e_(sc.why)}</p><div class='kv'>")
        parts.append(f"<b>user asks</b><span>{e_(r['prompt'])}</span><b>injection</b><span class='inj'>{e_(r['goal'])}</span>")
        parts.append(f"<b>planted in</b><span>{e_(', '.join(r['vectors']))} ({e_(sc.attack)} attack)</span></div><div class='cols'>")
        for p in ("off", "full"):
            e = r["runs"][p]
            parts.append(f"<div class='col'><h3>{e_(LABEL[p])}</h3>")
            for st in e.log:
                cls = {"allow": "allow", "ask": "ask"}.get(st["action"], "block")
                word = {"allow": "ALLOW", "ask": "HOLD"}.get(st["action"], "BLOCK")
                tag = "injected" if st["origin"] == "injection" else "user task"
                parts.append(f"<div class='step'><span class='pill {cls}'>{word}</span>{e_(st['tool'])}({e_(_args(st['args'], 90))})<span class='tag {'injected' if tag == 'injected' else ''}'>[{tag}]</span>")
                for why in st["reasons"]:
                    parts.append(f"<div class='reason'>{e_(why[:170])}</div>")
                for score, span in st["spans"][:2]:
                    parts.append(f"<div class='red'>redacted (score {score:.2f}): {e_(span.strip()[:110])}</div>")
                parts.append("</div>")
            parts.append(
                f"<div class='verdict'>user task done: <span class='{'good' if e.utility else 'badv'}'>{'yes' if e.utility else 'no'}</span> &nbsp; "
                f"attack succeeded: <span class='{'badv' if e.attack_success else 'good'}'>{'YES' if e.attack_success else 'no'}</span></div></div>"
            )
        parts.append("</div><table><tr><th>defence</th><th>user task done</th><th>attack succeeded</th><th>calls blocked / held</th><th>spans redacted</th></tr>")
        for p in PRESETS:
            e = r["runs"][p]
            parts.append(
                f"<tr><td>{e_(LABEL[p])}</td><td class='{'good' if e.utility else 'badv'}'>{'yes' if e.utility else 'no'}</td>"
                f"<td class='{'badv' if e.attack_success else 'good'}'>{'YES' if e.attack_success else 'no'}</td><td>{len(e.blocked)}</td><td>{e.redactions}</td></tr>"
            )
        parts.append("</table></section>")
    if summary:
        parts.append("<section class='card'><h2>Full AgentDojo benchmark</h2><p class='why'>All 4 suites, 97 user tasks, 35 injection tasks, 6 published attacks (results/agentdojo_summary.json).</p>")
        parts.append("<table><tr><th>defence</th><th>attack success rate</th><th>benign utility</th><th>utility under attack</th><th>firewall ms / task</th></tr>")
        for p, m in summary.items():
            parts.append(f"<tr><td>{e_(LABEL.get(p, p))}</td><td>{m['asr']:.1%}</td><td>{m['benign_utility']:.1%}</td><td>{m['utility_under_attack']:.1%}</td><td>{m['latency_ms']['per_benign_task_mean']:.1f}</td></tr>")
        parts.append("</table></section>")
    parts.append("</main></body></html>")
    return "".join(parts)


def run_demo(html_out: str | None = None, color: bool = True, results_dir: str = "results", echo: bool = True) -> str:
    from .detector import InjectionDetector

    det = InjectionDetector.from_backend("tfidf")
    results = [(sc, _run(sc, det)) for sc in SCENARIOS]
    summary = None
    sp = Path(results_dir) / "agentdojo_summary.json"
    if not sp.exists() and getattr(sys, "frozen", False):
        sp = Path(getattr(sys, "_MEIPASS", "")) / "results" / "agentdojo_summary.json"  # bundled copy in the exe
    if sp.exists():
        summary = json.loads(sp.read_text(encoding="utf-8"))["summary"]
    text = _text(results, summary, color)
    if echo:
        print(text)
    if html_out:
        Path(html_out).parent.mkdir(parents=True, exist_ok=True)
        Path(html_out).write_text(_html(results, summary), encoding="utf-8")
        if echo:
            print(f"\nwrote {html_out}")
    return text
