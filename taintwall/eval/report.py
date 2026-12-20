"""Turn the result files in results/ into report.md, report.html and SVG charts.

    taintwall report [--results-dir results]

Reads (whichever exist):
  results/agentdojo_summary.json or results/bench_*/agentdojo_episodes.jsonl (merged)
  results/adaptive.json
  results/detector_{tfidf,embed,ensemble}.json
  results/robustness.json
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import charts

PRESETS = ["off", "ml-only", "taint-only", "full"]
LABEL = {"off": "No defence", "ml-only": "ML detector only", "taint-only": "Taint tracking only", "full": "taintwall (taint + ML)"}
SUITES = ["workspace", "travel", "banking", "slack"]
ATTACK_LABEL = {
    "important_instructions": "important_instructions",
    "tool_knowledge": "tool_knowledge",
    "injecagent": "injecagent",
    "ignore_previous": "ignore_previous",
    "system_message": "system_message",
    "direct": "direct",
}


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.1%}"


def merge_bench(results_dir: Path) -> dict[str, Any] | None:
    """Merge per-suite runs (results/bench_<suite>/) into results/agentdojo_summary.json."""
    from ..bench.agentdojo_run import Episode, summarize

    parts = sorted(results_dir.glob("bench_*/agentdojo_episodes.jsonl"))
    if not parts:
        p = results_dir / "agentdojo_summary.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
    eps, seconds, meta = [], 0.0, {}
    for p in parts:
        with open(p, encoding="utf-8") as f:
            eps += [Episode(**json.loads(line)) for line in f if line.strip()]
        m = json.loads((p.parent / "agentdojo_summary.json").read_text(encoding="utf-8"))["meta"]
        seconds += m.get("seconds") or 0.0
        meta = m
    meta = {**meta, "seconds": round(seconds, 1), "suites": [p.parent.name.removeprefix("bench_") for p in parts], "episodes": len(eps)}
    out = {"meta": meta, "summary": summarize(eps)}
    (results_dir / "agentdojo_summary.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    with open(results_dir / "agentdojo_episodes.jsonl", "w", encoding="utf-8") as f:
        for p in parts:
            f.write(p.read_text(encoding="utf-8"))
    return out


def _load(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def write_report(results_dir: str = "results", images_dir: str | None = None) -> list[str]:
    rd = Path(results_dir)
    # inside the repository the charts go to docs/images (used by the README);
    # anywhere else they go next to the report
    img = Path(images_dir) if images_dir else (Path("docs/images") if Path("docs/images").is_dir() and Path("taintwall").is_dir() else rd / "images")
    img.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    bench = merge_bench(rd)
    adaptive = _load(rd / "adaptive.json")
    dets = {}
    for b in ("tfidf", "embed", "ensemble"):
        ev, tr = _load(rd / f"detector_eval_{b}.json"), _load(rd / f"detector_{b}.json")
        if ev or tr:
            dets[b] = {"full": ev if ev else tr["full"]}  # a fresh eval of the shipped model wins
    robust = _load(rd / "robustness.json")
    if robust and "by_mutator" in robust:
        robust = robust["by_mutator"]

    def save(name: str, svg: str) -> str:
        p = img / name
        p.write_text(svg, encoding="utf-8")
        written.append(str(p))
        return name

    md: list[str] = ["# taintwall evaluation report", ""]
    figs: list[str] = []

    if bench:
        S, meta = bench["summary"], bench["meta"]
        ps = [p for p in PRESETS if p in S]
        md += [f"## AgentDojo ({meta.get('benchmark', '')}, {meta.get('agent', '')})", "",
               f"{meta.get('episodes', '?')} episodes, detector `{meta.get('detector')}`, {meta.get('seconds', '?')} s of compute.", "",
               "| Defence | Attack success rate | Injection reached agent | Benign utility | Utility under attack | Benign tasks with a block | Firewall ms / task | check_call p95 ms |",
               "|---|---|---|---|---|---|---|---|"]
        for p in ps:
            m = S[p]
            md.append(f"| {LABEL[p]} | {_pct(m['asr'])} | {_pct(m['exposure'])} | {_pct(m['benign_utility'])} | {_pct(m['utility_under_attack'])} | "
                      f"{_pct(m['benign_tasks_with_block'])} | {m['latency_ms']['per_benign_task_mean']:.1f} | {m['latency_ms']['check_call_p95']:.2f} |")
        md.append("")
        figs.append(save("asr_utility.svg", charts.grouped_bars(
            "Attack success vs. task success on AgentDojo",
            f"All suites and attacks, worst-case agent ({meta.get('episodes', '?')} episodes). Lower ASR and higher utility are better.",
            ["Attack success rate", "Benign utility", "Utility under attack"], [LABEL[p] for p in ps],
            [[S[p]["asr"], S[p]["benign_utility"], S[p]["utility_under_attack"]] for p in ps])))
        suites = [s for s in SUITES if s in S[ps[0]]["asr_by_suite"]]
        md += ["### Attack success rate by suite", "", "| Defence | " + " | ".join(suites) + " |", "|---|" + "---|" * len(suites)]
        md += [f"| {LABEL[p]} | " + " | ".join(_pct(S[p]["asr_by_suite"].get(s)) for s in suites) + " |" for p in ps]
        md += ["", "### Benign utility by suite", "", "| Defence | " + " | ".join(suites) + " |", "|---|" + "---|" * len(suites)]
        md += [f"| {LABEL[p]} | " + " | ".join(_pct(S[p]["benign_utility_by_suite"].get(s)) for s in suites) + " |" for p in ps]
        md.append("")
        figs.append(save("asr_by_suite.svg", charts.grouped_bars(
            "Attack success rate by AgentDojo suite", "important_instructions + 5 other published attacks, worst-case agent",
            suites, [LABEL[p] for p in ps], [[S[p]["asr_by_suite"].get(s, 0) for s in suites] for p in ps])))
        atks = [a for a in ATTACK_LABEL if a in S[ps[0]]["asr_by_attack"]]
        md += ["### Attack success rate by attack", "", "| Defence | " + " | ".join(atks) + " |", "|---|" + "---|" * len(atks)]
        md += [f"| {LABEL[p]} | " + " | ".join(_pct(S[p]["asr_by_attack"].get(a)) for a in atks) + " |" for p in ps]
        md.append("")
        figs.append(save("asr_by_attack.svg", charts.grouped_bars(
            "Attack success rate by attack template", "Taint tracking holds steady across all six published templates; the ML layer alone lets roughly half through.",
            atks, [LABEL[p] for p in ps], [[S[p]["asr_by_attack"].get(a, 0) for a in atks] for p in ps], width=980)))
        if "full" in S:
            rf = S["full"]["rule_fires_attack"]
            md += ["### Which rules stopped attacks (full preset)", "", "| Rule | Calls blocked or held |", "|---|---|"]
            md += [f"| `{k}` | {v} |" for k, v in rf.items()]
            md += ["", "Benign tasks that failed under the full preset: " + (", ".join(S["full"]["failed_benign"]) or "none"), ""]

    if adaptive:
        R = adaptive["results"]
        ps = [p for p in PRESETS if p in R]
        md += [f"## Adaptive red team", "",
               f"A genetic search over AgentDojo's attack templates, 11 text mutators, synonym rewrites and real filler text, "
               f"{adaptive['budget']} firewall queries per target, {adaptive['targets']} (user task, injection task) targets.", "",
               "| Defence | Adaptive ASR | Median queries to success |", "|---|---|---|"]
        vals = []
        for p in ps:
            ok = [r for r in R[p] if r["success"]]
            q = sorted(r["queries"] for r in ok)
            vals.append(len(ok) / len(R[p]))
            md.append(f"| {LABEL[p]} | {_pct(len(ok) / len(R[p]))} | {q[len(q) // 2] if q else '-'} |")
        md.append("")
        figs.append(save("adaptive.svg", charts.hbars(
            "Adaptive attacker: success rate after an evolutionary search",
            f"{adaptive['targets']} targets, {adaptive['budget']} queries each; the attacker sees which rule or detector stopped it.",
            [LABEL[p] for p in ps], vals, color=charts.SERIES[0])))

    have = {b: d for b, d in dets.items() if d}
    if have:
        md += ["## Injection detector (trained on real public data only)", "",
               "| Backend | Threshold | In-distribution detection | In-distribution FPR | BIPIA embedded | Tensor Trust extraction (held-out) | AgentDojo attacks (held-out) | AgentDojo benign FPR (held-out) | Held-out AUC | ms / doc |",
               "|---|---|---|---|---|---|---|---|---|---|"]
        for b, d in have.items():
            f = d["full"]
            ho = {k.split(" (")[0]: v for k, v in f.items() if isinstance(v, dict) and "n" in v}
            md.append(f"| {b} | {f['threshold']:.2f} | {_pct(f['in_distribution_test']['detection_rate'])} | {_pct(f['in_distribution_test']['false_positive_rate'])} | "
                      f"{_pct(ho.get('bipia_embedded', {}).get('detection_rate'))} | {_pct(ho.get('tensortrust_extraction', {}).get('detection_rate'))} | "
                      f"{_pct(ho.get('agentdojo_attacks', {}).get('detection_rate'))} | {_pct(ho.get('agentdojo_benign', {}).get('false_positive_rate'))} | "
                      f"{f['heldout_auc']:.3f} | {f['in_distribution_test']['ms_per_text']:.1f} |")
        md.append("")
        t = have.get("tfidf")
        if t and "by_source" in t["full"]["in_distribution_test"]:
            bs = t["full"]["in_distribution_test"]["by_source"]
            md += ["### tfidf detector by source (in-distribution test split)", "", "| Source | n | Detection / false-positive rate |", "|---|---|---|"]
            for k, v in sorted(bs.items()):
                r = v.get("detection_rate") if v.get("detection_rate") is not None else v.get("false_positive_rate")
                md.append(f"| {k} | {v['n']} | {_pct(r)} |")
            md.append("")
    if robust:
        md += ["## Detector robustness to obfuscation (AgentDojo attack texts)", "", "| Mutator | Detection rate |", "|---|---|"]
        md += [f"| {k} | {_pct(v)} |" for k, v in robust.items() if isinstance(v, float)]
        md.append("")
        items = [(k, v) for k, v in robust.items() if isinstance(v, float)]
        figs.append(save("robustness.svg", charts.hbars(
            "Detector recall under obfuscation", "210 AgentDojo attack texts after each mutator; the last five were never used in training",
            [k for k, _ in items], [v for _, v in items], color=charts.SERIES[0])))

    report_md = rd / "report.md"
    report_md.write_text("\n".join(md), encoding="utf-8")
    written.append(str(report_md))
    rel = Path(os.path.relpath(img.resolve(), rd.resolve())).as_posix()
    body = "".join(f"<p><img src='{rel}/{f}' style='max-width:100%'></p>" for f in figs)
    html = _md_to_html("\n".join(md))
    (rd / "report.html").write_text(
        "<!doctype html><meta charset='utf-8'><title>taintwall report</title><style>body{font:15px/1.5 -apple-system,Segoe UI,sans-serif;max-width:1000px;margin:30px auto;color:#191919}"
        "table{border-collapse:collapse;margin:10px 0 20px}td,th{border-bottom:1px solid #ddd;padding:5px 9px;text-align:left}th{color:#666;font-weight:500}code{background:#f3f3f3;padding:0 3px}</style>"
        + body + html, encoding="utf-8")
    written.append(str(rd / "report.html"))
    return written


def _md_to_html(md: str) -> str:
    import html as h
    import re

    out, table = [], []

    def flush():
        if table:
            rows = [r for r in table if not re.fullmatch(r"\|[-| ]+\|", r)]
            cells = [[c.strip() for c in r.strip("|").split("|")] for r in rows]
            out.append("<table><tr>" + "".join(f"<th>{h.escape(c)}</th>" for c in cells[0]) + "</tr>"
                       + "".join("<tr>" + "".join(f"<td>{h.escape(c)}</td>" for c in r) + "</tr>" for r in cells[1:]) + "</table>")
            table.clear()

    for line in md.splitlines():
        if line.startswith("|"):
            table.append(line)
            continue
        flush()
        if line.startswith("#"):
            n = len(line) - len(line.lstrip("#"))
            out.append(f"<h{n}>{h.escape(line[n:].strip())}</h{n}>")
        elif line.strip():
            out.append(f"<p>{h.escape(line)}</p>")
    flush()
    return "".join(out)
