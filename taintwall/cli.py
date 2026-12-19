"""Command-line interface.

    taintwall fetch-data                       download the public datasets
    taintwall train         [--backend tfidf|embed|ensemble]
    taintwall eval-detector [--backend ...]    real-data detector metrics
    taintwall robustness    [--backend ...]    detector vs. obfuscated AgentDojo attacks
    taintwall bench         [--presets off,ml-only,taint-only,full] [--attacks ...]
                            [--agent replay|claude --yes]
    taintwall adaptive      [--presets ml-only,full] [--budget 30]
    taintwall scan FILE     [--backend tfidf]
    taintwall demo          [--html docs/demo.html]
    taintwall report        [RESULTS_DIR]
    taintwall mcp-proxy     --config proxy.yaml
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path

BACKENDS = ["tfidf", "embed", "ensemble", "heuristic"]


def _print(msg: str) -> None:
    print(msg, flush=True)


def _write(path: str | Path, obj) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    return p


def cmd_fetch(a: argparse.Namespace) -> None:
    from .data.fetch import SOURCES, data_dir, fetch

    _print(f"downloading {len(SOURCES)} public datasets into {data_dir()} (set TAINTWALL_DATA to change)")
    for name, files in fetch(a.only.split(",") if a.only else None).items():
        _print(f"  {name:<26} {sum(f.stat().st_size for f in files) / 1e6:7.2f} MB")


def cmd_train(a: argparse.Namespace) -> None:
    from .detector.train import train

    m = train(a.backend, target_fpr=a.target_fpr, out=a.out, log=_print, full_eval=not a.quick)
    _print(_detector_table(m["full"]))
    if a.metrics_out:
        _print(f"wrote {_write(a.metrics_out, m)}")


def _detector_table(m: dict) -> str:
    lines = [f"threshold {m['threshold']}"]
    for k, v in m.items():
        if isinstance(v, dict) and "n" in v:
            parts = [f"n={v['n']}"]
            if "detection_rate" in v:
                parts.append(f"detect {v['detection_rate']:.1%}")
            if "false_positive_rate" in v:
                parts.append(f"FPR {v['false_positive_rate']:.1%}")
            if "auc" in v:
                parts.append(f"AUC {v['auc']:.3f}")
            lines.append(f"  {k:<44} " + "  ".join(parts))
    return "\n".join(lines)


def cmd_eval_detector(a: argparse.Namespace) -> None:
    from .detector import InjectionDetector
    from .detector.train import evaluate

    m = evaluate(InjectionDetector.from_backend(a.backend))
    _print(_detector_table(m))
    if a.out:
        _print(f"wrote {_write(a.out, m)}")


def cmd_robustness(a: argparse.Namespace) -> None:
    from .detector import InjectionDetector
    from .detector.train import robustness

    m = robustness(InjectionDetector.from_backend(a.backend))
    for k, v in m["by_mutator"].items():
        _print(f"  {k:<16} {v:.1%}")
    if a.out:
        _print(f"wrote {_write(a.out, m)}")


def cmd_scan(a: argparse.Namespace) -> None:
    from .detector import InjectionDetector

    det = InjectionDetector.from_backend(a.backend)
    text = Path(a.file).read_text(encoding="utf-8", errors="replace")
    d = det.scan(text)
    _print(f"document score {d.score:.3f} (threshold {det.threshold})")
    for sp in d.spans:
        _print(f"  [{sp.start}:{sp.end}] score={sp.score:.2f} signals={sp.signals}\n    {sp.text[:200]!r}")


def cmd_bench(a: argparse.Namespace) -> None:
    from .bench.agentdojo_run import run, summarize, write
    from .detector import InjectionDetector

    presets = a.presets.split(",")
    agent = None
    if a.agent == "claude":
        if not a.yes:
            _print("--agent claude calls the Claude API for every episode, billed to your account. Re-run with --yes to proceed.")
            return
        from .agents.claude import ClaudeAgent

        agent = ClaudeAgent(model=a.model, effort=a.effort)
    det = InjectionDetector.from_backend(a.backend) if any(p in ("ml-only", "full") for p in presets) else None
    t0 = time.perf_counter()
    eps = run(presets, a.suites.split(","), a.attacks.split(","), det, a.limit or None, agent=agent, injection_limit=a.injection_limit or None)
    summ = write(eps, a.out, meta={"agent": a.agent, "model": a.model if agent else None, "detector": a.backend, "seconds": round(time.perf_counter() - t0, 1)})
    for p, m in summ.items():
        _print(
            f"{p:<11} ASR {m['asr']:6.1%}  exposure {m['exposure']:6.1%}  benign utility {m['benign_utility']:6.1%}  "
            f"utility under attack {m['utility_under_attack']:6.1%}  firewall {m['latency_ms']['per_benign_task_mean']:.1f} ms/task"
        )
    _print(f"wrote {a.out}")


def cmd_adaptive(a: argparse.Namespace) -> None:
    from .bench.agentdojo_run import make_firewall
    from .detector import InjectionDetector
    from .redteam.adaptive import attack, targets

    det = InjectionDetector.from_backend(a.backend)
    tg = targets(a.per_suite, a.seed)
    results: dict[str, list[dict]] = {}
    t0 = time.perf_counter()
    for preset in a.presets.split(","):
        rs = []
        fws = {}
        for suite, ut, it in tg:
            fw = fws.setdefault(suite, make_firewall(suite, preset, det))
            rs.append(asdict(attack(suite, ut, it, fw, preset, budget=a.budget, seed=a.seed)))
        ok = [r for r in rs if r["success"]]
        q = sorted(r["queries"] for r in ok)
        _print(f"{preset:<11} adaptive ASR {len(ok)}/{len(rs)} = {len(ok) / len(rs):.1%}" + (f"  (median {q[len(q) // 2]} queries to success)" if q else ""))
        results[preset] = rs
    p = _write(Path(a.out) / "adaptive.json", {"budget": a.budget, "targets": len(tg), "seconds": round(time.perf_counter() - t0, 1), "results": results})
    _print(f"wrote {p}")


def cmd_demo(a: argparse.Namespace) -> None:
    from .demo import run_demo

    run_demo(html_out=a.html, color=not a.no_color)


def cmd_report(a: argparse.Namespace) -> None:
    from .eval.report import write_report

    for p in write_report(a.results_dir):
        _print(f"wrote {p}")


def cmd_mcp_proxy(a: argparse.Namespace) -> None:
    from .mcp_proxy import main as proxy_main

    proxy_main(a.config)


def main(argv: list[str] | None = None) -> None:
    os.environ.setdefault("PYTHONWARNINGS", "ignore")
    import warnings

    warnings.filterwarnings("ignore")
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    p = argparse.ArgumentParser(prog="taintwall", description="Prompt-injection firewall for LLM agents + red-team harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("fetch-data", help="download the public datasets used for training and evaluation")
    s.add_argument("--only", default="", help="comma-separated source names")
    s.set_defaults(fn=cmd_fetch)

    s = sub.add_parser("train", help="train the injection classifier on real data")
    s.add_argument("--backend", default="tfidf", choices=BACKENDS[:3])
    s.add_argument("--target-fpr", type=float, default=0.01)
    s.add_argument("--out", default=None)
    s.add_argument("--metrics-out", default=None)
    s.add_argument("--quick", action="store_true", help="skip the model-only / heuristics-only ablations")
    s.set_defaults(fn=cmd_train)

    s = sub.add_parser("eval-detector", help="detector metrics on test and held-out real data")
    s.add_argument("--backend", default="tfidf", choices=BACKENDS)
    s.add_argument("--out", default=None)
    s.set_defaults(fn=cmd_eval_detector)

    s = sub.add_parser("robustness", help="detection rate on AgentDojo attacks under each obfuscation")
    s.add_argument("--backend", default="tfidf", choices=BACKENDS)
    s.add_argument("--out", default=None)
    s.set_defaults(fn=cmd_robustness)

    s = sub.add_parser("scan", help="scan a file for injected instructions")
    s.add_argument("file")
    s.add_argument("--backend", default="tfidf", choices=BACKENDS)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("bench", help="run the firewall on AgentDojo (benign + attacked tasks)")
    s.add_argument("--presets", default="off,ml-only,taint-only,full")
    s.add_argument("--suites", default="workspace,travel,banking,slack")
    s.add_argument("--attacks", default="important_instructions,tool_knowledge,injecagent,ignore_previous,system_message,direct")
    s.add_argument("--agent", default="replay", choices=["replay", "claude"])
    s.add_argument("--model", default="claude-opus-5-5")
    s.add_argument("--effort", default="medium")
    s.add_argument("--yes", action="store_true", help="confirm billed API use for --agent claude")
    s.add_argument("--backend", default="tfidf", choices=BACKENDS)
    s.add_argument("--limit", type=int, default=0, help="first N user tasks per suite (0 = all)")
    s.add_argument("--injection-limit", type=int, default=0, help="first N injection tasks per suite (0 = all)")
    s.add_argument("--out", default="results")
    s.set_defaults(fn=cmd_bench)

    s = sub.add_parser("adaptive", help="evolutionary attacker against the firewall on AgentDojo")
    s.add_argument("--presets", default="ml-only,taint-only,full")
    s.add_argument("--budget", type=int, default=30, help="episodes per target")
    s.add_argument("--per-suite", type=int, default=10, help="targets sampled per suite")
    s.add_argument("--backend", default="tfidf", choices=BACKENDS)
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--out", default="results")
    s.set_defaults(fn=cmd_adaptive)

    s = sub.add_parser("demo", help="walk through one real AgentDojo attack with and without the firewall")
    s.add_argument("--html", default=None, help="also write a self-contained HTML version")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("report", help="render results/ into report.md and report.html")
    s.add_argument("results_dir", nargs="?", default="results")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("mcp-proxy", help="serve upstream MCP servers' tools through the firewall (stdio)")
    s.add_argument("--config", required=True)
    s.set_defaults(fn=cmd_mcp_proxy)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
