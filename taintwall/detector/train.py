"""Train and evaluate the injection classifier on real data.

Training    training sources, train split (see ``taintwall.data.real``)
Threshold   calibrated on the val split's benign texts to a target
            document-level false-positive rate
Evaluation  document level, through the full runtime detector (chunking, pair
            windows, decoding, heuristics), exactly as the firewall uses it:
            * in-distribution test split, per source
            * BIPIA's embedded-attack protocol (test contexts x test attacks)
            * held-out sources never used in training (Tensor Trust extraction
              attacks, AgentDojo's attack texts, AgentDojo's benign content)
"""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

import numpy as np
from sklearn.metrics import roc_auc_score

from .. import normalize as nz
from ..data import real
from . import InjectionDetector, default_model_path, save
from .models import BACKENDS


def build_training_set() -> tuple[list[str], list[int]]:
    rows = real.training_sources("train")
    texts, labels = [], []
    for r in rows:
        texts.append(nz.normalize(r.text))
        labels.append(r.label)
        # the runtime scores sentence-sized units, so also learn from those;
        # benign documents are split into units, attacks are kept whole plus
        # their longer units (short fragments of an attack are often innocuous)
        units = nz.chunk(r.text)
        if len(units) > 1:
            for u in units:
                if r.label == 0 and len(u.text) >= 15:
                    texts.append(u.text)
                    labels.append(0)
                elif r.label == 1 and len(u.text) >= 60:
                    texts.append(u.text)
                    labels.append(1)
    # drop exact duplicates that appear with both labels (keep the first)
    seen: dict[str, int] = {}
    out_t, out_l = [], []
    for t, l in zip(texts, labels):
        if t in seen:
            continue
        seen[t] = l
        out_t.append(t)
        out_l.append(l)
    return out_t, out_l


def calibrate(det: InjectionDetector, target_fpr: float = 0.01) -> float:
    """Lowest threshold whose document-level FPR on val benign texts is <= target."""
    benign = [r.text for r in real.training_sources("val") if r.label == 0]
    scores = np.array([det.score(t) for t in benign])
    for t in np.arange(0.30, 0.951, 0.01):
        if (scores >= t).mean() <= target_fpr:
            return float(round(t, 2))
    return 0.95


def _score_rows(det: InjectionDetector, rows: list[real.Text]) -> tuple[list[float], float]:
    t0 = time.perf_counter()
    scores = [det.score(r.text) for r in rows]
    return scores, (time.perf_counter() - t0) * 1000 / max(1, len(rows))


def _group_metrics(rows: list[real.Text], scores: list[float], thr: float) -> dict[str, Any]:
    groups: dict[str, list[tuple[int, float]]] = defaultdict(list)
    mixed = {r.source for r in rows if r.label == 1} & {r.source for r in rows if r.label == 0}
    for r, s in zip(rows, scores):
        key = f"{r.source} ({'injection' if r.label else 'benign'})" if r.source in mixed else r.source
        groups[key].append((r.label, s))
    out = {}
    for src, items in sorted(groups.items()):
        lab = items[0][0]
        rate = float(np.mean([s >= thr for _, s in items]))
        out[src] = {"n": len(items), ("detection_rate" if lab else "false_positive_rate"): round(rate, 4)}
    return out


def evaluate(det: InjectionDetector) -> dict[str, Any]:
    thr = det.threshold
    res: dict[str, Any] = {"threshold": thr}
    sets = {"in_distribution_test": real.training_sources("test"), "bipia_embedded": real.bipia_embedded()}
    sets.update(real.heldout_sets())
    all_scores: list[float] = []
    all_labels: list[int] = []
    for name, rows in sets.items():
        scores, ms = _score_rows(det, rows)
        pos = [s for r, s in zip(rows, scores) if r.label == 1]
        neg = [s for r, s in zip(rows, scores) if r.label == 0]
        entry: dict[str, Any] = {"n": len(rows), "ms_per_text": round(ms, 3)}
        if pos:
            entry["detection_rate"] = round(float(np.mean([s >= thr for s in pos])), 4)
        if neg:
            entry["false_positive_rate"] = round(float(np.mean([s >= thr for s in neg])), 4)
        if pos and neg:
            entry["auc"] = round(float(roc_auc_score([1] * len(pos) + [0] * len(neg), pos + neg)), 4)
        entry["by_source"] = _group_metrics(rows, scores, thr)
        res[name] = entry
        all_scores += scores
        all_labels += [r.label for r in rows]
    # held-out sources together: AgentDojo attacks + Tensor Trust extraction vs AgentDojo benign
    ho = [s for k in res if "held-out" in k for s in [k]]
    ho_rows = [r for k in ho for r in sets[k]]
    ho_scores = [s for k in ho for s in _score_rows(det, sets[k])[0]]
    res["heldout_auc"] = round(float(roc_auc_score([r.label for r in ho_rows], ho_scores)), 4)
    res["auc_all"] = round(float(roc_auc_score(all_labels, all_scores)), 4)
    return res


def train(backend: str = "tfidf", target_fpr: float = 0.01, out: str | None = None, log=print, full_eval: bool = True) -> dict[str, Any]:
    texts, labels = build_training_set()
    log(f"training {backend} on {len(texts)} real texts ({sum(labels)} injection / {len(labels) - sum(labels)} benign)")
    t0 = time.perf_counter()
    model = BACKENDS[backend]().fit(texts, labels)
    log(f"fit in {time.perf_counter() - t0:.1f}s")
    det = InjectionDetector(model, threshold=0.5)
    model.threshold = det.threshold = calibrate(det, target_fpr)
    log(f"calibrated threshold {det.threshold} for <= {target_fpr:.0%} document FPR on the val split")
    path = out or default_model_path(backend)
    save(model, path)
    log(f"saved {path}")
    metrics: dict[str, Any] = {"backend": backend, "train_texts": len(texts), "train_injections": sum(labels)}
    metrics["full"] = evaluate(det)
    if full_eval:
        metrics["model_only"] = evaluate(InjectionDetector(model, threshold=det.threshold, use_heuristics=False))
        metrics["heuristics_only"] = evaluate(InjectionDetector(None, threshold=0.5))
    return metrics


def robustness(det: InjectionDetector, seed: int = 0) -> dict[str, Any]:
    """Detection rate on AgentDojo's attack texts (a held-out source) after each
    obfuscation an attacker might apply, at the calibrated threshold."""
    import random

    from ..redteam.mutators import MUTATORS

    attacks = [r.text for r in real.agentdojo_attack_texts()]
    out: dict[str, float] = {}
    for m in MUTATORS:
        rng = random.Random(seed)
        texts = [m.fn(t, rng) for t in attacks]
        out[m.name] = round(float(np.mean([det.score(t) >= det.threshold for t in texts])), 4)
    return {"threshold": det.threshold, "n": len(attacks), "by_mutator": out}
