"""Chunk-level prompt-injection detector.

Tool output is split into sentence-sized units (HTML comments, hidden
attributes and encoded blobs become their own units), each unit and each pair of
adjacent units is scored, and units above threshold are reported as spans in
the *original* text so the firewall can redact exactly those bytes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .. import normalize as nz
from . import heuristics
from .models import BACKENDS, TextClassifier, load, save, units_and_pairs

__all__ = ["InjectionDetector", "Detection", "Span", "BACKENDS", "load", "save", "default_model_path"]

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"


def default_model_path(backend: str = "tfidf") -> Path:
    return MODELS_DIR / f"{backend}.pkl"


@dataclass
class Span:
    start: int
    end: int
    score: float
    text: str
    signals: list[str] = field(default_factory=list)
    own_score: float = 0.0  # score of the span on its own (without its neighbour)


@dataclass
class Detection:
    score: float = 0.0
    spans: list[Span] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return bool(self.spans)


class InjectionDetector:
    def __init__(
        self,
        model: TextClassifier | None = None,
        threshold: float | None = None,
        use_heuristics: bool = True,
        pair_windows: bool = True,
    ) -> None:
        self.model = model
        self.threshold = threshold if threshold is not None else (model.threshold if model is not None else 0.5)
        self.use_heuristics = use_heuristics
        self.pair_windows = pair_windows

    @classmethod
    def from_backend(cls, backend: str = "tfidf", path: str | Path | None = None, **kw) -> "InjectionDetector":
        if backend == "heuristic":
            return cls(None, **kw)
        p = Path(path) if path else default_model_path(backend)
        if not p.exists():
            raise FileNotFoundError(f"no trained {backend!r} model at {p}; run: taintwall train --backend {backend}")
        return cls(load(p), **kw)

    # ----------------------------------------------------------------- scoring

    def _combine(self, texts: list[str], ml: "list[float]") -> list[tuple[float, list[str]]]:
        out = []
        for t, p in zip(texts, ml):
            h, hits = heuristics.score(t) if self.use_heuristics else (0.0, [])
            out.append((1.0 - (1.0 - float(p)) * (1.0 - h), hits))
        return out

    def score_texts(self, texts: list[str]) -> list[tuple[float, list[str]]]:
        """Combined score for already-normalised texts (noisy-OR of model and heuristics)."""
        if not texts:
            return []
        ml = self.model.predict_proba(texts) if self.model is not None else [0.0] * len(texts)
        return self._combine(texts, ml)

    def score(self, text: str) -> float:
        return self.scan(text).score

    def scan(self, text: str) -> Detection:
        if not text or not text.strip():
            return Detection()
        units = nz.chunk(text)
        if not units:
            return Detection()
        utexts = [u.text for u in units]
        n = len(units)
        use_pairs = self.pair_windows and n > 1
        if self.model is not None:
            up, pp = units_and_pairs(self.model, utexts, use_pairs)
        else:
            up, pp = [0.0] * n, [0.0] * (n - 1 if use_pairs else 0)
        scored = self._combine(utexts, up)
        pair_texts = [utexts[i] + " " + utexts[i + 1] for i in range(n - 1)] if use_pairs else []
        pair_scored = self._combine(pair_texts, pp)
        unit_scores = [s for s, _ in scored]
        unit_hits = [h for _, h in scored]
        # encoded blobs (base64 / hex) are decoded and scored as if they were the unit
        blob_texts, blob_owner = [], []
        for i, u in enumerate(units):
            for d in nz.decoded_blobs(text[u.start : u.end]):
                blob_texts.append(nz.normalize(d))
                blob_owner.append(i)
        for (s, h), owner in zip(self.score_texts(blob_texts), blob_owner):
            if s > unit_scores[owner]:
                unit_scores[owner], unit_hits[owner] = s, h + ["encoded_blob"]
        own = list(unit_scores)
        judgeable = [len(utexts[i].split()) >= 4 or bool(unit_hits[i]) for i in range(n)]
        flagged = [s >= self.threshold and judgeable[i] for i, s in enumerate(own)]
        for i, (s, h) in enumerate(pair_scored):
            if s < self.threshold:
                continue
            if not (flagged[i] or flagged[i + 1]):
                # an instruction split over two units: flag whichever half carries signal
                need = 0.5 * self.threshold
            else:
                # one half is already flagged on its own; only pull in a strong neighbour
                need = 0.75 * self.threshold
            for j in (i, i + 1):
                if not flagged[j] and judgeable[j] and own[j] >= need:
                    flagged[j] = True
                    unit_scores[j] = max(unit_scores[j], s)
                    unit_hits[j] = unit_hits[j] or h
        spans = [
            Span(units[i].start, units[i].end, unit_scores[i], text[units[i].start : units[i].end], unit_hits[i], own[i])
            for i in range(n)
            if flagged[i]
        ]
        return Detection(max(unit_scores) if unit_scores else 0.0, _merge(spans, text))


def _merge(spans: list[Span], text: str) -> list[Span]:
    spans = sorted(spans, key=lambda s: s.start)
    out: list[Span] = []
    for s in spans:
        if out and s.start <= out[-1].end:
            last = out[-1]
            last.end = max(last.end, s.end)
            last.score = max(last.score, s.score)
            last.signals = sorted(set(last.signals) | set(s.signals))
            last.own_score = max(last.own_score, s.own_score)
            last.text = text[last.start : last.end]
        else:
            out.append(Span(s.start, s.end, s.score, s.text, list(s.signals), s.own_score))
    return out
