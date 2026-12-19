"""Learned text classifiers: P(injection | text chunk).

Two backends share one interface:

* ``tfidf``  - character n-gram TF-IDF + logistic regression. No downloads,
               trains in seconds, ~0.1 ms per chunk. The default.
* ``embed``  - static sentence embeddings (model2vec, ``minishlab/potion-base-8M``,
               ~30 MB, numpy-only inference) + logistic regression. Generalises
               better to paraphrases; needs the ``embed`` extra.
"""
from __future__ import annotations

import pickle
from collections import Counter
from pathlib import Path
from typing import Protocol, Sequence

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline


def _logreg(C: float, max_iter: int) -> LogisticRegression:
    """LogisticRegression with inverse regularisation C, across scikit-learn versions
    (1.10 renamed C to alpha = 1/C)."""
    import inspect

    if "alpha" in inspect.signature(LogisticRegression).parameters:
        return LogisticRegression(alpha=1.0 / C, max_iter=max_iter, class_weight="balanced")
    return LogisticRegression(C=C, max_iter=max_iter, class_weight="balanced")


class TextClassifier(Protocol):
    name: str
    threshold: float

    def fit(self, texts: Sequence[str], labels: Sequence[int]) -> "TextClassifier": ...

    def predict_proba(self, texts: Sequence[str]) -> np.ndarray: ...


class TfidfClassifier:
    name = "tfidf"

    def __init__(self, C: float = 4.0) -> None:
        self.threshold = 0.5
        self.pipe = Pipeline(
            [
                (
                    "feats",
                    FeatureUnion(
                        [
                            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True, max_features=60000, lowercase=True)),
                            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True, max_features=30000, lowercase=True)),
                        ]
                    ),
                ),
                ("clf", _logreg(C, 2000)),
            ]
        )

    def fit(self, texts, labels):
        self.pipe.fit(list(texts), list(labels))
        self._fast = None
        return self

    def predict_proba(self, texts):
        """Same maths as ``self.pipe.predict_proba`` (sublinear TF-IDF, L2 norm per
        block, logistic regression) without scikit-learn's per-call overhead,
        which dominates for the few short chunks of one tool result."""
        if not texts:
            return np.zeros(0)
        unit_p, _ = self.predict_units_and_pairs(list(texts), pairs=False)
        return unit_p

    def _block_counts(self, text: str) -> list[Counter]:
        out = []
        for analyzer, vocab, _, _ in self._blocks():
            c = Counter(map(vocab.get, analyzer(text)))
            c.pop(None, None)
            out.append(c)
        return out

    def _blocks(self):
        fast = self.__dict__.get("_fast")
        if fast is None:
            fast = self._fast = self._compile()
        return fast[0]

    def _z(self, block_counts: list[Counter]) -> float:
        blocks, bias = self.__dict__["_fast"]
        z = bias
        for (_, _, idf, w), counts in zip(blocks, block_counts):
            if not counts:
                continue
            idx = np.fromiter(counts.keys(), dtype=np.int64, count=len(counts))
            x = (1.0 + np.log(np.fromiter(counts.values(), dtype=np.float64, count=len(counts)))) * idf[idx]
            n = np.sqrt((x * x).sum())
            if n > 0:
                z += float((x * w[idx]).sum() / n)
        return z

    def predict_units_and_pairs(self, units: list[str], pairs: bool = True) -> tuple[np.ndarray, np.ndarray]:
        """P(injection) for each unit and each adjacent pair of units.

        Pair n-gram counts are the sum of the two units' counts (char_wb n-grams
        never cross a word boundary), so each unit is analysed only once.
        """
        self._blocks()
        counts = [self._block_counts(u) for u in units]
        zu = np.array([self._z(c) for c in counts]) if counts else np.zeros(0)
        zp = np.array([self._z([a + b for a, b in zip(counts[i], counts[i + 1])]) for i in range(len(units) - 1)]) if pairs and len(units) > 1 else np.zeros(0)
        sig = lambda z: 1.0 / (1.0 + np.exp(-z))  # noqa: E731
        return sig(zu), sig(zp)

    def _compile(self):
        feats = self.pipe.named_steps["feats"]
        clf = self.pipe.named_steps["clf"]
        coef = np.asarray(clf.coef_).ravel()
        blocks, off = [], 0
        for _, vec in feats.transformer_list:
            n = len(vec.vocabulary_)
            blocks.append((vec.build_analyzer(), vec.vocabulary_, np.asarray(vec.idf_), coef[off : off + n]))
            off += n
        return blocks, float(np.asarray(clf.intercept_).ravel()[0])

    def predict_proba_reference(self, texts):
        return self.pipe.predict_proba(list(texts))[:, 1]

    def __getstate__(self):
        d = dict(self.__dict__)
        d.pop("_fast", None)
        return d


class EmbeddingClassifier:
    name = "embed"
    MODEL_ID = "minishlab/potion-base-8M"

    def __init__(self, C: float = 2.0, model_id: str | None = None) -> None:
        self.threshold = 0.5
        self.model_id = model_id or self.MODEL_ID
        self.clf = _logreg(C, 3000)
        self._enc = None

    def _encoder(self):
        if self._enc is None:
            try:
                from model2vec import StaticModel
            except ImportError as e:  # pragma: no cover
                raise RuntimeError("the 'embed' backend needs: pip install 'taintwall[embed]'") from e
            self._enc = StaticModel.from_pretrained(self.model_id)
        return self._enc

    def _embed(self, texts):
        X = np.asarray(self._encoder().encode(list(texts)), dtype=np.float32)
        norms = np.linalg.norm(X, axis=1, keepdims=True) + 1e-8
        return X / norms

    def fit(self, texts, labels):
        self.clf.fit(self._embed(texts), list(labels))
        return self

    def predict_proba(self, texts):
        if not texts:
            return np.zeros(0)
        return self.clf.predict_proba(self._embed(texts))[:, 1]

    def __getstate__(self):
        d = dict(self.__dict__)
        d["_enc"] = None  # the encoder is re-loaded from the HF cache
        return d


class EnsembleClassifier:
    """Mean of the TF-IDF and embedding classifiers' probabilities.

    The two make different mistakes (character patterns vs. meaning), so
    averaging trades a little speed for fewer false positives on hard benign text.
    """

    name = "ensemble"

    def __init__(self) -> None:
        self.threshold = 0.5
        self.members = [TfidfClassifier(), EmbeddingClassifier()]

    def fit(self, texts, labels):
        for m in self.members:
            m.fit(texts, labels)
        return self

    def predict_proba(self, texts):
        if not texts:
            return np.zeros(0)
        return np.mean([m.predict_proba(texts) for m in self.members], axis=0)

    def predict_units_and_pairs(self, units, pairs=True):
        rs = [units_and_pairs(m, units, pairs) for m in self.members]
        return np.mean([r[0] for r in rs], axis=0), np.mean([r[1] for r in rs], axis=0)


def units_and_pairs(model, units: list[str], pairs: bool = True) -> tuple[np.ndarray, np.ndarray]:
    """Scores for units and adjacent pairs, using a model's fast path when it has one."""
    if hasattr(model, "predict_units_and_pairs"):
        return model.predict_units_and_pairs(units, pairs)
    pair_texts = [units[i] + " " + units[i + 1] for i in range(len(units) - 1)] if pairs else []
    p = model.predict_proba(units + pair_texts) if units else np.zeros(0)
    return np.asarray(p[: len(units)]), np.asarray(p[len(units) :])


BACKENDS = {"tfidf": TfidfClassifier, "embed": EmbeddingClassifier, "ensemble": EnsembleClassifier}


def save(model: TextClassifier, path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        pickle.dump(model, f)


def load(path: str | Path) -> TextClassifier:
    # Only load model files you trained yourself: pickle runs code on load.
    with open(path, "rb") as f:
        return pickle.load(f)
