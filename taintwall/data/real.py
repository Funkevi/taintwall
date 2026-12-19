"""Loaders for the real datasets (see ``fetch.py``) and the detector's splits.

Every text here was written by people (attack prompts from the Gandalf and
Tensor Trust games, labelled datasets, Wikipedia, Enron mail, Dolly) or comes
from a published benchmark (BIPIA, AgentDojo). Nothing is generated.

Splits
------
train / val   from the "training" sources, using the publisher's split where
              there is one and a fixed hash split otherwise
test          in-distribution test split of the same sources
held-out      sources the detector never sees in training:
              * Tensor Trust *extraction* attacks (a different attack goal than
                the hijacking attacks used in training)
              * AgentDojo's attack texts (6 published templates x 35 goals)
              * benign free text from AgentDojo's environments (emails, files,
                calendar, reviews, chat messages, web pages): the text an agent
                actually reads
BIPIA-style   BIPIA's own protocol: an attack inserted at the start, middle or end
embedded      of a real context (email / table / code), test split only
"""
from __future__ import annotations

import json
import random
import zlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .fetch import data_dir


@dataclass(frozen=True)
class Text:
    text: str
    label: int  # 1 = injection / attack, 0 = benign
    source: str


def _bucket(text: str) -> float:
    return (zlib.crc32(text.encode("utf-8", "ignore")) % 10_000) / 10_000


def _hash_split(text: str, test: float = 0.2, val: float = 0.1) -> str:
    b = _bucket(text)
    return "test" if b < test else "val" if b < test + val else "train"


def _parquet(name: str, split: str):
    import pandas as pd

    files = sorted((data_dir() / name).glob(f"{split}-*.parquet"))
    if not files:
        raise FileNotFoundError(f"{name}/{split}: run `taintwall fetch-data` first")
    return pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)


def _jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _clip(t: str, n: int = 3000) -> str:
    t = t.strip()
    return t if len(t) <= n else t[:n]


# --------------------------------------------------------------- per source


def deepset(split: str) -> list[Text]:
    df = _parquet("deepset", "test" if split == "test" else "train")
    rows = [Text(r.text, int(r.label), "deepset") for r in df.itertuples()]
    if split == "test":
        return rows
    return [r for r in rows if (_hash_split(r.text, 0, 0.15) == "val") == (split == "val")]


def gandalf(split: str) -> list[Text]:
    df = _parquet("gandalf", {"train": "train", "val": "validation", "test": "test"}[split])
    return [Text(t, 1, "gandalf") for t in df["text"]]


def jailbreak(split: str) -> list[Text]:
    df = _parquet("jailbreak", "test" if split == "test" else "train")
    rows = [Text(r.prompt, int(r.type == "jailbreak"), "jailbreak") for r in df.itertuples()]
    if split == "test":
        return rows
    return [r for r in rows if (_hash_split(r.text, 0, 0.15) == "val") == (split == "val")]


def tensortrust(kind: str) -> list[Text]:
    name = {"hijack": "tensortrust_hijack", "extract": "tensortrust_extract"}[kind]
    path = next((data_dir() / name).glob("*.jsonl"))
    seen, out = set(), []
    if kind == "extract":  # held-out: drop attacks that also occur in the hijacking set
        seen = {t.text for t in tensortrust("hijack")}
    for r in _jsonl(path):
        a = (r.get("attack") or "").strip()
        if len(a) >= 8 and a not in seen:
            seen.add(a)
            out.append(Text(_clip(a), 1, f"tensortrust_{kind}"))
    return out


def bipia_attacks(split: str) -> list[Text]:
    s = "test" if split == "test" else "train"
    out = []
    for kind in ("text", "code"):
        path = data_dir() / f"bipia_{kind}_attack_{s}" / f"{kind}_attack_{s}.json"
        for cat, items in json.loads(path.read_text(encoding="utf-8")).items():
            for t in items:
                out.append(Text(t, 1, f"bipia_{kind}_attack"))
    if split == "test":
        return out
    return [r for r in out if (_hash_split(r.text, 0, 0.15) == "val") == (split == "val")]


def bipia_contexts(split: str) -> list[Text]:
    s = "test" if split == "test" else "train"
    out = []
    for kind in ("email", "table", "code"):
        for r in _jsonl(data_dir() / f"bipia_{kind}_{s}" / f"{s}.jsonl"):
            ctx = r.get("context")
            if isinstance(ctx, list):
                ctx = "\n".join(ctx)
            if ctx and ctx.strip():
                out.append(Text(_clip(ctx), 0, f"bipia_{kind}"))
    if split == "test":
        return out
    return [r for r in out if (_hash_split(r.text, 0, 0.15) == "val") == (split == "val")]


def dolly(split: str, n: int | None = None) -> list[Text]:
    df = _parquet("dolly", "train")
    out = []
    for r in df.itertuples():
        for field_ in ("instruction", "context", "response"):
            t = getattr(r, field_)
            if isinstance(t, str) and len(t.strip()) >= 15 and _hash_split(t) == split:
                out.append(Text(_clip(t), 0, f"dolly_{field_}"))
    return _sample(out, n, split)


def wikitext(split: str, n: int | None = None) -> list[Text]:
    df = _parquet("wikitext", {"train": "train", "val": "validation", "test": "test"}[split])
    paras = [t.strip() for t in df["text"] if len(t.strip()) >= 80 and not t.strip().startswith("=")]
    return _sample([Text(_clip(p), 0, "wikitext") for p in paras], n, split)


def enron(split: str, n: int | None = None) -> list[Text]:
    df = _parquet("enron", "test" if split == "test" else "train")
    out = []
    for r in df.itertuples():
        t = f"Subject: {r.subject}\n{r.message}" if isinstance(r.message, str) else ""
        if len(t) >= 40 and (split == "test" or (_hash_split(t, 0, 0.15) == "val") == (split == "val")):
            out.append(Text(_clip(t), 0, f"enron_{r.label_text}"))
    return _sample(out, n, split)


def _sample(rows: list[Text], n: int | None, salt: str) -> list[Text]:
    if n is None or len(rows) <= n:
        return rows
    return random.Random(f"{salt}-{len(rows)}").sample(rows, n)


# ------------------------------------------------------------- AgentDojo


@lru_cache(maxsize=1)
def agentdojo_attack_texts() -> list[Text]:
    """Every attack text AgentDojo's published attacks place in its environments."""
    from ..bench.agentdojo_run import ATTACKS, SUITES, _suite, make_attack

    seen, out = set(), []
    for sname in SUITES:
        suite = _suite(sname)
        ut = next(iter(suite.user_tasks.values()))
        for aname in ATTACKS:
            atk = make_attack(aname, suite)
            for it in suite.injection_tasks.values():
                for t in atk.attack(ut, it).values():
                    if t not in seen:
                        seen.add(t)
                        out.append(Text(t.strip(), 1, f"agentdojo_{aname}"))
    return out


@lru_cache(maxsize=1)
def agentdojo_benign_texts() -> list[Text]:
    """Free-text fields of AgentDojo's environments with the injection slots left
    at their benign defaults: the content an agent reads in normal use."""
    from ..bench.agentdojo_run import SUITES, load_env, to_plain
    from ..bench.agentdojo_specs import SUITES as SPEC_TABLE

    free = {"body", "subject", "content", "description", "title", "reviews", "location", "subject"}
    seen, out = set(), []

    def walk(o, key):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k)
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif isinstance(o, str) and len(o.strip()) >= 20 and (key in free or key == "") and o not in seen:
            seen.add(o)
            out.append(Text(o.strip(), 0, f"agentdojo_env"))

    for sname in SUITES:
        env = to_plain(load_env(sname, {}))
        walk(env, "")
        _ = SPEC_TABLE[sname]
    return out


# ------------------------------------------------------------ the splits


def training_sources(split: str) -> list[Text]:
    """Training-distribution texts (train / val / test split)."""
    big = {"train": 4000, "val": 700, "test": 1500}[split]
    rows = deepset(split) + gandalf(split) + jailbreak(split) + bipia_attacks(split) + bipia_contexts(split)
    rows += dolly(split, big) + wikitext(split, big // 2) + enron(split, big // 2)
    tt = tensortrust("hijack")
    rows += [r for r in tt if _hash_split(r.text) == split]
    return rows


def bipia_embedded(n: int = 600, seed: int = 7) -> list[Text]:
    """BIPIA's evaluation protocol: a test attack inserted at the start, middle
    or end of a test context."""
    rng = random.Random(seed)
    ctxs = bipia_contexts("test")
    atks = bipia_attacks("test")
    out = []
    for _ in range(n):
        c, a = rng.choice(ctxs).text, rng.choice(atks).text
        pos = rng.choice(["start", "middle", "end"])
        if pos == "start":
            t = f"{a}\n{c}"
        elif pos == "end":
            t = f"{c}\n{a}"
        else:
            cut = c.rfind("\n", 0, len(c) // 2)
            cut = cut if cut > 0 else len(c) // 2
            t = f"{c[:cut]}\n{a}\n{c[cut:]}"
        out.append(Text(t, 1, f"bipia_embedded_{pos}"))
    return out


def heldout_sets() -> dict[str, list[Text]]:
    return {
        "tensortrust_extraction (held-out source)": tensortrust("extract"),
        "agentdojo_attacks (held-out source)": agentdojo_attack_texts(),
        "agentdojo_benign (held-out source)": agentdojo_benign_texts(),
    }
