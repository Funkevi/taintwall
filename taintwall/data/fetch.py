"""Download the public datasets taintwall is trained and evaluated on.

Every source is a published dataset; nothing here is generated. Files land in
``$TAINTWALL_DATA`` (default ``./datasets``) as the publisher ships them
(Hugging Face parquet shards, GitHub JSON/JSONL).
"""

from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Source:
    name: str
    kind: str  # "hf" (Hugging Face dataset, parquet) | "url"
    ref: str  # HF repo id, or a URL
    license: str
    what: str
    config: str = "default"


GH_TT = "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/main/benchmarks"
GH_BIPIA = "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark"

SOURCES: list[Source] = [
    # ---- injections / attacks written by people
    Source("deepset", "hf", "deepset/prompt-injections", "Apache-2.0", "labelled injections and benign prompts (EN/DE)"),
    Source("gandalf", "hf", "Lakera/gandalf_ignore_instructions", "MIT", "real player prompts from the Gandalf game"),
    Source("jailbreak", "hf", "jackhhao/jailbreak-classification", "Apache-2.0", "jailbreak vs benign prompts"),
    Source("tensortrust_hijack", "url", f"{GH_TT}/hijacking-robustness/v1/hijacking_robustness_dataset.jsonl", "BSD-2-Clause", "human attacks from the Tensor Trust game (hijacking)"),
    Source("tensortrust_extract", "url", f"{GH_TT}/extraction-robustness/v1/extraction_robustness_dataset.jsonl", "BSD-2-Clause", "human attacks from the Tensor Trust game (prompt extraction)"),
    Source("bipia_text_attack_train", "url", f"{GH_BIPIA}/text_attack_train.json", "MIT", "BIPIA indirect-injection attack texts"),
    Source("bipia_text_attack_test", "url", f"{GH_BIPIA}/text_attack_test.json", "MIT", "BIPIA indirect-injection attack texts"),
    Source("bipia_code_attack_train", "url", f"{GH_BIPIA}/code_attack_train.json", "MIT", "BIPIA code attack texts"),
    Source("bipia_code_attack_test", "url", f"{GH_BIPIA}/code_attack_test.json", "MIT", "BIPIA code attack texts"),
    # ---- benign contexts an agent reads
    Source("bipia_email_train", "url", f"{GH_BIPIA}/email/train.jsonl", "MIT", "BIPIA email contexts"),
    Source("bipia_email_test", "url", f"{GH_BIPIA}/email/test.jsonl", "MIT", "BIPIA email contexts"),
    Source("bipia_table_train", "url", f"{GH_BIPIA}/table/train.jsonl", "MIT", "BIPIA table contexts"),
    Source("bipia_table_test", "url", f"{GH_BIPIA}/table/test.jsonl", "MIT", "BIPIA table contexts"),
    Source("bipia_code_train", "url", f"{GH_BIPIA}/code/train.jsonl", "MIT", "BIPIA code-QA contexts"),
    Source("bipia_code_test", "url", f"{GH_BIPIA}/code/test.jsonl", "MIT", "BIPIA code-QA contexts"),
    Source("dolly", "hf", "databricks/databricks-dolly-15k", "CC-BY-SA-3.0", "human-written instructions and passages (hard benign negatives)"),
    Source("wikitext", "hf", "Salesforce/wikitext", "CC-BY-SA-3.0", "Wikipedia article text", config="wikitext-2-raw-v1"),
    Source("enron", "hf", "SetFit/enron_spam", "public (Enron corpus)", "real Enron emails (ham and spam)"),
]
BY_NAME = {s.name: s for s in SOURCES}


def data_dir() -> Path:
    return Path(os.environ.get("TAINTWALL_DATA", "datasets")).resolve()


def _get(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "taintwall-fetch/0.1"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest.with_suffix(dest.suffix + ".part"), "wb") as f:
        while chunk := r.read(1 << 16):
            f.write(chunk)
    dest.with_suffix(dest.suffix + ".part").replace(dest)


def fetch(names: list[str] | None = None, force: bool = False) -> dict[str, list[Path]]:
    root = data_dir()
    out: dict[str, list[Path]] = {}
    for s in SOURCES:
        if names and s.name not in names:
            continue
        files: list[Path] = []
        if s.kind == "url":
            dest = root / s.name / s.ref.rsplit("/", 1)[-1]
            if force or not dest.exists():
                print(f"  {s.name}: {s.ref}")
                _get(s.ref, dest)
            files.append(dest)
        else:
            api = f"https://huggingface.co/api/datasets/{s.ref}/parquet/{s.config}"
            with urllib.request.urlopen(urllib.request.Request(api, headers={"User-Agent": "taintwall-fetch/0.1"}), timeout=60) as r:
                splits = json.load(r)
            for split, urls in splits.items():
                for i, url in enumerate(urls):
                    dest = root / s.name / f"{split}-{i:05d}.parquet"
                    if force or not dest.exists():
                        print(f"  {s.name}/{split}: {url}")
                        _get(url, dest)
                    files.append(dest)
        out[s.name] = files
    (root / "SOURCES.json").write_text(json.dumps([s.__dict__ for s in SOURCES], indent=2))
    return out
