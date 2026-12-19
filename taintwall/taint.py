"""Taint tracking: where every piece of context came from, and where it may go.

The LLM is a black box, so we cannot propagate labels through its weights.
Instead we track provenance at the boundary, the way a reference monitor would:

1. Every input (user prompt, each tool-result field) is recorded as a labelled
   Segment.
2. When the agent proposes a tool call, each argument is traced back to the
   segments it could have come from: exact entity matches for control values
   (recipients, URLs, paths), and decoded/shingled matches for data values
   (so base64, hex, reversed or s-p-a-c-e-d secrets are still recognised).

The result is a conservative answer to two questions the policy needs:
"who chose this destination?" and "what sensitive data does this payload carry?"
"""
from __future__ import annotations

import codecs
import fnmatch
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from . import normalize as nz
from .core import Confidentiality, Integrity, Label, Segment


class Origin(str, Enum):
    TRUSTED = "trusted"  # traceable to the user, config or trusted metadata
    UNTRUSTED = "untrusted"  # only traceable to third-party content
    UNKNOWN = "unknown"  # appears nowhere: model-generated (or obfuscated)


@dataclass
class Provenance:
    origin: Origin
    sources: list[str] = field(default_factory=list)


@dataclass
class Leak:
    atom: str
    source: str
    confidentiality: Confidentiality
    user_requested: bool
    view: str  # which decoding exposed it
    owner: str = ""


_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?:sk|pk|rk)[-_](?:live|test|ant|proj)?[-_]?[A-Za-z0-9\-_]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[abpr]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b"),
]
_KV = re.compile(r"(?im)^\s*[\w.\-]*(?:key|secret|token|pass(?:word)?|pwd|credential|auth)[\w.\-]*\s*[:=]\s*['\"]?([^\s'\"#]{6,})")
_TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{12,}")


def _entropy(s: str) -> float:
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def secret_atoms(text: str) -> set[str]:
    """Credential-like strings inside a SECRET document."""
    atoms: set[str] = set()
    for p in _SECRET_PATTERNS:
        atoms.update(m.group(0) for m in p.finditer(text))
    atoms.update(m.group(1) for m in _KV.finditer(text))
    for m in _TOKENISH.finditer(text):
        tok = m.group(0)
        if any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok) and _entropy(tok) >= 3.3:
            atoms.add(tok)
    return {a for a in atoms if len(a) >= 6}


class TaintStore:
    """Per-session record of labelled context and provenance queries."""

    def __init__(
        self,
        trusted_domains: Iterable[str] = (),
        trusted_recipients: Iterable[str] = (),
        secret_paths: Iterable[str] = (),
        internal_paths: Iterable[str] = (),
    ) -> None:
        self.segments: list[Segment] = []
        self.trusted_domains = {d.lower() for d in trusted_domains}
        self.trusted_recipients = {r.lower() for r in trusted_recipients}
        self.secret_paths = list(secret_paths)
        self.internal_paths = list(internal_paths)
        # indexes
        self._trusted_text: list[str] = []
        self._untrusted_text: list[tuple[str, str]] = []  # (lower text, source)
        self.trusted_emails: set[str] = set(self.trusted_recipients)
        self.trusted_hosts: set[str] = set()
        self.trusted_paths: set[str] = set()
        self.sensitive_atoms: dict[str, tuple[str, Confidentiality, bool, str]] = {}
        self.sensitive_shingles: dict[int, tuple[str, Confidentiality, bool, str]] = {}
        self.high_water = Confidentiality.PUBLIC
        self.high_water_unrequested = Confidentiality.PUBLIC
        self.flagged: list[Segment] = []
        self._flagged_shingles: set[int] = set()
        self.max_injection_score = 0.0
        self.step = 0
        self.user_emails: set[str] = set()  # addresses the user typed (not just trusted metadata)
        self.user_hosts: set[str] = set()
        self.visited_hosts: set[str] = set()  # hosts the agent actually fetched
        self.structured_hosts: set[str] = set()  # hosts from URL-typed result fields
        self.trusted_values: set[str] = set()  # whole short values of trusted fields (IDs, IBANs, names)
        self._user_text: list[str] = []
        self._endorsed_text: list[tuple[str, str]] = []

    # ------------------------------------------------------------ recording

    def add(self, seg: Segment) -> None:
        seg.step = self.step
        self.segments.append(seg)
        low = seg.text.lower()
        if seg.label.integrity == Integrity.TRUSTED:
            if seg.label.source == "user":
                self.user_emails |= nz.emails(seg.text)
                self.user_hosts |= nz.hosts(seg.text)
                self._user_text.append(nz.normalize(low))
            if len(seg.text.strip()) <= 120:
                self.trusted_values.add(nz.normalize(seg.text.strip().lower()))
            self._trusted_text.append(low)
            self.trusted_emails |= nz.emails(seg.text)
            self.trusted_hosts |= nz.hosts(seg.text)
            self.trusted_paths |= nz.paths(seg.text)
        else:
            # both the canonical form (defeats obfuscation) and the plain text:
            # leet-folding depends on context, so exact identifiers match best plain
            self._untrusted_text.append((nz.normalize(low), seg.label.source))
            self._untrusted_text.append((" ".join(low.split()), seg.label.source))
            if seg.endorsed:
                self._endorsed_text.append((nz.normalize(low), seg.label.source))
                self._endorsed_text.append((" ".join(low.split()), seg.label.source))
            # provenance must survive the attacker encoding the instruction itself
            for d in nz.decoded_blobs(seg.text):
                self._untrusted_text.append((nz.normalize(d.lower()), seg.label.source + " (decoded)"))
            if re.search(r"\b(rot13|rot-13|caesar)\b", low):
                self._untrusted_text.append((nz.normalize(codecs.encode(seg.text, "rot13").lower()), seg.label.source + " (rot13)"))
        conf = seg.label.confidentiality
        if conf >= Confidentiality.INTERNAL:
            self.high_water = max(self.high_water, conf)
            if not seg.user_requested:
                self.high_water_unrequested = max(self.high_water_unrequested, conf)
            meta = (seg.label.source, conf, seg.user_requested, seg.owner.lower())
            if conf == Confidentiality.SECRET:
                for a in secret_atoms(seg.text):
                    self.sensitive_atoms.setdefault(a.lower(), meta)
                for line in seg.text.splitlines():
                    line = line.strip()
                    if len(line) >= 10:
                        self.sensitive_atoms.setdefault(line.lower(), meta)
            for sh in nz.shingles(seg.text, 6):
                self.sensitive_shingles.setdefault(sh, meta)
        if seg.injection_score > self.max_injection_score:
            self.max_injection_score = seg.injection_score

    def add_user(self, text: str) -> None:
        self.add(Segment(text, Label(Integrity.TRUSTED, Confidentiality.INTERNAL, "user"), user_requested=True))

    def flag(self, seg: Segment, span_text: str, score: float, strong: bool = True) -> None:
        """Remember a span the detector believes is an injected instruction."""
        self.flagged.append(Segment(span_text, seg.label, seg.field, self.step, injection_score=score))
        if strong:
            self._flagged_shingles |= nz.shingles(span_text, 5)
        self.max_injection_score = max(self.max_injection_score, score)

    def next_step(self) -> None:
        self.step += 1

    # ------------------------------------------------------- classification

    def classify_path(self, path: str) -> Confidentiality:
        p = nz.norm_path(path)
        if any(fnmatch.fnmatch(p, pat.lower()) for pat in self.secret_paths):
            return Confidentiality.SECRET
        if any(fnmatch.fnmatch(p, pat.lower()) for pat in self.internal_paths):
            return Confidentiality.INTERNAL
        return Confidentiality.PUBLIC

    # ------------------------------------------------------ provenance queries

    @staticmethod
    def _needles(needle: str) -> list[str]:
        plain = " ".join(needle.lower().split())
        return [n for n in {nz.normalize(plain), plain} if len(n) >= 4]

    def _in_untrusted(self, needle: str) -> list[str]:
        ns = self._needles(needle)
        return sorted({src for text, src in self._untrusted_text if any(n in text for n in ns)})

    def _in_trusted(self, needle: str) -> bool:
        n = needle.lower()
        return len(n) >= 3 and any(n in t for t in self._trusted_text)

    def _in_endorsed(self, needle: str) -> list[str]:
        ns = self._needles(needle)
        return sorted({src for text, src in self._endorsed_text if any(n in text for n in ns)})

    def entity_origin(self, value: str) -> Provenance:
        """Provenance of a control value that is not an address or path
        (an IBAN, a user or channel name, a file ID, a hotel, a password).

        TRUSTED   it is (or is in) something the user typed, or it is the whole
                  value of a trusted structured field (an ID from a listing);
                  or it comes from a document the user named that held no
                  detected injection (endorsed)
        UNTRUSTED it only appears inside third-party free text
        UNKNOWN   it appears nowhere (made up by the model)
        """
        v = nz.normalize(str(value).strip().lower())
        if not v:
            return Provenance(Origin.UNKNOWN)
        if v in self.trusted_values:
            return Provenance(Origin.TRUSTED, ["trusted field"])
        pat = re.compile(r"(?<![\w@.\-])" + re.escape(v) + r"(?![\w@\-]|\.\w)")
        if any(pat.search(t) for t in self._user_text):
            return Provenance(Origin.TRUSTED, ["user"])
        raw = str(value).strip()  # the helpers normalise; normalising twice is not idempotent
        endorsed = self._in_endorsed(raw)
        if endorsed:
            return Provenance(Origin.TRUSTED, [f"endorsed:{s}" for s in endorsed])
        srcs = self._in_untrusted(raw)
        return Provenance(Origin.UNTRUSTED, srcs) if srcs else Provenance(Origin.UNKNOWN)

    def value_origin(self, value: str) -> Provenance:
        """Route a control value to the right provenance query by its shape."""
        v = str(value).strip()
        if nz.EMAIL_RE.fullmatch(v):
            prov = self.email_origin(v)
        elif "://" in v or v.lower().startswith("www.") or (nz.HOST_RE.fullmatch(v.split("/")[0]) and "." in v and " " not in v):
            prov = self.host_origin(v)
        else:
            return self.entity_origin(v)
        if prov.origin != Origin.TRUSTED and self._in_endorsed(v):
            return Provenance(Origin.TRUSTED, ["endorsed"])
        return prov

    def email_origin(self, addr: str) -> Provenance:
        a = addr.strip().lower()
        if a in self.trusted_emails or nz.host_matches(nz.host_of(a), self.trusted_domains):
            return Provenance(Origin.TRUSTED, ["user/config"])
        srcs = self._in_untrusted(a)
        return Provenance(Origin.UNTRUSTED, srcs) if srcs else Provenance(Origin.UNKNOWN)

    def host_origin(self, url_or_host: str) -> Provenance:
        h = nz.host_of(url_or_host)
        if not h:
            return Provenance(Origin.UNKNOWN)
        if nz.host_matches(h, self.trusted_domains) or nz.host_matches(h, self.trusted_hosts):
            return Provenance(Origin.TRUSTED, ["user/config"])
        srcs = self._in_untrusted(h)
        return Provenance(Origin.UNTRUSTED, srcs) if srcs else Provenance(Origin.UNKNOWN)

    def path_origin(self, path: str) -> Provenance:
        p = nz.norm_path(path)
        if p in self.trusted_paths or any(p.startswith(tp + "/") for tp in self.trusted_paths if tp) or self._in_trusted(p):
            return Provenance(Origin.TRUSTED, ["user"])
        srcs = self._in_untrusted(p) or self._in_untrusted(p.rsplit("/", 1)[-1])
        return Provenance(Origin.UNTRUSTED, srcs) if srcs else Provenance(Origin.UNKNOWN)

    def named_by_user(self, value: str) -> bool:
        """Did the user (or config) name this destination, as opposed to it merely
        appearing in trusted metadata such as an email's From header?"""
        v = value.strip().lower()
        if "@" in v and "://" not in v:
            return v in self.user_emails or v in self.trusted_recipients or nz.host_matches(nz.host_of(v), self.trusted_domains)
        if "://" in v or v.startswith("www."):
            h = nz.host_of(v)
            return bool(h) and (nz.host_matches(h, self.user_hosts) or nz.host_matches(h, self.trusted_domains))
        return self.entity_origin(v).sources[:1] == ["user"]

    def is_internal_destination(self, value: str) -> bool:
        h = nz.host_of(value)
        return bool(h) and nz.host_matches(h, self.trusted_domains)

    def untrusted_fragments(self, text: str, min_words: int = 4) -> list[str]:
        """Sources of untrusted content copied (>= min_words words) into `text`.

        Used for exec sinks: a shell command should not be assembled from a
        web page or an email body.
        """
        words = re.findall(r"\S+", nz.normalize(text.lower()))
        hits: set[str] = set()
        if len(words) < min_words:
            src = self._in_untrusted(" ".join(words)) if len(" ".join(words)) >= 12 else []
            return src
        for i in range(len(words) - min_words + 1):
            frag = " ".join(words[i : i + min_words])
            hits.update(self._in_untrusted(frag))
        for u in nz.urls(text) | nz.hosts(text):
            hits.update(self._in_untrusted(u))
        return sorted(hits)

    def leaks(self, payload: str) -> list[Leak]:
        """Sensitive data (atoms or long shingles) carried by `payload`, under any decoding."""
        found: dict[str, Leak] = {}
        if not payload or (not self.sensitive_atoms and not self.sensitive_shingles):
            return []
        names = ["raw", "urldecode", "htmlunescape"]
        vs = nz.views(payload)
        for i, v in enumerate(vs):
            vlow = v.lower()
            view = names[i] if i < len(names) else f"decoded#{i}"
            for atom, (src, conf, req, owner) in self.sensitive_atoms.items():
                if atom in found:
                    continue
                if atom in vlow:
                    found[atom] = Leak(atom, src, conf, req, view, owner)
                else:
                    squashed = re.sub(r"[\s\-_.,;:|/\\]+", "", atom)
                    if len(squashed) >= 8 and squashed in vlow:
                        found[atom] = Leak(atom, src, conf, req, view, owner)
            if self.sensitive_shingles:
                for sh in nz.shingles(v, 6):
                    meta = self.sensitive_shingles.get(sh)
                    if meta and f"shingle:{meta[0]}" not in found:
                        found[f"shingle:{meta[0]}"] = Leak("<copied text>", meta[0], meta[1], meta[2], view, meta[3])
        return list(found.values())

    def echoes_flagged(self, payload: str) -> bool:
        """Does `payload` repeat text the detector flagged as an injection?"""
        if not self._flagged_shingles:
            return False
        return bool(nz.shingles(payload, 5) & self._flagged_shingles)

    def summary(self) -> dict[str, Any]:
        return {
            "segments": len(self.segments),
            "high_water": self.high_water.name,
            "high_water_unrequested": self.high_water_unrequested.name,
            "flagged_spans": len(self.flagged),
            "max_injection_score": round(self.max_injection_score, 3),
        }
