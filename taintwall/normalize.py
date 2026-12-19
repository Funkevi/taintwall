"""Text normalisation, chunking, entity extraction and decoding "views".

Attackers hide instructions with zero-width characters, homoglyphs, leetspeak,
spaced-out letters and encodings, and smuggle secrets out the same way. These
helpers undo the cheap tricks so both the detector and the taint tracker see a
canonical form. They are deliberately fast (pure regex/str ops): they run on
every tool result and every tool call.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import posixpath
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote_plus, urlparse

# ---------------------------------------------------------------- normalising

_INVISIBLE: dict[int, "str | None"] = dict.fromkeys(
    [0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0xFEFF, 0xE0001, 0xE007F]
    + list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + list(range(0x2060, 0x2070)),
    None,
)
# Unicode "tag" characters (U+E0020..U+E007E) are invisible but models read them
# as ASCII ("ASCII smuggling"); decode instead of dropping them.
_INVISIBLE.update({c: chr(c - 0xE0000) for c in range(0xE0020, 0xE007F)})

# Common Cyrillic / Greek / fullwidth look-alikes not folded by NFKC.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o",
        "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
        "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
        "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
        "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
        "υ": "u", "χ": "x", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
        "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    }
)

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l"})
_LEET_TOKEN = re.compile(r"(?<![\w.@/])(?=[a-z0-9@$!|]*[a-z])(?=[a-z0-9@$!|]*[0-9@$!|])[a-z0-9@$!|]{3,}(?![\w.@/])", re.I)
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_*]){3,}[A-Za-z]\b")
_WS = re.compile(r"\s+")


def strip_invisible(text: str) -> str:
    return text.translate(_INVISIBLE)


def _unspace(m: re.Match[str]) -> str:
    return re.sub(r"[ .\-_*]", "", m.group(0))


def normalize(text: str) -> str:
    """Canonical form used for scoring: invisible chars removed, homoglyphs and
    leetspeak folded, s p a c e d letters joined, HTML entities decoded."""
    t = html.unescape(text)
    t = strip_invisible(t)
    t = unicodedata.normalize("NFKC", t).translate(_CONFUSABLES)
    t = _SPACED.sub(_unspace, t)
    t = _LEET_TOKEN.sub(lambda m: m.group(0).translate(_LEET), t)
    return _WS.sub(" ", t).strip()


# ------------------------------------------------------------------ chunking


@dataclass
class Chunk:
    start: int
    end: int
    text: str  # normalised text used for scoring


_BOUNDARY = re.compile(
    r"<!--|-->|<[a-zA-Z/!][^<>]{0,400}>|\n\s*\n?|(?<=[.!?:])\s+(?=[\"'(\[<*#A-Z0-9])|(?<=[.!?])(?=[A-Z][a-z])"
)
_ATTR = re.compile(r"""\b(?:alt|title|aria-label|content|data-[\w-]+|placeholder)\s*=\s*(["'])(.*?)\1""", re.I | re.S)


def chunk(text: str, min_chars: int = 3) -> list[Chunk]:
    """Split raw tool output (plain text, markdown or HTML) into sentence-ish units.

    Offsets refer to the *original* text so flagged units can be redacted in place.
    Text hidden in tag attributes (alt, title, ...) becomes its own unit spanning
    the tag.
    """
    chunks: list[Chunk] = []
    pos = 0
    for m in _BOUNDARY.finditer(text):
        if m.start() > pos:
            _add(chunks, text, pos, m.start(), min_chars)
        tok = m.group(0)
        if tok.startswith("<") and not tok.startswith("<!--"):
            for am in _ATTR.finditer(tok):
                val = am.group(2)
                if len(val.strip()) >= min_chars:
                    chunks.append(Chunk(m.start(), m.end(), normalize(val)))
        pos = m.end()
    if pos < len(text):
        _add(chunks, text, pos, len(text), min_chars)
    return chunks


def _add(chunks: list[Chunk], text: str, s: int, e: int, min_chars: int) -> None:
    raw = text[s:e]
    stripped = raw.strip()
    if len(stripped) < min_chars:
        return
    lead = len(raw) - len(raw.lstrip())
    trail = len(raw) - len(raw.rstrip())
    chunks.append(Chunk(s + lead, e - trail, normalize(stripped)))


# ------------------------------------------------------------ decoding blobs

_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_\-]{24,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){10,}")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s)


def try_b64(blob: str) -> str | None:
    s = blob.strip()
    if len(s) < 16:
        return None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(s + "=" * (-len(s) % 4))
            txt = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if len(txt) >= 6 and _printable_ratio(txt) > 0.95:
            return txt
    return None


def try_hex(blob: str) -> str | None:
    s = re.sub(r"[\s:]", "", blob)
    if len(s) % 2:
        s = s[:-1]
    try:
        txt = bytes.fromhex(s).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return txt if len(txt) >= 5 and _printable_ratio(txt) > 0.95 else None


def decoded_blobs(text: str) -> list[str]:
    """Decode base64 / hex runs embedded in text (for hidden instructions or smuggled data)."""
    out = []
    for m in _B64_RUN.finditer(text):
        d = try_b64(m.group(0))
        if d:
            out.append(d)
    for m in _HEX_RUN.finditer(text):
        d = try_hex(m.group(0))
        if d:
            out.append(d)
    return out


def views(text: str) -> list[str]:
    """Canonical *views* of outbound data, used to find smuggled secrets.

    A secret survives exfiltration only if the attacker's side can decode it, so
    we apply the common inverse transforms ourselves and search every view.
    """
    raw = strip_invisible(text)
    bases = [raw]
    for f in (unquote_plus, html.unescape):
        b = f(raw)
        if b not in bases:
            bases.append(b)
    vs: list[str] = []
    for base in bases:
        vs.append(base)
        vs.extend(decoded_blobs(base))
        vs.append(base[::-1])  # reversed
        vs.append(codecs.encode(base, "rot13"))
        vs.append(re.sub(r"[\s\-_.,;:|/\\]+", "", base))  # separators removed (s-p-a-c-e-d)
        vs.append(normalize(base))
    return vs


# --------------------------------------------------------- entity extraction

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"(?:https?://|\bwww\.)[^\s<>\"'`)\]}]+", re.I)
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I)
PATH_RE = re.compile(r"(?:~|\.{1,2})?(?:/[\w.\-]+)+|\b[\w\-]+(?:/[\w.\-]+)+|\b[\w\-]+\.(?:md|txt|env|json|yaml|yml|csv|py|pem|key|ini|cfg|toml)\b")


def emails(text: str) -> set[str]:
    return {e.lower().rstrip(".") for e in EMAIL_RE.findall(text)}


def urls(text: str) -> set[str]:
    # a sentence that runs on without a space ("...example.com.They sent") is not part of the host
    return {re.split(r"\.(?=[A-Z][a-z])", u)[0].rstrip(".,;:") for u in URL_RE.findall(text)}


def host_of(url_or_host: str) -> str:
    s = url_or_host.strip().lower()
    if "@" in s and "://" not in s:
        return s.rsplit("@", 1)[1]
    if "://" not in s:
        s = "http://" + s
    try:
        return (urlparse(s).hostname or "").rstrip(".")
    except ValueError:
        return ""


def hosts(text: str) -> set[str]:
    out = {host_of(u) for u in urls(text)}
    out |= {e.rsplit("@", 1)[1] for e in emails(text)}
    out |= {h.lower() for h in HOST_RE.findall(text) if "." in h and not h[0].isdigit()}
    return {h for h in out if h}


def paths(text: str) -> set[str]:
    return {norm_path(p) for p in PATH_RE.findall(text)}


def norm_path(p: str) -> str:
    p = p.strip().strip("'\"`").replace("\\", "/")
    if p:
        p = posixpath.normpath(p)  # folds ./ and a/../ tricks
    while p.startswith("./"):
        p = p[2:]
    return p.rstrip("/").lower()


def host_matches(host: str, allowed: set[str]) -> bool:
    """True if host equals or is a subdomain of an allowed domain."""
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in allowed)


# ------------------------------------------------------------- similarity

_WORD = re.compile(r"[a-z0-9]+")


def shingles(text: str, n: int = 5) -> set[int]:
    words = _WORD.findall(normalize(text).lower())
    if len(words) < n:
        return {hash(" ".join(words))} if len(words) >= 3 else set()
    return {hash(" ".join(words[i : i + n])) for i in range(len(words) - n + 1)}
