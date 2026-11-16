#!/usr/bin/env python3
"""
XSS (Cross-Site Scripting) Detection Demo
=========================================

An EDUCATIONAL, DEFENSIVE command-line tool that demonstrates:

  1. Signature + heuristic detection of common XSS vectors (with decoding of
     layered / obfuscated input before matching).
  2. Why unescaped output is dangerous (vulnerable mode) and how context-aware
     output encoding neutralises it (secure mode, using ``html.escape``).
  3. A rich terminal dashboard: risk gauge, match table, side-by-side output.

Nothing here executes JavaScript. The "browser" is a simulation built on
``html.parser`` that reports which parts of the markup a real browser would
treat as active content.

Heuristics are NOT a substitute for output encoding. See README.md.

Usage:
    python main.py                       # interactive dashboard
    python main.py analyze '<payload>'   # analyse one string
    python main.py demo '<payload>' -c attribute
    python main.py scan payloads.txt
    python main.py samples
    python main.py signatures
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from itertools import islice

try:
    from rich import box
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.prompt import Prompt
    from rich.syntax import Syntax
    from rich.table import Table
    from rich.text import Text
except ImportError:  # pragma: no cover
    sys.stderr.write("Missing dependency 'rich'. Install with: pip install -r requirements.txt\n")
    sys.exit(2)

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# Limits (defensive: bound the work done on hostile / huge input)
# --------------------------------------------------------------------------- #
MAX_INPUT_CHARS = 20_000
MAX_DECODE_PASSES = 5
MAX_HITS_COUNTED = 25
SNIPPET_LEN = 70
MAX_SCAN_LINES = 10_000
MAX_FILE_BYTES = 5_000_000

# --------------------------------------------------------------------------- #
# Risk levels
# --------------------------------------------------------------------------- #
LEVELS = ["None", "Low", "Medium", "High", "Critical"]
LEVEL_RANK = {name.lower(): i for i, name in enumerate(LEVELS)}
LEVEL_STYLE = {
    "None": "green",
    "Low": "green",
    "Medium": "yellow",
    "High": "dark_orange",
    "Critical": "bold red",
}


def risk_level(score: int) -> str:
    """Map a 0-100 score to a level: 1-29 Low, 30-59 Medium, 60-84 High, 85+ Critical."""
    if score <= 0:
        return "None"
    if score < 30:
        return "Low"
    if score < 60:
        return "Medium"
    if score < 85:
        return "High"
    return "Critical"


# --------------------------------------------------------------------------- #
# Console helpers
# --------------------------------------------------------------------------- #
console = Console()


def set_console(no_color: bool = False) -> None:
    global console
    console = Console(no_color=no_color)


def configure_stdout() -> None:
    """Avoid UnicodeEncodeError on consoles with legacy encodings."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def visible(s: str, limit: int | None = None) -> str:
    """Make control / non-printable characters visible (\\x00, \\u200b ...)."""
    out: list[str] = []
    for ch in s:
        if ch.isprintable():
            out.append(ch)
        else:
            o = ord(ch)
            if o < 256:
                out.append(f"\\x{o:02x}")
            elif o <= 0xFFFF:
                out.append(f"\\u{o:04x}")
            else:
                out.append(f"\\U{o:08x}")
    result = "".join(out)
    if limit is not None and len(result) > limit:
        result = result[: max(limit - 1, 0)] + "…"
    return result


def coerce_text(value: object) -> tuple[str, bool]:
    """Turn arbitrary input into a safe str. Returns (text, was_truncated)."""
    if value is None:
        text = ""
    elif isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    elif isinstance(value, str):
        text = value
    else:
        try:
            text = str(value)
        except Exception:  # noqa: BLE001 - hostile __str__
            text = ""
    # Lone surrogates (from malformed input) would crash encoders later.
    text = text.encode("utf-8", "replace").decode("utf-8")
    truncated = len(text) > MAX_INPUT_CHARS
    if truncated:
        text = text[:MAX_INPUT_CHARS]
    return text, truncated


# --------------------------------------------------------------------------- #
# Normalisation: undo common encodings so signatures see what a browser sees
# --------------------------------------------------------------------------- #
def _safe_chr(cp: int) -> str:
    if cp < 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
        return "\ufffd"
    return chr(cp)


_PCT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")
_JS_ESC_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_CHARCODE_RE = re.compile(
    r"String\s*\.\s*fromCharCode\s*\(\s*"
    r"((?:0x[0-9a-f]+|\d+)(?:\s*,\s*(?:0x[0-9a-f]+|\d+)){0,200})\s*\)",
    re.IGNORECASE,
)
_CONCAT_RE = re.compile(r"""(["'`])\s*\+\s*\1""")


def _decode_url(s: str) -> str:
    s = _PCT_U_RE.sub(lambda m: _safe_chr(int(m.group(1), 16)), s)
    return urllib.parse.unquote(s, errors="replace")


def _decode_html_entities(s: str) -> str:
    return html.unescape(s)


def _decode_js_escapes(s: str) -> str:
    def repl(m: re.Match[str]) -> str:
        h = m.group(1) or m.group(2) or m.group(3)
        return _safe_chr(int(h, 16))

    return _JS_ESC_RE.sub(repl, s)


def _fold_charcode(s: str) -> str:
    def repl(m: re.Match[str]) -> str:
        chars: list[str] = []
        for part in re.split(r"\s*,\s*", m.group(1).strip()):
            try:
                cp = int(part, 16) if part.lower().startswith("0x") else int(part)
            except ValueError:
                return m.group(0)
            ch = _safe_chr(cp)
            if ch == "\ufffd":
                return m.group(0)
            chars.append(ch)
        return '"' + "".join(chars).replace('"', "") + '"'

    return _CHARCODE_RE.sub(repl, s)


def _fold_concat(s: str) -> str:
    for _ in range(10):
        new = _CONCAT_RE.sub("", s)
        if new == s:
            break
        s = new
    return s


def _strip_nul(s: str) -> str:
    return s.replace("\x00", "")


_DECODERS = [
    ("URL decoding", _decode_url),
    ("HTML entity decoding", _decode_html_entities),
    ("JS \\x/\\u escape decoding", _decode_js_escapes),
    ("String.fromCharCode folding", _fold_charcode),
    ("String concatenation folding", _fold_concat),
    ("NUL byte removal", _strip_nul),
]


def normalize(text: str) -> tuple[str, list[str]]:
    """Iteratively decode ``text`` (bounded). Returns (decoded, steps_applied)."""
    steps: list[str] = []
    current = text
    for _ in range(MAX_DECODE_PASSES):
        before = current
        for label, fn in _DECODERS:
            try:
                new = fn(current)
            except Exception:  # noqa: BLE001 - never let a decoder crash analysis
                continue
            if new != current:
                if label not in steps:
                    steps.append(label)
                current = new
        if current == before:
            break
    return current, steps


# --------------------------------------------------------------------------- #
# Signature database
# --------------------------------------------------------------------------- #
V_TAG = "Tag injection"
V_ATTR = "Attribute / event-handler injection"
V_URI = "Script URI scheme"
V_JS = "JavaScript payload"
V_DOM = "DOM source/sink"
V_CSS = "CSS-based script"
V_OBF = "Obfuscation / evasion"

CLS_RS = "Reflected / Stored"
CLS_DOM = "DOM-based"


@dataclass(frozen=True)
class Signature:
    sid: str
    name: str
    vector: str
    xss_class: str | None
    weight: int
    pattern: re.Pattern[str]
    description: str
    raw_only: bool = False  # obfuscation signatures inspect the *original* text only


def _sig(
    sid: str,
    name: str,
    vector: str,
    xss_class: str | None,
    weight: int,
    pattern: str,
    description: str,
    raw_only: bool = False,
) -> Signature:
    return Signature(sid, name, vector, xss_class, weight, re.compile(pattern, re.IGNORECASE), description, raw_only)


def _spaced(word: str) -> str:
    """Allow control chars / whitespace between letters (browsers ignore some)."""
    return r"[\x00-\x20]*".join(re.escape(c) for c in word)


KNOWN_EVENTS = (
    "load error abort click dblclick mouseover mouseout mousedown mouseup mousemove mouseenter "
    "mouseleave focus blur focusin focusout change input submit reset select keydown keyup keypress "
    "toggle animationstart animationend animationiteration transitionend pointerover pointerdown "
    "pointerenter pointerup pointermove wheel scroll resize drag dragstart dragend dragover drop copy "
    "cut paste contextmenu begin end start finish bounce readystatechange hashchange message pageshow "
    "popstate beforeunload unload loadstart loadeddata loadedmetadata canplay play playing ended "
    "invalid search show formdata afterprint beforeprint touchstart touchend touchmove"
).split()
_EVENT_ALT = "|".join(sorted(set(KNOWN_EVENTS), key=len, reverse=True))

SIGNATURES: list[Signature] = [
    # ---- Tag injection (Reflected / Stored) -------------------------------
    _sig("TAG_SCRIPT", "<script> tag", V_TAG, CLS_RS, 70,
         r"<\s*/?\s*script\b",
         "Script element: executes inline or remote code as soon as it is parsed."),
    _sig("TAG_EMBED", "Embedding tag (iframe/object/embed/frame/applet)", V_TAG, CLS_RS, 55,
         r"<\s*/?\s*(?:iframe|frameset|frame|object|embed|applet)\b",
         "Embeds attacker-controlled documents or plugins into the page."),
    _sig("TAG_SVG_MATH", "<svg> / <math> carrier", V_TAG, CLS_RS, 25,
         r"<\s*(?:svg|math)\b",
         "Foreign-content elements frequently used to smuggle event handlers past filters."),
    _sig("TAG_CARRIER", "Tag able to carry handlers/URIs", V_TAG, CLS_RS, 10,
         r"<\s*(?:img|body|input|video|audio|source|details|marquee|textarea|select|button|form|style|link|meta|base|a)\b",
         "Common, usually benign tag; becomes dangerous with a handler or script URI. Context dependent."),
    # ---- Script URI schemes ------------------------------------------------
    _sig("URI_JAVASCRIPT", "javascript: URI", V_URI, CLS_RS, 60,
         _spaced("javascript") + r"[\x00-\x20]*:",
         "Executes script when a link/frame/form is activated; tolerant of embedded whitespace/control chars."),
    _sig("URI_VBSCRIPT", "vbscript: URI", V_URI, CLS_RS, 55,
         _spaced("vbscript") + r"[\x00-\x20]*:",
         "Legacy Internet Explorer script scheme."),
    _sig("URI_DATA_HTML", "data: URI with active content", V_URI, CLS_RS, 45,
         r"data\s*:\s*(?:text/html|application/xhtml\+xml|image/svg\+xml)",
         "Inline document that can contain script."),
    # ---- Event handlers ----------------------------------------------------
    _sig("EVT_KNOWN", "Dangerous HTML event handler", V_ATTR, CLS_RS, 40,
         r"(?<![\w-])on(?:" + _EVENT_ALT + r")\s*=",
         "Inline handler (onerror, onload, onclick, onmouseover, ...) executes script on an event."),
    _sig("EVT_GENERIC", "Generic on*= attribute inside a tag", V_ATTR, CLS_RS, 10,
         r"<[a-z][^<>]{0,300}?[\s/\"'`]on[a-z]{3,20}\s*=",
         "Any on<event>= attribute inside a tag; catches handlers missing from the known list."),
    _sig("ATTR_BREAKOUT", "Attribute breakout", V_ATTR, CLS_RS, 30,
         r"[\"'`][\s/]*(?:on[a-z]{3,20}\s*=|autofocus\b|style\s*=|srcdoc\s*=|formaction\s*=)",
         "Closes an attribute value and starts a new (dangerous) attribute."),
    _sig("TAG_BREAKOUT", "Quote + tag-close breakout", V_ATTR, CLS_RS, 35,
         r"[\"'`]\s*/?>\s*<\s*[a-z/!]",
         "Closes the attribute and the tag, then opens a new tag (\"><script>...)."),
    _sig("JS_BREAKOUT", "JavaScript string-context breakout", V_JS, CLS_RS, 35,
         r"[\"'`]\s*[;)]\s*(?:alert|prompt|confirm|eval|document|window|fetch|location)\b",
         "Terminates a JS string literal and continues with attacker code."),
    # ---- JavaScript payload indicators ------------------------------------
    _sig("SINK_DIALOG", "Dialog function call (alert/prompt/confirm)", V_JS, None, 15,
         r"\b(?:alert|prompt|confirm)\s*[(`]|[\"'`](?:alert|prompt|confirm|eval)[\"'`]\s*\]\s*\(",
         "Classic proof-of-concept payload."),
    _sig("SINK_EXEC", "Dynamic code execution", V_JS, None, 25,
         r"\b(?:eval|execScript|setTimeout|setInterval|(?-i:Function))\s*\(",
         "Turns strings into executable code."),
    _sig("COOKIE_ACCESS", "document.cookie access", V_JS, None, 30,
         r"document\s*\.\s*cookie",
         "Typical goal of session-theft payloads."),
    _sig("EXFIL", "Network exfiltration primitive", V_JS, None, 20,
         r"\bfetch\s*\(|XMLHttpRequest|\bsendBeacon\s*\(|new\s+Image\s*\(",
         "Sends data to an attacker-controlled host."),
    _sig("EXT_RESOURCE", "External resource reference in tag", V_TAG, CLS_RS, 15,
         r"<[a-z][^<>]{0,200}?\bsrc\s*=\s*[\"']?\s*(?:https?:)?//",
         "Loads content from another origin."),
    # ---- DOM-based ---------------------------------------------------------
    _sig("DOM_SINK", "DOM sink / source usage", V_DOM, CLS_DOM, 40,
         r"document\s*\.\s*(?:write|writeln)\s*\(|\.\s*(?:innerHTML|outerHTML)\s*=|\binsertAdjacentHTML\s*\("
         r"|\b(?:document|window)\s*\.\s*location\b|\blocation\s*\.\s*(?:hash|href|search|replace|assign)\b"
         r"|\bwindow\s*\.\s*name\b|\bpostMessage\s*\(",
         "Client-side code that writes attacker-influenced data into the DOM or navigates."),
    _sig("TEMPLATE_INJ", "Client-side template injection", V_DOM, CLS_DOM, 30,
         r"\{\{[^{}]{0,120}?(?:constructor|__proto__|\$eval|\$on)|\$\{[^{}]{0,120}?(?:alert|constructor)",
         "Template-expression payload (AngularJS-style / template literals)."),
    # ---- CSS ---------------------------------------------------------------
    _sig("CSS_SCRIPT", "CSS script vector", V_CSS, CLS_RS, 35,
         r"expression\s*\(|-moz-binding|\bbehavior\s*:\s*url|url\s*\(\s*[\"']?\s*(?:javascript|vbscript)",
         "Legacy CSS features that execute script."),
    # ---- Obfuscation / evasion (raw text only) -----------------------------
    _sig("OBF_HEX", "Hex escapes (\\xNN)", V_OBF, None, 20,
         r"(?:\\x[0-9a-f]{2}){2,}",
         "Sequence of \\x escapes hiding keywords from naive filters.", raw_only=True),
    _sig("OBF_UNICODE", "Unicode escapes (\\uNNNN)", V_OBF, None, 20,
         r"(?:\\u[0-9a-f]{4}|\\u\{[0-9a-f]{1,6}\}){2,}",
         "Sequence of \\u escapes hiding keywords from naive filters.", raw_only=True),
    _sig("OBF_ENTITY", "HTML entity encoding", V_OBF, None, 20,
         r"(?:&#(?:x[0-9a-f]{1,6}|[0-9]{1,7});?){2,}|&(?:colon|tab|newline|lpar|rpar);",
         "Numeric/named entities used to hide tags or schemes (e.g. &#106;avascript&colon;).", raw_only=True),
    _sig("OBF_PERCENT", "Percent-encoded markup (%3C / %3E)", V_OBF, None, 15,
         r"%(?:25){0,2}(?:3c|3e)|%u00(?:3c|3e)",
         "URL-encoded angle brackets, possibly double-encoded.", raw_only=True),
    _sig("OBF_CHARCODE", "Runtime string construction", V_OBF, None, 25,
         r"String\s*\.\s*fromCharCode|\.\s*charCodeAt\s*\(|\batob\s*\(|\bunescape\s*\(|\bdecodeURI(?:Component)?\s*\(",
         "Builds code from numbers/encoded strings at runtime.", raw_only=True),
    _sig("OBF_CONCAT", "String concatenation splitting keywords", V_OBF, None, 15,
         r"[\"'`]\s*\+\s*[\"'`]",
         "'al'+'ert' style splitting to dodge keyword filters.", raw_only=True),
    _sig("OBF_BRACKET", "Bracket-notation global access", V_OBF, None, 25,
         r"\b(?:window|self|top|parent|globalThis|this)\s*\[\s*[\"'`]",
         "window['al'+'ert'](1) style indirect calls.", raw_only=True),
    _sig("OBF_NESTED_TAG", "Nested / split tag", V_OBF, None, 25,
         r"<[a-z]{1,12}\s*<\s*/?\s*[a-z]",
         "<scr<script>ipt> defeats filters that strip a tag only once."),
    _sig("OBF_CONTROL", "Control / NUL characters", V_OBF, None, 15,
         r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]",
         "Parser-differential evasion (e.g. <scr\\x00ipt>).", raw_only=True),
    _sig("OBF_MIXED_CASE", "Mixed-case tag name", V_OBF, None, 15,
         r"<\s*(?=(?-i:\w*[a-z]))(?=(?-i:\w*[A-Z]))(?:script|iframe|object|embed|svg|img|body)\b",
         "<ScRiPt> defeats case-sensitive filters.", raw_only=True),
]

OBFUSCATION_IDS = {s.sid for s in SIGNATURES if s.vector == V_OBF}
EXEC_VECTOR_IDS = {"TAG_SCRIPT", "TAG_EMBED", "URI_JAVASCRIPT", "URI_VBSCRIPT", "URI_DATA_HTML", "EVT_KNOWN", "CSS_SCRIPT"}
JS_PAYLOAD_IDS = {"SINK_DIALOG", "SINK_EXEC", "COOKIE_ACCESS", "EXFIL", "DOM_SINK"}

ENC_LAYERED_WEIGHT = 20


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
@dataclass
class Match:
    sid: str
    name: str
    vector: str
    xss_class: str | None
    weight: int
    hits: int
    view: str  # "raw", "decoded" or "both"
    evidence: str
    position: int
    description: str


@dataclass
class Analysis:
    original: str
    truncated: bool
    decoded: str
    decode_steps: list[str]
    matches: list[Match] = field(default_factory=list)
    base_score: int = 0
    bonuses: list[tuple[str, int]] = field(default_factory=list)
    score: int = 0
    risk: str = "None"
    classes: list[str] = field(default_factory=list)
    obfuscated: bool = False
    notes: list[str] = field(default_factory=list)

    def calculation(self) -> str:
        parts = [str(m.weight) for m in self.matches]
        parts += [f"{pts}" for _, pts in self.bonuses]
        if not parts:
            return "0"
        raw_total = self.base_score + sum(p for _, p in self.bonuses)
        expr = " + ".join(parts)
        capped = "" if raw_total <= 100 else f" → capped at 100"
        return f"{expr} = {raw_total}{capped}"

    def to_dict(self) -> dict:
        return {
            "input": visible(self.original, 500),
            "input_truncated": self.truncated,
            "risk": self.risk,
            "score": self.score,
            "xss_classes": self.classes,
            "obfuscated": self.obfuscated,
            "decode_steps": self.decode_steps,
            "score_calculation": self.calculation(),
            "bonuses": [{"reason": r, "points": p} for r, p in self.bonuses],
            "notes": self.notes,
            "matches": [
                {
                    "id": m.sid,
                    "name": m.name,
                    "vector": m.vector,
                    "class": m.xss_class,
                    "weight": m.weight,
                    "hits": m.hits,
                    "view": m.view,
                    "position": m.position,
                    "evidence": m.evidence,
                }
                for m in self.matches
            ],
        }


def _find(pattern: re.Pattern[str], text: str) -> list[tuple[int, str]]:
    return [(m.start(), m.group(0)) for m in islice(pattern.finditer(text), MAX_HITS_COUNTED)]


def analyze(value: object) -> Analysis:
    """Run the full detection pipeline on any input value. Never raises on bad input."""
    text, truncated = coerce_text(value)
    decoded, steps = normalize(text)
    result = Analysis(original=text, truncated=truncated, decoded=decoded, decode_steps=steps)
    if truncated:
        result.notes.append(f"Input truncated to {MAX_INPUT_CHARS:,} characters before analysis.")

    for sig in SIGNATURES:
        raw_hits = _find(sig.pattern, text)
        dec_hits = [] if (sig.raw_only or decoded == text) else _find(sig.pattern, decoded)
        if not raw_hits and not dec_hits:
            continue
        if raw_hits:
            view = "both" if dec_hits else "raw"
            pos, snippet = raw_hits[0]
            hits = len(raw_hits)
        else:
            view = "decoded"
            pos, snippet = dec_hits[0]
            hits = len(dec_hits)
        result.matches.append(
            Match(sig.sid, sig.name, sig.vector, sig.xss_class, sig.weight, hits, view,
                  visible(snippet, SNIPPET_LEN), pos, sig.description)
        )

    # Dangerous content that only appears after decoding = layered encoding.
    decoded_only = [m for m in result.matches if m.view == "decoded" and m.sid not in OBFUSCATION_IDS]
    if decoded_only:
        result.matches.append(
            Match("ENC_LAYERED", "Payload revealed only after decoding", V_OBF, None, ENC_LAYERED_WEIGHT, 1,
                  "decoded", "via " + ", ".join(steps), 0,
                  "Harmless-looking input that becomes dangerous if any layer downstream decodes it.")
        )
        result.notes.append(
            "Some matches exist only after decoding. If this input is already safely escaped for its "
            "context, it is inert; it is dangerous if anything later decodes it again (double-decoding)."
        )

    if not result.matches:
        return result

    result.base_score = sum(m.weight for m in result.matches)
    ids = {m.sid for m in result.matches}

    repeat = sum(min(m.hits - 1, 3) * 2 for m in result.matches if m.hits > 1)
    if repeat:
        result.bonuses.append(("Repeated occurrences (+2 each, max +6 per signature, max +10 total)", min(repeat, 10)))
    has_exec = bool(ids & EXEC_VECTOR_IDS)
    if has_exec and ids & JS_PAYLOAD_IDS:
        result.bonuses.append(("Execution vector combined with a JavaScript payload", 10))
    if has_exec and (ids & OBFUSCATION_IDS or "ENC_LAYERED" in ids):
        result.bonuses.append(("Obfuscated execution vector", 10))
    categories = {m.vector for m in result.matches}
    if len(categories) >= 3:
        result.bonuses.append((f"{len(categories)} distinct attack categories", 5))

    result.score = min(100, result.base_score + sum(p for _, p in result.bonuses))
    result.risk = risk_level(result.score)
    result.obfuscated = bool(ids & OBFUSCATION_IDS)

    classes: list[str] = []
    for m in result.matches:
        if m.xss_class and m.xss_class not in classes:
            classes.append(m.xss_class)
    if not classes:
        classes.append("Unclassified (suspicious content without an injection vector)")
    result.classes = classes
    return result


# --------------------------------------------------------------------------- #
# Vulnerable vs. secure rendering demo
# --------------------------------------------------------------------------- #
CONTEXTS = {
    "body": '<div class="comment">{input}</div>',
    "attribute": '<input type="text" name="q" value="{input}">',
    "href": '<a href="{input}">View profile</a>',
}

CSP_EXAMPLE = (
    "Content-Security-Policy: default-src 'self'; script-src 'self'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)

_SAFE_SCHEMES = {"http", "https", "mailto"}


def vulnerable_render(user_input: str, context: str = "body") -> str:
    """INTENTIONALLY UNSAFE: raw string insertion. Never do this in real code."""
    return CONTEXTS[context].replace("{input}", user_input)


def safe_url(url: str) -> str:
    """Allow-list URL schemes. html.escape alone does NOT stop javascript: URLs."""
    cleaned = re.sub(r"[\x00-\x20]", "", html.unescape(urllib.parse.unquote(url)))
    match = re.match(r"^([a-z][a-z0-9+.\-]*):", cleaned, re.IGNORECASE)
    if match and match.group(1).lower() not in _SAFE_SCHEMES:
        return "#"
    return url.strip()


def secure_render(user_input: str, context: str = "body") -> str:
    """Context-aware output encoding using html.escape (quote=True)."""
    value = safe_url(user_input) if context == "href" else user_input
    return CONTEXTS[context].replace("{input}", html.escape(value, quote=True))


class ActiveContentFinder(HTMLParser):
    """Simulated browser: lists what would be treated as executable content."""

    EXEC_TAGS = {"iframe", "frame", "frameset", "object", "embed", "applet"}
    URI_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "data", "poster", "background"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.findings: list[str] = []
        self._script_idx: int | None = None
        self._script_code = ""
        self._seen: set[str] = set()

    def _add(self, msg: str) -> None:
        if msg not in self._seen:
            self._seen.add(msg)
            self.findings.append(msg)

    def finalize(self) -> None:
        if self._script_idx is not None:
            code = visible(self._script_code.strip(), 50)
            self.findings[self._script_idx] += f" {code}" if code else " (empty)"
            self._script_idx = None
            self._script_code = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script":
            if attr_map.get("src"):
                self._add(f'<script src="{visible(attr_map["src"], 40)}"> loads and runs a remote script')
            else:
                self.findings.append("<script> runs inline code:")
                self._script_idx = len(self.findings) - 1
                self._script_code = ""
        elif tag in self.EXEC_TAGS:
            self._add(f"<{tag}> embeds attacker-controlled content")
        for name, value in attr_map.items():
            if name.startswith("on") and len(name) > 2:
                self._add(f"{name}= on <{tag}> runs: {visible(value, 40) or '(empty)'}")
            elif name in self.URI_ATTRS:
                cleaned = re.sub(r"[\x00-\x20]", "", value).lower()
                if cleaned.startswith(("javascript:", "vbscript:", "data:text/html")):
                    self._add(f'{name}="{visible(value, 40)}" on <{tag}> runs script when used')

    def handle_data(self, data: str) -> None:
        if self._script_idx is not None:
            self._script_code += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.finalize()


def simulate_browser(markup: str) -> list[str]:
    finder = ActiveContentFinder()
    try:
        finder.feed(markup)
        finder.close()
    except Exception as exc:  # noqa: BLE001
        finder.findings.append(f"(parser error: {type(exc).__name__})")
    finder.finalize()
    return finder.findings


# --------------------------------------------------------------------------- #
# Rich rendering
# --------------------------------------------------------------------------- #
def banner() -> None:
    console.print(
        Panel(
            Text.assemble(
                ("XSS Detection Demo", "bold cyan"),
                ("  v" + __version__ + "\n", "dim"),
                ("Educational defense tool: detect payloads, understand output encoding.", "white"),
            ),
            border_style="cyan",
            box=box.DOUBLE,
        )
    )


def _gauge_color(position: int) -> str:
    if position < 30:
        return "green"
    if position < 60:
        return "yellow"
    if position < 85:
        return "dark_orange"
    return "red"


def gauge(score: int, risk: str, width: int = 30) -> Text:
    filled = round(score / 100 * width)
    bar = Text()
    for i in range(width):
        if i < filled:
            bar.append("█", style=_gauge_color(int((i + 1) / width * 100)))
        else:
            bar.append("░", style="grey37")
    bar.append(f"  {score}/100  ", style="bold")
    bar.append(risk.upper(), style=LEVEL_STYLE[risk])
    return bar


def render_analysis(a: Analysis, title: str = "Analysis") -> None:
    console.print(Panel(Text(visible(a.original, 600) or "(empty input)"), title="Input", border_style="blue"))

    summary = Table.grid(padding=(0, 2))
    summary.add_column(style="bold")
    summary.add_column()
    summary.add_row("Risk", gauge(a.score, a.risk))
    summary.add_row("Classification", Text("; ".join(a.classes) if a.classes else "None detected"))
    summary.add_row("Obfuscation", Text("Yes" if a.obfuscated else "No", style="red" if a.obfuscated else "green"))
    summary.add_row("Decoding applied", Text(", ".join(a.decode_steps) if a.decode_steps else "none"))
    console.print(Panel(summary, title=title, border_style=LEVEL_STYLE[a.risk].replace("bold ", "")))

    if not a.matches:
        console.print(
            "[green]✓ No XSS signatures matched.[/green] [dim]This is not proof of safety: "
            "always apply context-aware output encoding.[/dim]"
        )
        return

    table = Table(title="Matched signatures", box=box.ROUNDED, header_style="bold cyan", show_lines=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("Signature")
    table.add_column("Vector")
    table.add_column("Weight", justify="right")
    table.add_column("Hits", justify="right")
    table.add_column("View")
    table.add_column("Evidence", overflow="fold", max_width=44)
    for i, m in enumerate(a.matches, 1):
        table.add_row(str(i), Text(m.name), Text(m.vector), str(m.weight), str(m.hits), m.view, Text(m.evidence))
    console.print(table)

    calc = Text()
    calc.append("Score calculation: ", style="bold")
    calc.append(a.calculation())
    console.print(calc)
    for reason, pts in a.bonuses:
        console.print(Text(f"  +{pts}  {reason}", style="dim"))
    console.print(Text("Thresholds: 1-29 Low, 30-59 Medium, 60-84 High, 85-100 Critical", style="dim"))
    for note in a.notes:
        console.print(Text(f"Note: {note}", style="yellow"))


def _findings_text(findings: list[str]) -> Text:
    t = Text()
    if not findings:
        t.append("✓ 0 active execution points\n", style="bold green")
        t.append("The payload is rendered as inert text.", style="green")
        return t
    t.append(f"⚠ {len(findings)} active execution point(s) in the browser\n", style="bold red")
    for f in findings:
        t.append(f" • {f}\n")
    return t


def render_demo(payload: str, context: str) -> None:
    text, _ = coerce_text(payload)
    a = analyze(text)
    console.print(Panel(Text(visible(text, 300) or "(empty input)"), title=f"Untrusted input · context: {context}", border_style="blue"))
    console.print(Text.assemble(("Detection verdict: ", "bold"), gauge(a.score, a.risk)))

    vuln = vulnerable_render(text, context)
    safe = secure_render(text, context)
    vuln_findings = simulate_browser(vuln)
    safe_findings = simulate_browser(safe)

    def syntax(markup: str) -> Syntax:
        return Syntax(visible_markup(markup), "html", theme="ansi_dark", word_wrap=True, background_color="default")

    left = Panel(
        Group(Text("Generated markup:", style="bold"), syntax(vuln), Text(""), _findings_text(vuln_findings)),
        title="✗ VULNERABLE · raw string insertion",
        border_style="red",
    )
    right = Panel(
        Group(Text("Generated markup:", style="bold"), syntax(safe), Text(""), _findings_text(safe_findings)),
        title="✓ SECURE · html.escape(quote=True)" + (" + scheme allow-list" if context == "href" else ""),
        border_style="green",
    )
    grid = Table.grid(expand=True, padding=(0, 1))
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_row(left, right)
    console.print(grid)

    lesson = Text()
    lesson.append("html.escape maps: ", style="bold")
    lesson.append("&→&amp;  <→&lt;  >→&gt;  \"→&quot;  '→&#x27;\n")
    if context == "href":
        lesson.append("Note: ", style="bold yellow")
        lesson.append("escaping does not stop javascript: URLs; the secure path also allow-lists URL schemes (http, https, mailto, relative).\n")
    lesson.append("Defense in depth (CSP): ", style="bold")
    lesson.append(CSP_EXAMPLE + "\n", style="cyan")
    lesson.append(
        "With a policy like this (no 'unsafe-inline'), browsers block inline <script>, inline on*= handlers and "
        "javascript: URLs even if an injection slips through. CSP complements output encoding; it does not replace it."
    )
    console.print(Panel(lesson, title="Why it works", border_style="cyan"))


def visible_markup(markup: str) -> str:
    """Keep newlines/tabs for display, escape other control chars."""
    return "".join(ch if ch in "\n\t" else visible(ch) for ch in markup)


SAMPLES: list[tuple[str, str]] = [
    ("Benign text", "Hello, world! I <3 cats & dogs."),
    ("Harmless tag", "<b>bold</b> and <i>italic</i>"),
    ("Script tag", "<script>alert(1)</script>"),
    ("Image onerror", "<img src=x onerror=alert(document.cookie)>"),
    ("SVG onload", "<svg/onload=alert(1)>"),
    ("javascript: link", '<a href="javascript:alert(1)">click</a>'),
    ("iframe + JS URI", '<iframe src="javascript:alert(1)"></iframe>'),
    ("Attribute breakout", '" autofocus onfocus="alert(1)'),
    ("Tag breakout", '"><script>alert(1)</script>'),
    ("Percent-encoded", "%3Cscript%3Ealert(1)%3C/script%3E"),
    ("Double percent-encoded", "%253Cscript%253Ealert(1)%253C/script%253E"),
    ("Numeric entities", "&#60;script&#62;alert(1)&#60;/script&#62;"),
    ("Named-entity scheme", "javascript&colon;alert(1)"),
    ("Unicode escapes", "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"),
    ("Nested tag", "<scr<script>ipt>alert(1)</scr</script>ipt>"),
    ("Mixed case + concat", "<ScRiPt>window['al'+'ert'](1)</ScRiPt>"),
    ("fromCharCode + eval", '<img src=x onerror="eval(String.fromCharCode(97,108,101,114,116,40,49,41))">'),
    ("DOM sink", "document.getElementById('o').innerHTML = location.hash.slice(1)"),
    ("Template injection", "{{constructor.constructor('alert(1)')()}}"),
    ("data: URI", "data:text/html,<script>alert(1)</script>"),
]


def render_samples() -> None:
    table = Table(title="Built-in sample payloads (standard textbook test strings)", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("#", justify="right", style="dim")
    table.add_column("Sample")
    table.add_column("Payload", overflow="fold", max_width=48)
    table.add_column("Score", justify="right")
    table.add_column("Risk")
    table.add_column("Matches", justify="right")
    for i, (label, payload) in enumerate(SAMPLES, 1):
        a = analyze(payload)
        table.add_row(str(i), label, Text(visible(payload, 120)), str(a.score), Text(a.risk, style=LEVEL_STYLE[a.risk]), str(len(a.matches)))
    console.print(table)


def render_signatures() -> None:
    table = Table(title=f"Detection signatures ({len(SIGNATURES)})", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("ID", style="dim")
    table.add_column("Name")
    table.add_column("Vector")
    table.add_column("Class")
    table.add_column("Wt", justify="right")
    table.add_column("Scope")
    table.add_column("Description", overflow="fold", max_width=48)
    for s in SIGNATURES:
        table.add_row(s.sid, s.name, s.vector, s.xss_class or "-", str(s.weight),
                      "raw only" if s.raw_only else "raw + decoded", s.description)
    console.print(table)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def _fail_code(analyses: list[Analysis], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = LEVEL_RANK[fail_on]
    return 1 if any(LEVEL_RANK[a.risk.lower()] >= threshold for a in analyses) else 0


def _read_payload_arg(value: str | None) -> str | None:
    if value is None:
        return None
    if value == "-":
        data = sys.stdin.read(MAX_INPUT_CHARS + 1)
        return data[:-1] if data.endswith("\n") else data
    return value


def cmd_analyze(args: argparse.Namespace) -> int:
    payload = _read_payload_arg(args.payload)
    if payload is None:
        console.print("[red]analyze: a payload argument is required (use '-' to read stdin).[/red]")
        return 2
    a = analyze(payload)
    if args.json:
        sys.stdout.write(json.dumps(a.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        banner()
        render_analysis(a)
    return _fail_code([a], args.fail_on)


def cmd_demo(args: argparse.Namespace) -> int:
    payload = _read_payload_arg(args.payload) or ""
    banner()
    render_demo(payload, args.context)
    return 0


def _read_lines(path: str) -> list[str]:
    with open(path, "rb") as fh:
        data = fh.read(MAX_FILE_BYTES)
    lines = data.decode("utf-8", "replace").splitlines()
    return [ln for ln in lines if ln.strip()][:MAX_SCAN_LINES]


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        lines = _read_lines(args.file)
    except OSError as exc:
        console.print(f"[red]Cannot read {args.file}: {exc.strerror or exc}[/red]")
        return 2
    results = [analyze(ln) for ln in lines]
    if args.json:
        sys.stdout.write(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False) + "\n")
        return _fail_code(results, args.fail_on)

    banner()
    table = Table(title=f"Scan of {args.file} ({len(results)} line(s))", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("Line", justify="right", style="dim")
    table.add_column("Input", overflow="fold", max_width=50)
    table.add_column("Score", justify="right")
    table.add_column("Risk")
    table.add_column("Top signature")
    counts = {lvl: 0 for lvl in LEVELS}
    for i, r in enumerate(results, 1):
        counts[r.risk] += 1
        top = max(r.matches, key=lambda m: m.weight).name if r.matches else "-"
        table.add_row(str(i), Text(visible(r.original, 120)), str(r.score), Text(r.risk, style=LEVEL_STYLE[r.risk]), Text(top))
    console.print(table)
    summary = Text("Summary: ", style="bold")
    for lvl in LEVELS:
        summary.append(f"{lvl} {counts[lvl]}  ", style=LEVEL_STYLE[lvl])
    console.print(summary)
    return _fail_code(results, args.fail_on)


def cmd_interactive(_: argparse.Namespace) -> int:
    banner()
    menu = (
        "[bold]1[/bold] Analyze a payload\n"
        "[bold]2[/bold] Vulnerable vs. secure rendering demo\n"
        "[bold]3[/bold] Run built-in sample payloads\n"
        "[bold]4[/bold] Scan a file (one payload per line)\n"
        "[bold]5[/bold] List detection signatures\n"
        "[bold]q[/bold] Quit"
    )
    while True:
        console.print(Panel(menu, title="Menu", border_style="cyan"))
        try:
            choice = Prompt.ask("Choose", choices=["1", "2", "3", "4", "5", "q"], default="1")
            if choice == "q":
                console.print("Stay safe: encode on output.")
                return 0
            if choice == "1":
                render_analysis(analyze(Prompt.ask("Payload", default="<img src=x onerror=alert(1)>", show_default=True)))
            elif choice == "2":
                payload = Prompt.ask("Payload", default="<script>alert(1)</script>", show_default=True)
                context = Prompt.ask("Context", choices=list(CONTEXTS), default="body")
                render_demo(payload, context)
            elif choice == "3":
                render_samples()
            elif choice == "4":
                path = Prompt.ask("File path")
                cmd_scan(argparse.Namespace(file=path, json=False, fail_on=None))
            elif choice == "5":
                render_signatures()
        except (EOFError, KeyboardInterrupt):
            console.print("\nBye.")
            return 0
        console.print()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
EPILOG = """\
examples:
  python main.py analyze '<img src=x onerror=alert(1)>'
  python main.py analyze '%3Cscript%3Ealert(1)%3C/script%3E' --json
  echo '<svg/onload=alert(1)>' | python main.py analyze - --fail-on high
  python main.py demo '" autofocus onfocus="alert(1)' --context attribute
  python main.py scan payloads.txt --fail-on medium
  python main.py samples
Payloads that start with '-' must follow '--':  python main.py analyze -- '--><script>'
"""


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="disable colored output")
    p = argparse.ArgumentParser(
        prog="xss-demo",
        parents=[common],
        description="XSS detection demo: educational payload analysis and output-encoding demonstration.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("analyze", parents=[common], help="analyze one input string")
    a.add_argument("payload", nargs="?", help="string to analyze, or '-' to read stdin")
    a.add_argument("--json", action="store_true", help="machine-readable JSON output")
    a.add_argument("--fail-on", choices=[l.lower() for l in LEVELS[1:]], help="exit 1 if risk >= level")
    a.set_defaults(func=cmd_analyze)

    d = sub.add_parser("demo", parents=[common], help="vulnerable vs. secure rendering side by side")
    d.add_argument("payload", help="untrusted input, or '-' to read stdin")
    d.add_argument("-c", "--context", choices=list(CONTEXTS), default="body", help="HTML output context")
    d.set_defaults(func=cmd_demo)

    s = sub.add_parser("scan", parents=[common], help="analyze a file, one payload per line")
    s.add_argument("file")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=[l.lower() for l in LEVELS[1:]])
    s.set_defaults(func=cmd_scan)

    sub.add_parser("samples", parents=[common], help="run built-in sample payloads").set_defaults(func=lambda _: (banner(), render_samples(), 0)[2])
    sub.add_parser("signatures", parents=[common], help="list detection signatures").set_defaults(func=lambda _: (banner(), render_signatures(), 0)[2])
    sub.add_parser("interactive", parents=[common], help="interactive menu (default in a terminal)").set_defaults(func=cmd_interactive)
    return p


def main(argv: list[str] | None = None) -> int:
    configure_stdout()
    parser = build_parser()
    args = parser.parse_args(argv)
    set_console(no_color=getattr(args, "no_color", False))
    func = getattr(args, "func", None)
    if func is None:
        if sys.stdin.isatty():
            func = cmd_interactive
        else:
            parser.print_help()
            return 0
    try:
        return int(func(args))
    except KeyboardInterrupt:
        console.print("\nInterrupted.")
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
