# XSS (Cross-Site Scripting) Detection Demo

An **educational, defensive** command-line tool that shows how to *detect* common XSS payloads and, more importantly, how **context-aware output encoding** neutralises them.

- **Detection engine**: 30 regex signatures + heuristics, run on the raw input *and* on a decoded copy (URL / HTML-entity / `\x` `\u` escapes / `String.fromCharCode` / string concatenation).
- **Vulnerable vs. secure demo**: the same untrusted input rendered with raw string insertion and with `html.escape`, side by side, plus a *simulated* browser that lists which parts of the markup would be active.
- **Analysis mode**: matched signatures, 0-100 risk score (None / Low / Medium / High / Critical), classification, and the exact score arithmetic.
- **Rich terminal UI**: colour risk gauge, tables, side-by-side panels.

> Nothing in this project executes JavaScript or sends network requests. The "browser" is `html.parser` plus rules. Use it only for learning, testing your own defenses, and training.

## Install & run

Requires Python 3.10+.

```bash
python -m venv .venv && source .venv/bin/activate   # optional
pip install -r requirements.txt
python main.py            # interactive menu (when run in a terminal)
```

## CLI usage

```bash
# Analyze one string
python main.py analyze '<img src=x onerror=alert(1)>'

# JSON output (for scripts / CI) and a failing exit code at or above a level
python main.py analyze '%3Cscript%3Ealert(1)%3C/script%3E' --json
echo '<svg/onload=alert(1)>' | python main.py analyze - --fail-on high   # exit 1

# Vulnerable vs. secure, per output context: body | attribute | href
python main.py demo '<script>alert(1)</script>'
python main.py demo '" autofocus onfocus="alert(1)' --context attribute
python main.py demo 'java&#9;script:alert(1)' --context href

# Batch scan: one payload per line (blank lines skipped)
python main.py scan payloads.txt --fail-on medium

# Built-in textbook samples and the signature catalogue
python main.py samples
python main.py signatures
```

Notes:
- `--no-color` works before or after the subcommand.
- Payloads starting with `-` must follow `--`, with options placed before it: `python main.py analyze --no-color -- '--><script>'`.
- Exit codes: `0` ok, `1` risk met `--fail-on`, `2` usage/file error, `130` interrupted.

## How XSS works

XSS happens when an application includes **untrusted data in a page without encoding it for the context it lands in**, so the browser parses data as markup or code. The injected script runs with the page's origin and privileges (reading the DOM, acting as the user, and, unless protected by `HttpOnly`, reading cookies). OWASP's cheat sheet lists account impersonation, observing user behaviour, loading external content and stealing sensitive data among the consequences.

| Type | Where the payload lives | Where the bug is | Typical fix |
|------|-------------------------|------------------|-------------|
| **Reflected** | In the current request (query string, form field, header) and echoed straight back in the response | Server-side template/output | Context-aware output encoding on the server |
| **Stored** (persistent) | Saved by the app (comment, profile, message) and served to later visitors | Server-side template/output | Same, applied wherever stored data is rendered |
| **DOM-based** | Never needs to reach the server: client-side JS reads a *source* (`location.hash`, `document.referrer`, `window.name`, `postMessage`) and writes it to a dangerous *sink* (`innerHTML`, `document.write`, `eval`, `location`) | Client-side JavaScript | Use safe sinks (`textContent`), avoid `eval`/`innerHTML`, sanitise if HTML is required |

OWASP states that reflected and stored XSS are addressed by validation and encoding on the server, while DOM-based XSS has its own subset of rules (see the DOM-based XSS Prevention Cheat Sheet).

**Important limitation:** a payload string alone cannot tell you whether it will be reflected or stored; that depends on how the application handles it. The tool therefore labels *injection vectors* as **"Reflected / Stored"** (server-side output injection) or **"DOM-based"** (client-side source/sink indicators).

## Detection logic

Pipeline in `analyze()`:

1. **Coerce & bound**: `None`, bytes, numbers, lone surrogates and oversized input (> 20,000 chars) are handled without exceptions.
2. **Normalise** (up to 5 passes) to see what a browser would see: `%XX` / `%uXXXX` URL decoding, HTML entities (`html.unescape`, including named ones like `&colon;`), `\xNN` / `\uNNNN` / `\u{...}` escapes, `String.fromCharCode(...)` folding, `'al'+'ert'` concatenation folding, NUL removal.
3. **Match** every signature on the raw text and, unless flagged *raw only*, on the decoded text.
4. **Score** and **classify**.

Signature families (run `python main.py signatures` for the full table):

| Family | Examples |
|--------|----------|
| Tag injection | `<script>`, `<iframe>/<object>/<embed>/<frame>/<applet>`, `<svg>/<math>` carriers, handler-capable tags |
| Script URIs | `javascript:` and `vbscript:` (tolerant of tabs/control chars between letters), `data:text/html` |
| Event handlers | Known `on*=` handlers (onload, onerror, onmouseover, onclick, ...), generic `on*=` inside a tag |
| Breakouts | Attribute breakout (`" onfocus=`), `">< tag`, JS string breakout (`';alert(`) |
| JS payload indicators | `alert/prompt/confirm`, `eval`/`setTimeout`, `document.cookie`, `fetch`/`XMLHttpRequest`, DOM sinks, template injection |
| CSS | `expression(`, `-moz-binding`, `url(javascript:` |
| Obfuscation (raw text) | Hex/Unicode escapes, entity/percent encoding, `fromCharCode`, string splitting, bracket access `window['al'+'ert']`, nested tags `<scr<script>ipt>`, control chars, mixed-case tags, and "revealed only after decoding" |

### Scoring (transparent by design)

Each matched signature contributes its **weight once**. Bonuses are then added and the total is capped at 100. The tool prints the exact arithmetic, for example `10 + 40 + 10 + 15 + 10 + 5 = 90`.

| Bonus | Points |
|-------|--------|
| Repeated occurrences of a signature | +2 per extra hit (max +6 per signature, max +10 total) |
| Execution vector (script tag, JS URI, known handler, embed, data URI, CSS script) **plus** a JS payload indicator | +10 |
| Execution vector plus obfuscation / layered encoding | +10 |
| 3 or more distinct attack categories | +5 |

| Score | Level |
|-------|-------|
| 0 | None |
| 1-29 | Low |
| 30-59 | Medium |
| 60-84 | High |
| 85-100 | Critical |

The weights and thresholds are this project's own design choices for demonstration; they are not an industry standard.

### Known limitations

- Pattern matching is a **detection aid, not a defense**. Attackers can craft payloads no signature list anticipates, so false negatives are inevitable.
- False positives happen (for example the plain sentence "JavaScript: the good parts" matches the `javascript:` signature).
- Input that is already correctly escaped for its context (e.g. `&lt;script&gt;`) is inert; it is flagged because it would become dangerous if decoded again downstream.
- The simulated browser is a simplified model (`html.parser`), not a real rendering engine.

## Defense: output encoding

Detection tells you something looks bad; **encoding makes the question irrelevant**. Encode on output, for the exact context:

| Context | Example template | Defense |
|---------|------------------|---------|
| HTML body | `<div>{input}</div>` | HTML-entity encode: `html.escape(s, quote=True)` |
| HTML attribute | `<input value="{input}">` | Same encoding **and always quote attributes** |
| URL attribute | `<a href="{input}">` | Validate scheme with an allow-list (http, https, mailto, relative) **then** attribute-encode; escaping alone does not stop `javascript:` |
| JavaScript / CSS | `<script>var x = {input}</script>` | Don't place untrusted data there; if unavoidable, use context-specific encoders (e.g. JSON serialisation) |
| Rich HTML required | user-authored markup | Sanitise with a maintained library (OWASP recommends DOMPurify) |

`html.escape(s, quote=True)` converts `&` `<` `>` `"` `'` to `&amp;` `&lt;` `&gt;` `&quot;` `&#x27;`.

In `main.py`:
- `vulnerable_render()` - intentionally unsafe raw insertion (never copy this).
- `secure_render()` - `html.escape(quote=True)`, plus `safe_url()` for the `href` context.
- `simulate_browser()` - reports active content (inline scripts, `on*` handlers, script-scheme URIs, embeds) in each output.

### Defense in depth: Content Security Policy

A restrictive CSP limits what injected markup can do. The demo prints this example:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
```

Without `'unsafe-inline'`, browsers refuse inline `<script>` blocks and inline event-handler attributes. MDN's guidance recommends strict, nonce- or hash-based `script-src` policies over host allow-lists for XSS mitigation. CSP is a second layer; it does **not** replace output encoding.

Other layers: `HttpOnly` / `Secure` / `SameSite` cookies, avoiding `innerHTML` / `document.write` / `eval` (prefer `textContent`), framework auto-escaping (and care with their escape hatches such as `dangerouslySetInnerHTML`), and treating JSON responses with `Content-Type: application/json`.

## Project layout

```
xss-detection-demo/
├── main.py            # engine, demo renderer, CLI
├── requirements.txt   # rich
└── README.md
```

Extend detection by adding a `_sig(...)` entry to `SIGNATURES` in `main.py` (id, name, vector, class, weight, regex, description). Keep regexes bounded (avoid nested unbounded quantifiers) to prevent catastrophic backtracking.

## References

- OWASP Cross Site Scripting Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- OWASP DOM based XSS Prevention Cheat Sheet: https://github.com/OWASP/CheatSheetSeries/blob/d2dd9d1b1c091d3b13870d27d449be6d3079634f/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.md
- MDN, Content Security Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP
- Python `html` module (`html.escape`, `html.unescape`): https://docs.python.org/3/library/html.html

## License / use

Provided for education and defensive security work. You are responsible for using it lawfully and only against systems you own or are authorized to test.
