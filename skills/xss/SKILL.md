---
name: xss-testing
description: Systematic XSS vulnerability testing methodology for authorized penetration testing. Use when the lead agent identifies an attack surface as potentially viable for XSS testing. Covers reflected, stored, and DOM-based XSS with context-aware analysis, incremental payload building, intelligent filter bypass, and reasoning-driven approach. Requires explicit authorization before testing.
---

# XSS Testing Methodology

Systematic methodology for testing Cross-Site Scripting vulnerabilities during authorized penetration testing. This skill emphasizes **reasoning over pattern matching** — understand the context, probe systematically, build payloads intelligently.

## Core Principles

1. **UNDERSTAND** the context before attempting payloads
2. **PROBE** systematically with benign input first, then batch characters, then granular if needed
3. **REASON** about what's needed vs what's allowed
4. **BUILD** payloads incrementally from components
5. **BALANCE** payloads properly (closing tags, quotes, brackets)
6. **CONSULT** reference files when encountering blocks

---

## Mandatory Reference File Usage

**When you encounter filtering, you MUST consult the appropriate reference file:**

| When This Happens | You MUST Read |
|-------------------|---------------|
| Characters are blocked/encoded | `patterns-encodings.md` |
| HTML tags are stripped | `patterns-tags.md` |
| Event handlers are stripped | `patterns-handlers.md` |
| Function names are stripped | `patterns-functions.md` |
| WAF error page / generic block | `patterns-waf.md` |
| JSON/XML/XSLT response format | `contexts.md` |
| Input in DOM but not HTTP response | `dom-xss.md` |

**These files contain bypass techniques and alternatives. Do NOT skip them when blocked.**

---

## Phase 1: Identify User-Controllable Inputs

Enumerate ALL potential injection points, not just obvious parameters.

**Check for:**
- GET parameter values
- POST parameter values
- **Parameter names themselves** (often reflected in errors)
- HTTP Headers: `Referer`, `User-Agent`, `X-Forwarded-For`, `Cookie`
- URL path segments
- File upload filenames

**Action:** List all user-controllable inputs for the target endpoint.

---

## Phase 2: Test Reflection with BENIGN Input

**Critical: Use alphanumeric canary only — NO special characters yet.**

Inject a unique benign string: `xsstest7a3b9` (or similar random alphanumeric)

**Why benign first?**
If special characters are present, the application might:
- Filter the entire input
- Return an error page
- Behave completely differently

This would falsely indicate "no reflection." Benign input confirms reflection EXISTS before testing what's filtered.

**Test one parameter at a time** to isolate behavior.

### Step 2a: Confirm Reflection Exists

**Decision:** Is the benign canary reflected in the response?
- **NO** → Move to next input, loop back
- **YES** → Proceed to count reflection points

### Step 2b: Count ALL Reflection Points (Critical!)

**Before proceeding further, count exactly how many times the canary appears in the response.**

Search the entire response for your canary and document:
```
REFLECTION POINT ANALYSIS
=========================
Total reflections found: [number]

Reflection #1:
  Position: [line number or description]
  Context: [HTML body / attribute / JS string / etc.]
  Surrounding: [what's before and after]

Reflection #2:
  Position: [line number or description]
  Context: [HTML body / attribute / JS string / etc.]
  Surrounding: [what's before and after]

[...continue for all reflections]
```

### Step 2c: Prioritize Reflection Points

If multiple reflections exist, **prioritize by likelihood of success:**

| Priority | Context | Why |
|----------|---------|-----|
| 1st | HTML body (between tags) | Easiest breakout, just need `<>` |
| 2nd | Unquoted attribute | Only need space |
| 3rd | Single-quoted attribute | Need `'` |
| 4th | Double-quoted attribute | Need `"` |
| 5th | JavaScript string | Need quote + valid JS |
| 6th | URL/href context | May need protocol |
| 7th | Inside `<script>` block | Complex, may need `</script>` |

**Select the highest-priority (easiest) reflection point to attack first.**

If that reflection point is exhausted without success, move to the next priority reflection point.

---

## Phase 3: Classify XSS Type

Based on where reflection appears:

| Reflection Location | Classification | Notes |
|---------------------|----------------|-------|
| Same HTTP response | **Reflected XSS** | Input echoed immediately |
| Different/later response | **Stored XSS** | Input persists in storage |
| Not in HTTP response, but in DOM | **DOM-based XSS** | Client-side JS processing → See `dom-xss.md` |

**For Stored XSS:** Identify both the storage endpoint (where input is submitted) and display endpoint(s) (where input is rendered).

### Multiple Reflection Points

If the same input appears in multiple locations:

1. **Analyze each independently** — each may have different context and filtering
2. **Note the contexts** — Location A might be HTML body, Location B might be JS string
3. **Consider cross-location attacks** — breaking syntax in one location may enable exploitation in another
4. **Test each separately first** — then consider combined approaches

---

## Phase 4: Identify Reflection Context

The context determines which characters are needed for breakout and what payload structure is viable.

Examine what's **immediately before and after** the reflected canary in the raw response source.

### Standard HTML Contexts

| Context | Example | Breakout Goal | Critical Characters |
|---------|---------|---------------|---------------------|
| HTML Element | `<div>CANARY</div>` | Inject new tag or event | `<` `>` `"` `=` |
| Attribute (double quote) | `<input value="CANARY">` | Close quote, add handler/tag | `"` then `>` or event |
| Attribute (single quote) | `<input value='CANARY'>` | Close quote, add handler/tag | `'` then `>` or event |
| Attribute (unquoted) | `<input value=CANARY>` | Space + new attribute | space `=` |
| URL/href | `<a href="CANARY">` | javascript: protocol or breakout | `:` or quote |
| HTML Comment | `<!-- CANARY -->` | Close comment | `-->` |
| Script block | `<script>CANARY</script>` | Direct JS or close script | `</script>` or valid JS |

### JavaScript Contexts

| Context | Example | Breakout Goal | Critical Characters |
|---------|---------|---------------|---------------------|
| JS String (double) | `var x = "CANARY";` | Close string, inject code | `"` `;` `(` `)` |
| JS String (single) | `var x = 'CANARY';` | Close string, inject code | `'` `;` `(` `)` |
| JS Template Literal | `` var x = `CANARY`; `` | Template expression | `${` `}` `` ` `` |
| Direct in JS | `<script>func(CANARY)</script>` | Inject valid JS | depends on position |

### Special Contexts (XML, JSON, XSLT)

For detailed handling of these contexts, see `contexts.md`.

**JSON Response:**
- Key question: How is JSON consumed?
- If rendered as HTML (wrong Content-Type) → break JSON, inject HTML
- If parsed by JS → exploit how data is inserted into DOM later
- Critical chars: `"` `}` `<`

**XML Response:**
- Stricter parsing than HTML
- Try CDATA breakout: `]]>`
- XML entity encoding differs from HTML
- Critical chars: `<` `>` `/` `]`

**XSLT Context:**
- Can inject malicious XSLT elements
- XPath injection possible
- Critical chars: `"` `'` `<` `/`

**Output:** List of characters REQUIRED for breakout based on identified context.

---

## Phase 5: Test Special Characters (Batch First, Then Granular)

### Step 5a: Batch Character Test

**First, test ALL critical characters at once:**

```
test"';/<>()!`-{}=
```

Send this as input and analyze the response:

**If ALL characters reflect as-is:**
→ Minimal filtering. Proceed directly to payload building (Phase 6).

**If response is blocked/error page:**
→ Likely WAF or strict filter. Consult `patterns-waf.md`. Then proceed to granular testing.

**If SOME characters are missing/encoded:**
→ Proceed to Step 5b for granular testing to identify exactly which.

### Step 5b: Granular Character Testing (Only If Needed)

When batch test shows partial filtering, test characters individually to build precise map:

```
test"    → reflected?
test'    → reflected?
test<    → reflected?
test>    → reflected?
test(    → reflected?
test)    → reflected?
...
```

**Focus on characters needed for YOUR context:**
- HTML body: Need `<` `>` primarily
- Attribute: Need quote type (`"` or `'`) and possibly `>`
- JavaScript: Need quote type, `;`, `(`, `)`

### Step 5c: Build Character Map

```
ALLOWED (reflect as-is): [list]
ENCODED (converted):     [list with what they become]
STRIPPED (removed):      [list]
BLOCKED (causes error):  [list]
```

### Step 5d: If Required Characters Are Blocked

When a needed character is blocked, **you MUST consult `patterns-encodings.md`** for bypass techniques.

**Do not skip this step. The reference file contains encoding techniques that may bypass the filter.**

**Quick encoding attempts (see reference file for full list):**
1. URL encoding: `%22` for `"`
2. Double URL encoding: `%2522`
3. HTML entities: `&#34;` or `&#x22;` or `&quot;`
4. Unicode (JS context): `\u0022`

**Methodology:**
1. Test if encoded form is decoded by application
2. Check if decoded BEFORE or AFTER filter
3. If decoded after filter → bypass works

**Stop Condition:** After 4-5 encoding variants fail for a character → accept it's truly blocked, adapt payload structure to avoid needing that character.

---

## Payloads and Examples

Payload construction, filter-bypass techniques, and worked examples are in [`PAYLOADS.md`](PAYLOADS.md). Load it during Phase 6/7; return here for validation and documentation.

## Phase 8: Iterate and Refine

### Iteration Loop

```
Payload reflected completely?
├── YES → Test execution (Phase 9)
└── NO  → Identify what's blocked
          → Consult appropriate reference file
          → Apply bypass technique
          → Rebuild payload
          → Test again
```

### When Moving Between Reflection Points

If current reflection point is exhausted (all bypass attempts failed):

1. **Document** what was tried and what failed
2. **Move** to next priority reflection point (from Phase 2c)
3. **Repeat** character testing and payload building for new context
4. Each reflection point may have different filtering

### Reference Files Summary

**Always consult these when encountering blocks:**

| Blocked Element | Reference File |
|-----------------|----------------|
| Characters (`<`, `"`, etc.) | `patterns-encodings.md` |
| HTML tags | `patterns-tags.md` |
| Event handlers | `patterns-handlers.md` |
| JS functions | `patterns-functions.md` |
| WAF/generic blocks | `patterns-waf.md` |
| JSON/XML/XSLT context | `contexts.md` |
| DOM-based (no server reflection) | `dom-xss.md` |

---

## Phase 9: Validation

### Confirm Execution
Test the payload in a browser environment:
- Does JavaScript actually execute?
- Check browser console for errors

### Validate Impact
If execution confirmed:
- Can access `document.domain`? (proves execution context)
- Can access `document.cookie`? (session theft potential)
- Can manipulate DOM? (defacement, phishing potential)
- Is there a Content Security Policy? Can it be bypassed?

### If Execution Fails
Diagnose the failure:
- **Syntax error** — Payload malformed, balance tags/quotes
- **CSP blocking** — Check headers, may need CSP bypass
- **Browser XSS protection** — Try different browser or bypass
- **Reflected but not executable** — Wrong context, reassess

Return to Phase 6 with diagnostic information.

---

## Phase 10: Documentation

Report findings in structured format:

```
XSS FINDING REPORT
==================
TYPE: [Reflected | Stored | DOM-based]

LOCATION:
  URL: [full URL]
  Parameter/Input: [name]
  Reflection Point: [where in response]

CONTEXT:
  Response Format: [HTML | JSON | XML | etc.]
  Injection Context: [HTML body | attribute | JS string | etc.]

CHARACTER ANALYSIS:
  Allowed: [list]
  Encoded: [list]
  Blocked: [list]

FILTER ANALYSIS:
  Filter Type: [character | pattern | blacklist | WAF]
  Trigger: [what specifically was blocked]
  Bypass Used: [technique that worked]

PAYLOAD:
  Working Payload: [exact payload]
  Execution Trigger: [auto | user interaction required]

IMPACT:
  Cookie Access: [yes | no | httpOnly]
  Session Hijack Potential: [assessment]
  CSP: [present | absent | bypassable]

REMEDIATION:
  Root Cause: [why vulnerability exists]
  Recommended Fix: [specific remediation]
```

---

## Worked Examples

See [`PAYLOADS.md`](PAYLOADS.md) for the few-shot examples.

## DOM-based XSS

For DOM-based XSS testing methodology, including source/sink identification, data flow tracing, and specific few-shot examples, see `dom-xss.md`.

**When to suspect DOM XSS:**
- Benign canary is NOT in HTTP response
- But canary appears in rendered page/DOM
- URL contains fragments (#) that affect page content
- JavaScript processes URL parameters client-side

---

## Quick Reference: File Index

| File | Contents | When to Consult |
|------|----------|-----------------|
| `dom-xss.md` | DOM XSS methodology + examples | When input isn't in HTTP response but appears in DOM |
| `contexts.md` | XML, XSLT, JSON context details | When dealing with non-HTML response formats |
| `patterns-tags.md` | Alternative HTML tags | When common tags (script, img, svg) are blocked |
| `patterns-handlers.md` | Event handler alternatives | When common handlers (onerror, onload) are blocked |
| `patterns-functions.md` | JS function alternatives | When common functions (alert, confirm) are blocked |
| `patterns-encodings.md` | Encoding techniques | When characters are blocked or encoded |
| `patterns-waf.md` | WAF-specific bypasses | When WAF/firewall is detected |

**How to use reference files:**
1. Reference files contain PATTERNS to understand, not payloads to copy
2. Filter options based on your character constraints
3. Build your own payload using the techniques
4. Follow stop conditions — don't endlessly try blocked approaches

## Reasoning Checkpoint

Before leaving this phase, record: asset and scope decision, account/session, baseline, observation, decision, confidence, request count, stop reason, and the evidence path. Link the note to the task/result file.

## Negative Verdict

A negative verdict must state its coverage: what was tested, what was not, and why the result can distinguish a true negative from an inconclusive one. Do not convert missing signal into "not vulnerable". Pivot once within scope or leave the hypothesis open.

## Session Re-verification

Re-verify when a 401/403 appears, a token expires, response length shifts by more than 20% without a payload change, the target starts blocking, or the account state changes. Re-send the baseline, confirm the auth state, and compare. If re-verification fails, mark the result `partial`; do not use invalid-session traffic as negative evidence.

## Things to Do

- Compare every probe with valid, invalid, and variance baselines.
- Use disposable test objects; make the smallest reversible change and revert it.
- Record the request count, stop reason, confidence, and evidence path.
- Read `skills/_shared/SKILL_CONTRACT.md` for the full evidence and oracle contract.

## Things Not to Do

- Do not test an asset that `scope_guard` has not allowed.
- Do not treat a status, length, header, or timing delta as proof without this skill's oracle.
- Do not use real-user data, run DoS/brute-force, or establish persistence.
- Do not continue after a failed session re-verification.

