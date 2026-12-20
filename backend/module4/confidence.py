"""
Module 4: LLM-Enhanced Patch Generation - Confidence Scoring
SRS FR-M8.4: "Each patch shall display a confidence score from LLM
(0-100%)." Business rule says "Score based on LLM's internal
probability" - but Ollama's /api/generate endpoint does not expose
calibrated token probabilities for a whole completion. Rather than
fabricate a fake probability number, this computes a documented
HEURISTIC proxy from structural signals (did the dangerous call
actually get removed, does the template's safe replacement appear,
are braces balanced, is the patch a genuine no-op, etc.).

This is intentionally conservative like Module 3's exploitability
classifier: scores are clipped to [5, 95] - never claim total
certainty either way - and every score is returned alongside the
`signals` that produced it so the frontend/report can show *why*,
not just a bare number.
"""
from typing import Dict, List, Optional
import re

# For these two, a correct fix KEEPS the call and adds a check around/after
# it (e.g. malloc() -> check for NULL; free() -> null the pointer after).
# Every other templated function (strcpy, gets, sprintf, ...) is fixed by
# REPLACING the call itself, so "the call is still there" is a real red
# flag only for that second group - scoring keep-style functions the same
# way would wrongly punish a textbook-correct patch.
KEEP_STYLE_FUNCTIONS = {"malloc", "free"}


def _null_then_unguarded_use(patched_code: str) -> Optional[Dict]:
    """
    free()'s safe pattern is 'ptr = NULL;' - but that alone isn't enough:
    if ptr is dereferenced/passed again afterward with no guard, the patch
    has just traded a use-after-free for a likely NULL-use. This looks for
    exactly that gap (or its absence) after the first such assignment.
    Returns {"ptr": name, "guarded": bool} or None if there's no
    'ptr = NULL;' assignment to check in the first place.
    """
    m = re.search(r'\b(\w+)\s*=\s*NULL\s*;', patched_code)
    if not m:
        return None
    ptr = m.group(1)
    tail = patched_code[m.end():]

    if not re.search(rf'\b{re.escape(ptr)}\b', tail):
        return None  # never mentioned again - nothing to guard

    guarded = bool(re.search(
        rf'if\s*\(\s*(?:{re.escape(ptr)}\s*(?:==|!=)\s*NULL|!\s*{re.escape(ptr)}\b|{re.escape(ptr)}\s*\)(?!\s*;))',
        tail
    ))
    return {"ptr": ptr, "guarded": guarded}


def _malloc_check_actually_guards(patched_code: str) -> Optional[Dict]:
    """
    malloc()'s safe pattern needs the NULL-check to actually stop execution
    on failure (return/exit/goto/break/continue) - a check that just logs
    and falls through still lets a NULL pointer reach the next use. Checks
    the guard's own body for one of those, rather than only whether an
    'if (ptr == NULL)' exists at all.
    Returns {"ptr": name, "checked": bool, "actually_guards": bool} or None
    if there's no malloc assignment to check.
    """
    m = re.search(r'\b(\w+)\s*=\s*(?:\([^)]*\*\s*\)\s*)?malloc\s*\(', patched_code)
    if not m:
        return None
    ptr = m.group(1)
    tail = patched_code[m.end():]

    guard_match = re.search(
        rf'if\s*\(\s*(?:{re.escape(ptr)}\s*==\s*NULL|!\s*{re.escape(ptr)}\b)\s*\)\s*\{{([^{{}}]*)\}}',
        tail, re.DOTALL
    )
    if not guard_match:
        return {"ptr": ptr, "checked": False, "actually_guards": False}

    guard_body = guard_match.group(1)
    exits = bool(re.search(r'\b(return|exit|goto|break|continue)\b', guard_body))
    return {"ptr": ptr, "checked": True, "actually_guards": exits}


FREE_CALL_RE = re.compile(r'\bfree\s*\(\s*(?:\([^)]*\)\s*)?(\w+)\s*\)')
MALLOC_ASSIGN_RE = re.compile(r'\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?malloc\s*\(')

# Functions where "the call is new" is itself the risk signal, regardless
# of which specific argument it's called with (unlike free(), where WHICH
# variable matters more than whether free() appears at all).
OTHER_TRACKED_FUNCTIONS = ["strcpy", "strcat", "gets", "sprintf", "scanf", "memcpy", "system", "popen"]


def _newly_freed_invalid_variables(original_function_text: str, patched_code: str) -> set:
    """
    A patch can correctly fix the ORIGINALLY flagged call and still
    introduce a brand-new bug: calling free() on a variable that was
    never freed (or malloc'd) in the original code, and isn't something
    the patch itself malloc'd either - e.g. free()-ing a function
    parameter that's actually a string literal from the caller. Plain
    substring checks miss this entirely, since 'free(' already appears
    in most original code that has a real free() bug to fix - what
    changed is WHICH variable it's called on.
    """
    orig_freed = set(m.group(1) for m in FREE_CALL_RE.finditer(original_function_text))
    orig_malloced = set(m.group(1) for m in MALLOC_ASSIGN_RE.finditer(original_function_text))
    patched_malloced = set(m.group(1) for m in MALLOC_ASSIGN_RE.finditer(patched_code))
    patched_freed = set(m.group(1) for m in FREE_CALL_RE.finditer(patched_code))

    risky = set()
    for var in patched_freed:
        if var in orig_freed or var in orig_malloced or var in patched_malloced:
            continue  # same free() surviving, or a real (old or new) heap pointer
        risky.add(var)
    return risky


def _calls_function(text: str, func_name: str) -> bool:
    """
    Word-boundary-aware check for whether `text` genuinely calls
    `func_name(...)` - a naive substring check ('gets(' in text) also
    matches INSIDE 'fgets(' or 'sscanf(' matching inside 'scanf(', which
    would wrongly flag the correct, safe replacement as if the original
    dangerous call were still there.
    """
    return bool(re.search(rf'\b{re.escape(func_name)}\s*\(', text, re.IGNORECASE))


def _newly_introduced_dangerous_calls(original_function_text: str, patched_code: str,
                                       already_tracked: Optional[str]) -> List[str]:
    """
    Beyond the free()-specific check above: did the patch add a call to
    any OTHER dangerous function that wasn't present anywhere in the
    original code at all? `already_tracked` (e.g. 'strcpy' when that's
    the function this vulnerability is actually about) is excluded since
    the main scoring above already evaluates that one directly.
    """
    introduced = []
    for func in OTHER_TRACKED_FUNCTIONS:
        if func == already_tracked:
            continue
        if _calls_function(patched_code, func) and not _calls_function(original_function_text, func):
            introduced.append(func)
    return introduced


def _detect_unreassigned_use_after_free(patched_code: str) -> Optional[Dict]:
    """
    Catches the more basic and more severe UAF pattern: free(ptr)
    followed by another use of the SAME pointer with NO reassignment at
    all in between - not even to NULL. This is distinct from
    _null_then_unguarded_use above, which only fires when the patch DID
    null the pointer but forgot to guard the next use; this one fires
    when the patch didn't touch the pointer's value after freeing it at
    all, e.g. 'free(buf); printf("%s", buf);' with nothing in between.
    Returns {"ptr": name} or None if there's no free() call, or the
    pointer WAS reassigned afterward (that case belongs to the other
    check instead).
    """
    m = re.search(r'\bfree\s*\(\s*(\w+)\s*\)', patched_code)
    if not m:
        return None
    var = m.group(1)
    tail = patched_code[m.end():]

    if re.search(rf'\b{re.escape(var)}\s*=[^=]', tail):
        return None  # reassigned afterward (e.g. to NULL) - the other check covers this case

    if re.search(rf'\b{re.escape(var)}\b', tail):
        return {"ptr": var}
    return None


def _check_bound_safety(vuln_code: str, patched_code: str) -> Optional[Dict]:
    """
    If the flagged line was a call like strcpy(dest, src), extract `dest`
    and check: when the patch still writes into `dest` via a bounded
    function (strncpy/strncat/snprintf/memcpy/memmove/memset), does it
    bound the write using sizeof(dest) specifically? sizeof(dest) is
    ALWAYS correct by construction - it's computed from dest's real
    declaration. A hardcoded number or an independently-declared "max
    length" constant can silently mismatch dest's REAL size - exactly
    the failure mode where a patch LOOKS bounded but writes past a
    smaller buffer than it assumes, which can be a WORSE overflow than
    the original unbounded call.
    Returns {"buffer": name, "uses_sizeof": bool} or None if we can't
    identify a destination buffer, or the patch no longer writes into it.
    """
    m = re.search(r'\b\w+\s*\(\s*(\w+)\s*,', vuln_code)
    if not m:
        return None
    dest = m.group(1)

    write_pattern = re.compile(
        rf'\b(?:strncpy|strncat|snprintf|memcpy|memmove|memset)\s*\(\s*{re.escape(dest)}\b'
    )
    if not write_pattern.search(patched_code):
        return None

    uses_sizeof = bool(re.search(rf'sizeof\s*\(\s*{re.escape(dest)}\s*\)', patched_code))
    return {"buffer": dest, "uses_sizeof": uses_sizeof}


def compute_confidence(original_function_text: str, patched_code: Optional[str],
                        vuln: Dict, template: Optional[Dict],
                        compile_result: Optional[Dict] = None,
                        dynamic_result: Optional[Dict] = None,
                        other_flagged_functions: Optional[set] = None) -> Dict:
    """
    Returns {"score": int 0-100, "signals": [str, ...]}.
    `compile_result` (empirical_verifier.verify_compiles) and
    `dynamic_result` (dynamic_verifier.verify_dynamically), when
    provided, are real evidence, not text-pattern guesses - dynamic_result
    especially, since it's KLEE actually re-exploring the patched code's
    reachable states, is the strongest signal available anywhere in this
    module and dominates the score accordingly.
    `other_flagged_functions` (e.g. {"free"}): dangerous-function names
    Module 2 separately flagged as OTHER known vulnerabilities within
    this same function (not the one being patched right now) - widens
    the free()/malloc() checks below to also cover those, since a patch
    that fixes vulnerability A shouldn't get full marks while leaving
    known vulnerability B, in the same function, untouched and unnoted.
    """
    signals: List[str] = []

    if not patched_code or not patched_code.strip():
        return {"score": 5, "signals": ["LLM output could not be parsed into a code block"]}

    score = 50
    signals.append("baseline")

    if patched_code.strip() == original_function_text.strip():
        score -= 30
        signals.append("patch is identical to the original code (no-op)")

    if patched_code.count("{") != patched_code.count("}"):
        score -= 15
        signals.append("braces are unbalanced - likely won't compile")
    else:
        score += 5
        signals.append("braces balanced")

    # Real compiler output, when available, is much stronger evidence than
    # any text-pattern check above or below it - a syntax/type error here
    # is proven, not guessed.
    if compile_result is not None and compile_result.get("compiled") is not None:
        if compile_result["compiled"]:
            score += 20
            signals.append("patch compiles cleanly (verified with a real compiler, not just pattern-matched)")
            if compile_result.get("warnings"):
                score -= 5
                signals.append(f"compiler warning: {compile_result['warnings'][0]}")
        else:
            score -= 40
            first_error = compile_result["errors"][0] if compile_result.get("errors") else "unknown compiler error"
            signals.append(f"patch FAILS TO COMPILE: {first_error}")

    # Strongest signal of all: KLEE re-exploring the PATCHED code's
    # reachable symbolic states, at the same rigor that originally
    # confirmed this vulnerability was real (Module 3). This is not a
    # text-pattern guess or a compiler opinion - it's the same formal
    # method that established the bug now being re-run against the fix.
    # A confirmed-still-exploitable result is decisive and recorded as a
    # hard cap applied at the very end (after every other +/- below) -
    # so it can never get diluted into a "medium-looking" number by
    # other positive signals piling on afterward. This is direct proof
    # the fix doesn't work. A confirmed-fixed result, by contrast, is
    # just a strong positive addition below - it only speaks to THIS
    # vulnerability, not to every other property of the patch, so it
    # shouldn't floor out unrelated penalties the same way.
    hard_cap = None
    if dynamic_result is not None:
        status = dynamic_result.get("status")
        cross_check_line = dynamic_result.get("cross_check_line")
        if status == "Exploitable":
            if cross_check_line:
                signals.append(f"KLEE re-ran symbolic execution and found that a DIFFERENT known vulnerability at line {cross_check_line}, in this same function, is STILL exploitable in the patched code")
            else:
                signals.append("KLEE re-ran symbolic execution on the PATCHED code and STILL found an exploitable path - this patch does NOT fix the vulnerability")
            hard_cap = 15
        elif status in ("Non-Exploitable", "Potential"):
            score += 30
            signals.append(f"KLEE re-ran symbolic execution on the patched code and found no exploitable path ({status.lower()}) - strong evidence the fix holds")
        elif status == "requested_no_evidence":
            # Neutral - doesn't move the score either way, just tells the
            # user WHY deep verification didn't add a signal this time.
            signals.append("Deep verification was on, but Module 3 hasn't confirmed this vulnerability (or anything else in this function) as exploitable yet - re-run Validation first for KLEE re-checking")

    flagged_snippet = (vuln.get("code") or "").strip().lower()
    dangerous_func = None
    if template and template.get("matched_on") and template["matched_on"] not in (
        vuln.get("vulnerability_type"),
    ):
        dangerous_func = template["matched_on"]

    call_still_present = dangerous_func and _calls_function(patched_code, dangerous_func)
    if dangerous_func and dangerous_func in KEEP_STYLE_FUNCTIONS:
        if call_still_present:
            signals.append(f"{dangerous_func}() call retained, as expected (this fix adds a check, not a replacement)")
        else:
            score -= 20
            signals.append(f"the {dangerous_func}() call is unexpectedly missing from the patch")
    elif call_still_present:
        score -= 25
        signals.append(f"the flagged call to {dangerous_func}() is still present unchanged")
    elif dangerous_func:
        score += 15
        signals.append(f"the flagged call to {dangerous_func}() was removed/replaced")

    # Gated on whether free()/malloc() is EITHER the currently-flagged
    # vulnerability's own function, OR a function-name Module 2 separately
    # flagged as ANOTHER known vulnerability in this same function
    # (other_flagged_functions, passed by service.py). Deliberately NOT
    # unconditional: an incidental free()/malloc() pattern that no one
    # ever flagged as a vulnerability shouldn't be second-guessed here -
    # only patterns tied to an actual known finding are in scope.
    other_flagged = other_flagged_functions or set()

    if dangerous_func == "free" or "free" in other_flagged:
        null_check = _null_then_unguarded_use(patched_code)
        if null_check:
            if null_check["guarded"]:
                score += 15
                signals.append(f"{null_check['ptr']} is checked before its next use after being nulled - avoids a residual NULL-use")
            else:
                score -= 15
                signals.append(f"{null_check['ptr']} is set to NULL but then used again with no guard - likely passes NULL where it isn't expected")

        uaf_check = _detect_unreassigned_use_after_free(patched_code)
        if uaf_check:
            score -= 40
            signals.append(f"{uaf_check['ptr']} is used again after free() with no reassignment at all - this is a direct use-after-free")

    if dangerous_func == "malloc" or "malloc" in other_flagged:
        malloc_check = _malloc_check_actually_guards(patched_code)
        if malloc_check:
            if not malloc_check["checked"]:
                score -= 15
                signals.append(f"no NULL-check found on {malloc_check['ptr']} after malloc()")
            elif malloc_check["actually_guards"]:
                score += 15
                signals.append(f"{malloc_check['ptr']}'s NULL-check actually stops execution on failure (return/exit)")
            else:
                score -= 15
                signals.append(f"{malloc_check['ptr']} is checked for NULL, but the check doesn't stop execution - a NULL {malloc_check['ptr']} can still reach later code")

    # Same idea as the primary-vuln "call still present" check above, but
    # for OTHER already-known-dangerous functions Module 2 separately
    # flagged in this same function (free/malloc excluded here - they
    # have their own deeper checks above, since "the call is retained" is
    # NORMAL and expected for those two, unlike a REPLACE-style function
    # such as system()/sprintf()/strcpy()). A patch can fix the one
    # vulnerability it was asked about while leaving a completely
    # different, already-known-dangerous call untouched a few lines away -
    # that must not go unmentioned just because it wasn't this
    # generation's specific target.
    for other_func in sorted(other_flagged):
        if other_func == dangerous_func or other_func in KEEP_STYLE_FUNCTIONS:
            continue
        if other_func not in OTHER_TRACKED_FUNCTIONS:
            continue
        if _calls_function(patched_code, other_func):
            score -= 20
            signals.append(f"a DIFFERENT known-vulnerable call to {other_func}() elsewhere in this function is still present unchanged")
        else:
            score += 10
            signals.append(f"a DIFFERENT known-vulnerable call to {other_func}() elsewhere in this function was also removed/replaced")

    if template and template.get("example"):
        # crude token overlap check against the template's known-safe pattern
        example_tokens = {t for t in template["example"].replace("(", " ").replace(")", " ").split() if len(t) > 3}
        patch_tokens = set(patched_code.replace("(", " ").replace(")", " ").split())
        overlap = example_tokens & patch_tokens
        if overlap:
            score += 10
            signals.append(f"patch follows the recommended secure pattern ({', '.join(sorted(overlap))})")

    safety_keywords = ["sizeof", "null", "strn", "snprintf", "fgets"]
    if any(k in patched_code.lower() for k in safety_keywords) and flagged_snippet:
        score += 5
        signals.append("patch includes an explicit bounds/NULL safety check")

    # A patch can fix the originally-flagged bug and still introduce a
    # brand-new one. This is checked last and penalized hard - a patch
    # that trades one bug for another is worse than the signals above
    # alone would suggest.
    risky_frees = _newly_freed_invalid_variables(original_function_text, patched_code)
    if risky_frees:
        score -= 35
        signals.append(f"patch calls free() on {', '.join(sorted(risky_frees))}, which wasn't freed or allocated there in the original code - likely undefined behavior")

    new_calls = _newly_introduced_dangerous_calls(original_function_text, patched_code, dangerous_func)
    if new_calls:
        score -= 25
        signals.append(f"patch introduces a new call to {', '.join(new_calls)}() that wasn't present anywhere in the original code")

    bound_check = _check_bound_safety(vuln.get("code", ""), patched_code)
    if bound_check:
        if bound_check["uses_sizeof"]:
            score += 5
            signals.append(f"patch bounds the write to `{bound_check['buffer']}` using sizeof({bound_check['buffer']}) itself - always correct regardless of the buffer's real declared size")
        else:
            score -= 20
            signals.append(f"patch writes into `{bound_check['buffer']}` using a bound that is NOT sizeof({bound_check['buffer']}) - a hardcoded or independently-declared size can silently mismatch the buffer's real size, which can be a worse overflow than the original")

    # Always present, regardless of outcome: this score combines real
    # empirical evidence (compiler, KLEE) when available with documented
    # structural heuristics - the heuristic PART's point weights are
    # engineering judgment, not statistically calibrated against a
    # labeled dataset of real patches. Stated here so this limitation is
    # visible in the product itself, not only in documentation elsewhere.
    signals.append("Note: heuristic portions of this score are documented engineering estimates, not statistically calibrated against labeled data - empirical signals (compiler/KLEE) above are the strongest evidence when present")

    score = max(5, min(95, score))
    if hard_cap is not None:
        score = min(score, hard_cap)
    return {"score": score, "signals": signals}
