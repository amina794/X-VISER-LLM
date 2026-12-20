"""
Module 4: LLM-Enhanced Patch Generation - Secure Repair Templates
SRS 1.7.4 FE-4: Hybrid Template Integration - "Combine LLM-generated
patches with predefined secure repair templates."

These are guidance snippets fed INTO the LLM prompt (not blind
find/replace) so the model still writes a patch fitted to the real
surrounding code, but is steered toward the known-safe pattern for
that specific dangerous function rather than inventing something
riskier. Keyed by the exact dangerous-function names Module 2's
detector (backend/module2/detector.py -> dangerous_functions) matches
on, so a template is always available when Module 2 flagged the line.
"""
from typing import Optional, Dict

# function_name -> guidance for the LLM + a tiny canonical example.
SECURE_TEMPLATES: Dict[str, Dict[str, str]] = {
    "strcpy": {
        "guidance": (
            "Replace strcpy(dest, src) with a bounded copy: use strncpy(dest, src, "
            "sizeof(dest) - 1) and explicitly NUL-terminate dest afterwards "
            "(strncpy does not guarantee termination). If the destination size isn't "
            "a compile-time array, use snprintf(dest, dest_size, \"%s\", src) instead."
        ),
        "example": (
            "strncpy(dest, src, sizeof(dest) - 1);\n"
            "dest[sizeof(dest) - 1] = '\\0';"
        ),
    },
    "strcat": {
        "guidance": (
            "Replace strcat(dest, src) with strncat(dest, src, sizeof(dest) - strlen(dest) - 1), "
            "and verify dest has room left before appending."
        ),
        "example": "strncat(dest, src, sizeof(dest) - strlen(dest) - 1);",
    },
    "gets": {
        "guidance": (
            "gets() is always unsafe and was removed from the C standard. Replace it with "
            "fgets(buf, sizeof(buf), stdin), and strip the trailing newline if needed."
        ),
        "example": (
            "if (fgets(buf, sizeof(buf), stdin) != NULL) {\n"
            "    buf[strcspn(buf, \"\\n\")] = '\\0';\n"
            "}"
        ),
    },
    "sprintf": {
        "guidance": (
            "Replace sprintf(buf, fmt, ...) with snprintf(buf, sizeof(buf), fmt, ...) so the "
            "write can never exceed the buffer, and check the return value for truncation."
        ),
        "example": "snprintf(buf, sizeof(buf), fmt, ...);",
    },
    "scanf": {
        "guidance": (
            "Unbounded '%s' in scanf can overflow the target buffer. Add an explicit width "
            "limit matching the buffer size minus one, e.g. scanf(\"%19s\", buf) for a 20-byte "
            "buffer, or switch to fgets() + sscanf() for line-based input."
        ),
        "example": "scanf(\"%19s\", buf);  /* width = sizeof(buf) - 1 */",
    },
    "malloc": {
        "guidance": (
            "malloc() can return NULL on allocation failure. Check the return value before "
            "dereferencing the pointer, and handle the failure path explicitly (return an "
            "error / goto cleanup) instead of continuing. SEPARATELY, if the size passed to "
            "malloc is computed by multiplying (e.g. malloc(count * element_size)), that "
            "multiplication can silently overflow BEFORE malloc is ever called, producing a "
            "small allocation that a later write then overflows. Guard the multiplication "
            "itself, not just the malloc() return value: compute the product in size_t, then "
            "verify it didn't wrap around."
        ),
        "example": (
            "size_t total = (size_t)count * element_size;\n"
            "if (element_size != 0 && total / element_size != (size_t)count) {\n"
            "    /* overflow occurred - reject, do not call malloc */\n"
            "    return NULL; /* or your project's error path */\n"
            "}\n"
            "ptr = malloc(total);\n"
            "if (ptr == NULL) {\n"
            "    /* handle allocation failure, do not proceed */\n"
            "}"
        ),
    },
    "free": {
        "guidance": (
            "After free(ptr), set ptr = NULL immediately so any accidental later use becomes a "
            "safe no-op / detectable NULL deref instead of a use-after-free. Also make sure the "
            "same pointer cannot be freed twice."
        ),
        "example": "free(ptr);\nptr = NULL;",
    },
    "memcpy": {
        "guidance": (
            "Verify the destination buffer is at least as large as the copy length before "
            "calling memcpy(dest, src, n) - clamp n to the smaller of the source and "
            "destination sizes, or reject the operation if n is attacker-influenced and too large."
        ),
        "example": "if (n <= sizeof(dest)) { memcpy(dest, src, n); }",
    },
    "system": {
        "guidance": (
            "Avoid passing any user-influenced string to system(). Prefer exec-family calls "
            "with a fixed program path and an argument array (no shell involved), or validate "
            "the input against a strict allow-list if a shell call is unavoidable."
        ),
        "example": "/* prefer execv(\"/full/path/to/prog\", argv) over system(cmd) */",
    },
    "popen": {
        "guidance": (
            "Same risk as system(): popen() invokes a shell. Avoid building the command string "
            "from untrusted input; prefer exec-family calls or strictly validate/allow-list the input."
        ),
        "example": "/* prefer exec-family calls over popen() with untrusted input */",
    },
}

# Fallback guidance keyed by Module 2's vulnerability_type when no specific
# function template matches (keeps every vulnerability type covered).
GENERIC_TYPE_GUIDANCE: Dict[str, str] = {
    "Buffer Overflow": "Ensure every write respects the destination buffer's real size (use sizeof() or an explicit length parameter, never assume caller input fits).",
    "Format String": "Never pass user-controlled data as the format string itself; use a fixed format string and pass user data as an argument.",
    "Memory Management": "Check every allocation's return value and free every allocation exactly once on all code paths, including error paths. If the allocation size comes from a multiplication (count * element_size), verify the multiplication itself didn't overflow before calling malloc - compute it in size_t and check total / element_size == count.",
    "Integer Overflow": "Before any multiplication/addition feeds into a size, index, or allocation, compute it in a wide/unsigned type (size_t) and explicitly check it didn't wrap around (e.g. for a*b, verify b == 0 || result / b == a) before using the value - do not just guard what happens AFTER the overflow already occurred.",
    "Use-After-Free": "Null out pointers immediately after free() and ensure no code path can dereference or re-free a pointer after it has been freed.",
    "Command Injection": "Never build a shell command from untrusted input; use exec-family calls with a fixed program and argument array instead.",
    "Info": "Validate assumptions about the data (e.g. NUL-termination) explicitly rather than relying on caller behavior.",
}


def get_template_for(code_snippet: str, vulnerability_type: str) -> Optional[Dict[str, str]]:
    """
    Best-effort match: look for a known dangerous function name inside the
    flagged line's code snippet first (most specific), fall back to
    generic per-type guidance, else None.
    """
    snippet_lower = (code_snippet or "").lower()
    for func_name, template in SECURE_TEMPLATES.items():
        if f"{func_name}(" in snippet_lower:
            return {"matched_on": func_name, **template}

    generic = GENERIC_TYPE_GUIDANCE.get(vulnerability_type)
    if generic:
        return {"matched_on": vulnerability_type, "guidance": generic, "example": ""}

    return None
