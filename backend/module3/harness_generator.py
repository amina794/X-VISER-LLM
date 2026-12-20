"""
Module 3: Exploit Validation - KLEE Harness Generator (Generic)
------------------------------------------------------------------
Takes the code region flagged by Module 2, makes it KLEE-compatible by
turning attacker-controlled inputs into symbolic variables, and runs REAL
KLEE symbolic execution on it - for EVERY vulnerability type Module 2
reports, not just memory-safety bugs. Rule-based (regex + brace matching)
rather than LLM-based, keeping the pipeline free / offline.

Preserves the ENTIRE original source file (macros/#defines, other function
definitions, includes) and only surgically modifies the lines belonging to
the flagged function - so file-level constants and calls to other
user-defined functions keep working and compiling.

Supports both C and C++ source (is_cpp flag controls file extension /
compiler used downstream in klee_runner.py).
"""
import re


BUFFER_DECL_RE = re.compile(r'^\s*char\s+(\w+)\s*\[\s*(\d+)\s*\]\s*;')
SIG_RE = re.compile(
    r'^\s*([\w\*]+(?:\s+[\w\*]+)*?)\s+(\w+)\s*\(([^)]*)\)\s*\{?\s*$'
)

REACH_MARKER = 'klee_warning("VULN_LINE_REACHED");'


def _find_enclosing_function(source_lines, line_no):
    """
    Returns (start_idx, end_idx, func_name, params_raw) for the function
    (0-indexed, inclusive) containing 1-indexed `line_no`, using brace
    counting. Falls back to treating the whole file as one block.
    """
    idx = line_no - 1

    start = 0
    func_name = None
    params_raw = ""
    for i in range(idx, -1, -1):
        match = SIG_RE.match(source_lines[i])
        if match and '{' in ''.join(source_lines[i:i + 3]):
            start = i
            func_name = match.group(2)
            params_raw = match.group(3)
            break

    depth = 0
    started = False
    end = len(source_lines) - 1
    for i in range(start, len(source_lines)):
        depth += source_lines[i].count('{')
        depth -= source_lines[i].count('}')
        if '{' in source_lines[i]:
            started = True
        if started and depth == 0:
            end = i
            break

    return start, end, func_name, params_raw


def _parse_params(params_raw):
    """
    Splits a raw C/C++ parameter list like "char *userInput, int size" into
    a list of (type, name) tuples. Returns [] for "void" / empty.
    """
    params_raw = params_raw.strip()
    if not params_raw or params_raw == "void":
        return []

    params = []
    for part in params_raw.split(','):
        part = part.strip()
        if not part:
            continue
        tokens = part.replace('*', ' * ').split()
        if not tokens:
            continue
        name = tokens[-1]
        type_str = ' '.join(tokens[:-1]).replace(' * ', '*').strip()
        params.append((type_str, name))
    return params


def _inject_symbolic_buffers(body_lines):
    """
    Inserts klee_make_symbolic() right after every local
    `char X[N];` declaration found in the function body.
    """
    out = []
    for line in body_lines:
        out.append(line)
        m = BUFFER_DECL_RE.match(line)
        if m:
            var, size = m.group(1), m.group(2)
            indent = re.match(r'^(\s*)', line).group(1)
            out.append(f'{indent}klee_make_symbolic({var}, sizeof({var}), "{var}");')
    return out


MALLOC_CALL_RE = re.compile(r'\bmalloc\s*\(')


def _inject_malloc_symbolic_failure(body_lines):
    """
    Generic technique (works for ANY function that calls malloc): rewrites
    malloc(...) calls to go through a wrapper that can symbolically return
    NULL, forcing KLEE to explore the "allocation failed" path. If the
    surrounding code dereferences the result without checking for NULL
    first (the exact pattern Module 2 flags as 'Memory Management' /
    "Check return value for NULL"), KLEE's own null-pointer-dereference
    check will catch it as a genuine crash.
    Returns (new_body_lines, wrapper_code_or_empty_string).
    """
    has_malloc = any(MALLOC_CALL_RE.search(line) for line in body_lines)
    if not has_malloc:
        return body_lines, ""

    new_lines = [MALLOC_CALL_RE.sub('__attacker_malloc(', line) for line in body_lines]
    wrapper = (
        "void *__attacker_malloc(unsigned long size) {\n"
        "    int malloc_fails;\n"
        "    klee_make_symbolic(&malloc_fails, sizeof(malloc_fails), \"malloc_fails\");\n"
        "    if (malloc_fails) return NULL;\n"
        "    return malloc(size);\n"
        "}\n\n"
    )
    return new_lines, wrapper


def _extract_freed_var(code_line):
    """Pulls the variable name out of a call like `free(data);`."""
    m = re.search(r'free\s*\(\s*([A-Za-z_]\w*)\s*\)', code_line)
    return m.group(1) if m else None


def detect_uaf_static_pattern(body_lines, code_line):
    """
    Generic, file-agnostic check for the textbook Use-After-Free shape:
    free(ptr) followed by another use of the SAME pointer with no
    reassignment in between.
    """
    var = _extract_freed_var(code_line)
    if not var:
        return False

    free_re = re.compile(r'\bfree\s*\(\s*' + re.escape(var) + r'\s*\)')
    reassign_re = re.compile(r'\b' + re.escape(var) + r'\s*=[^=]')
    use_re = re.compile(r'\b' + re.escape(var) + r'\b')

    seen_free = False
    for line in body_lines:
        if not seen_free:
            if free_re.search(line):
                seen_free = True
            continue
        if reassign_re.search(line):
            return False
        if use_re.search(line):
            return True
    return False


def _extract_execution_path(source_lines, start, line_no):
    """
    Returns a simple, honest execution trace: the plain source statements
    from the function's entry down to the flagged vulnerable line.
    """
    path = []
    for i in range(start, line_no - 1):
        text = source_lines[i].strip()
        if not text or text in ("{", "}"):
            continue
        path.append({"line": i + 1, "code": text, "is_vulnerable": False})

    vuln_text = source_lines[line_no - 1].strip()
    path.append({"line": line_no, "code": vuln_text, "is_vulnerable": True})
    return path


CLASS_RE = re.compile(r'^\s*(class|struct)\s+(\w+)')


def _find_enclosing_class(source_lines, func_start_idx):
    """
    Simple heuristic: scans backward from the function's start line for
    the nearest `class X {` / `struct X {` declaration, stopping early if
    a top-level closing `};` is seen first (meaning we're not inside a
    class body). Returns the class name, or None for free/global functions.
    """
    for i in range(func_start_idx, -1, -1):
        line = source_lines[i]
        if re.match(r'^\s*\};\s*$', line):
            return None
        m = CLASS_RE.match(line)
        if m:
            return m.group(2)
    return None


CONSOLE_OUTPUT_RE = re.compile(r'^(\s*)std::(cout|cerr)\s*<<.*;')

# Functions removed from modern C standard headers (e.g. gets() was
# dropped in C11 for being irredeemably unsafe) but still meaningful to
# analyze if legacy/vulnerable code calls them - declared manually so the
# harness still compiles.
LEGACY_DECLARATIONS = {
    "gets": "char *gets(char *s);",
}


def _add_legacy_declarations(harness_text):
    """Prepends manual prototypes for functions no longer declared in
    modern headers, if the harness actually calls them."""
    decls = []
    for func, decl in LEGACY_DECLARATIONS.items():
        if re.search(r'\b' + func + r'\s*\(', harness_text):
            decls.append(decl)
    if not decls:
        return harness_text
    return "\n".join(decls) + "\n" + harness_text


def _strip_cpp_console_output(text):
    """
    Neutralizes std::cout/std::cerr print statements in C++ code before
    symbolic execution. Console output has no bearing on memory-safety
    analysis, but KLEE's uclibc runtime cannot resolve C++ iostream calls
    (they aren't part of the C standard library it models) - so a print
    statement anywhere in the analyzed function blocks the real analysis
    with an unrelated "unresolved external call" error. Removing them is
    safe and generic: it never touches the vulnerable statement itself,
    only unrelated logging/printing around it.
    """
    out_lines = []
    for line in text.splitlines():
        m = CONSOLE_OUTPUT_RE.match(line)
        if m:
            out_lines.append(f'{m.group(1)};  // stripped for KLEE analysis (iostream unsupported)')
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def _build_caller(func_name, params, is_cpp=False, class_name=None):
    """
    Builds a synthetic main() that declares symbolic inputs matching the
    extracted function's parameters and calls it. For C++ class member
    functions, instantiates the class first and calls the method on it.
    """
    decls = []
    call_args = []

    for i, (type_str, name) in enumerate(params):
        sym_name = f"sym_{name}_{i}"
        if '*' in type_str or '[' in type_str:
            decls.append(f'    char {sym_name}[64];')
            decls.append(f'    klee_make_symbolic({sym_name}, sizeof({sym_name}), "{sym_name}");')
            decls.append(f'    klee_assume({sym_name}[sizeof({sym_name}) - 1] == 0);')
            call_args.append(sym_name)
        else:
            decls.append(f'    {type_str} {sym_name};')
            decls.append(f'    klee_make_symbolic(&{sym_name}, sizeof({sym_name}), "{sym_name}");')
            call_args.append(sym_name)

    decls_block = "\n".join(decls)
    args_block = ", ".join(call_args)

    if is_cpp and class_name:
        call_line = f"    {class_name} __instance;\n    __instance.{func_name}({args_block});"
    else:
        call_line = f"    {func_name}({args_block});"

    return f"""
int main() {{
{decls_block}
{call_line}
    return 0;
}}
"""


def generate_harness(source_code, vuln, is_cpp=False):
    """
    Builds a KLEE-ready harness for ANY Module 2 vulnerability finding.
    Preserves the entire original file and only surgically modifies the
    flagged function. Returns (harness_code, meta_dict).
    """
    lines = source_code.splitlines()
    line_no = vuln["line"]
    code_line = vuln.get("code", "")

    start, end, func_name, params_raw = _find_enclosing_function(lines, line_no)

    if func_name is None:
        raise ValueError(
            f"Could not determine the enclosing function for line {line_no}; "
            f"Module 2 may have flagged a non-code line (comment/blank), or "
            f"the function signature spans multiple lines in an unsupported way."
        )

    execution_path = _extract_execution_path(lines, start, line_no)

    func_slice = lines[start:end + 1]
    injected_slice = _inject_symbolic_buffers(func_slice)

    original_text = lines[line_no - 1].strip()
    target_idx = None
    for i, line in enumerate(injected_slice):
        if line.strip() == original_text:
            target_idx = i
            break
    if target_idx is None:
        target_idx = min(line_no - 1 - start, len(injected_slice) - 1)

    marked_slice = list(injected_slice[:target_idx])
    indent = re.match(r'^(\s*)', injected_slice[target_idx]).group(1)
    marked_slice.append(f'{indent}{REACH_MARKER}')
    marked_slice.extend(injected_slice[target_idx:])

    uaf_confirmed = False
    if vuln.get("function") == "free":
        uaf_confirmed = detect_uaf_static_pattern(marked_slice, code_line)

    malloc_wrapper = ""
    if vuln.get("function") == "malloc":
        marked_slice, malloc_wrapper = _inject_malloc_symbolic_failure(marked_slice)

    new_all_lines = lines[:start] + marked_slice + lines[end + 1:]
    full_text = "\n".join(new_all_lines)

    params = _parse_params(params_raw)
    header = "#include <klee/klee.h>\n#include <stdlib.h>\n"

    if func_name == "main":
        harness = header + malloc_wrapper + full_text + "\n"
    else:
        full_text = re.sub(r'\bint\s+main\s*\(', 'int __original_main_unused(', full_text, count=1)
        full_text = re.sub(r'\bvoid\s+main\s*\(', 'void __original_main_unused(', full_text, count=1)
        class_name = _find_enclosing_class(lines, start) if is_cpp else None
        caller = _build_caller(func_name, params, is_cpp=is_cpp, class_name=class_name)
        harness = header + malloc_wrapper + full_text + "\n" + caller

    if is_cpp:
        harness = _strip_cpp_console_output(harness)

    harness = _add_legacy_declarations(harness)

    meta = {
        "function": func_name,
        "params": params,
        "harness_type": "generic_symbolic",
        "uaf_static_pattern_confirmed": uaf_confirmed,
        "execution_path": execution_path,
        "is_cpp": is_cpp,
    }
    return harness, meta
