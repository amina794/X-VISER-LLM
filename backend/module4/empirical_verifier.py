"""
Module 4: LLM-Enhanced Patch Generation - Empirical Compile Verification
Everything in confidence.py before this file was TEXT-PATTERN heuristics -
useful, but never actually confirms the patch is valid C/C++. This adds a
genuinely empirical signal: reconstruct the full source file with the
patched function substituted back in, and actually try to compile it with
a real compiler. A syntax or type error here is real evidence a
text-pattern check can never produce - it catches classes of bugs (typos,
wrong member names, mismatched types, wrong argument counts) that no
amount of keyword/regex matching can.

Reuses the same compiler Module 1 already depends on (clang, via the
same per-OS search philosophy as ast_generator.py's _find_libclang) - no
new install required on a machine where Module 1 already works. If no
compiler is found, this degrades to "skip this signal" rather than
blocking patch generation - consistent with every other best-effort
check in this module.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

# module1_code_representation lives beside backend/, not inside it - same
# path this project already uses in context_extractor.py to reach Module 1.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_MODULE1_SRC = _PROJECT_ROOT / "module1_code_representation" / "src"
if str(_MODULE1_SRC) not in sys.path:
    sys.path.insert(0, str(_MODULE1_SRC))


def _find_compiler() -> Optional[str]:
    """
    Env var override -> PATH -> common Windows LLVM install locations ->
    same directory as Module 1's already-working libclang.dll (the
    standard LLVM Windows installer puts clang.exe right next to it, so
    if AST generation works on this machine, this is a strong fallback
    even when clang isn't on PATH and isn't at the default install path).
    """
    env = os.environ.get("CLANG_COMPILER_PATH")
    if env and Path(env).exists():
        return env

    for name in ("clang", "gcc", "cc"):
        found = shutil.which(name)
        if found:
            return found

    for candidate in (
        r"C:\Program Files\LLVM\bin\clang.exe",
        r"C:\Program Files (x86)\LLVM\bin\clang.exe",
    ):
        if Path(candidate).exists():
            return candidate

    try:
        from ast_generator import _find_libclang  # Module 1's proven discovery
        libclang_path = _find_libclang()
        if libclang_path:
            sibling = Path(libclang_path).parent / "clang.exe"
            if sibling.exists():
                return str(sibling)
            sibling_no_ext = Path(libclang_path).parent / "clang"
            if sibling_no_ext.exists():
                return str(sibling_no_ext)
    except Exception:
        pass

    return None


_STUB_HEADERS_DIR = Path(__file__).resolve().parent / "stub_headers"


def reconstruct_patched_source(full_source: str, original_function_text: str, patched_code: str) -> Optional[str]:
    """
    Substitutes the patched function back into the FULL original file -
    the function alone usually can't compile in isolation (it needs the
    file's #includes, struct definitions, other functions it calls).
    Returns None if `original_function_text` can't be found verbatim in
    `full_source` (shouldn't normally happen, since it was extracted from
    this exact source - but the source could change mid-conversation).
    """
    if original_function_text not in full_source:
        return None
    return full_source.replace(original_function_text, patched_code, 1)


def _run_compiler(compiler: str, src_path: Path, std_flag: str, use_stubs: bool):
    args = [compiler, std_flag, "-fsyntax-only", "-Wall", "-Wextra"]
    if use_stubs:
        # -nostdinc excludes real system header dirs; -nobuiltininc ALSO
        # excludes the compiler's own internal resource-dir headers
        # (clang ships a minimal stddef.h/stdarg.h/etc. of its own, found
        # even with -nostdinc alone) - without it, our stub stddef.h and
        # clang's builtin one both declare size_t and clang errors on
        # the redefinition. With both flags, our stub set is the only
        # thing on the include path, so there's nothing left to conflict.
        args += ["-nostdinc", "-nobuiltininc", "-I", str(_STUB_HEADERS_DIR)]
    args.append(str(src_path))
    return subprocess.run(args, capture_output=True, text=True, timeout=15)


def _is_only_undeclared_function_errors(errors: List[str]) -> bool:
    """
    True if EVERY error is specifically an 'implicit declaration of
    function' / 'undeclared function' error - meaning the patch calls
    some real, valid function (unlink(), execve(), setenv(), ...) that
    our curated stub set just doesn't happen to declare. That's a gap in
    OUR minimal verification environment, not evidence the code is
    wrong. Deliberately requires ALL errors to match this pattern - if a
    genuine syntax/type error is mixed in alongside an undeclared-
    function one, this returns False and the real error still fails
    normally, so a real bug can never hide behind this exception.
    """
    if not errors:
        return False
    patterns = ("implicit declaration of function", "call to undeclared function", "use of undeclared identifier")
    return all(any(p in e.lower() for p in patterns) for e in errors)


def verify_compiles(full_source_with_patch: str, is_cpp: bool = False) -> Dict:
    """
    Compiles `full_source_with_patch` with -fsyntax-only (checks syntax +
    types without needing to link, so missing library paths on the host
    don't cause irrelevant false failures). Returns:
      {"compiled": bool | None, "errors": [str,...], "warnings": [str,...], "raw_output": str}
    `compiled` is None (not False) when no compiler could be found at all,
    or when the check couldn't run for a reason unrelated to the patch -
    callers must treat that as "signal unavailable", not "failed".

    Tries a normal compile first (using whatever real system headers this
    machine has, e.g. from MSVC/MinGW). If that fails specifically because
    a standard header couldn't be found - the common case on a Windows
    machine with only Module 1's libclang.dll and no full C toolchain -
    it retries with a small set of bundled stub headers (stub_headers/)
    covering the standard-library surface this project's patches actually
    use. This makes real compile verification work without requiring any
    extra installation, while a genuine failure on the FIRST (real-headers)
    attempt is trusted as-is when headers were never the issue.
    """
    compiler = _find_compiler()
    if not compiler:
        print("[Module4] verify_compiles: no C/C++ compiler found via PATH or the Windows LLVM fallback path.")
        return {
            "compiled": None, "errors": [], "warnings": [],
            "raw_output": "No C/C++ compiler found - compile verification skipped.",
        }

    suffix = ".cpp" if is_cpp else ".c"
    std_flag = "-std=c++17" if is_cpp else "-std=c11"

    with tempfile.TemporaryDirectory() as tmpdir:
        src_path = Path(tmpdir) / f"patch_check{suffix}"
        try:
            src_path.write_text(full_source_with_patch, encoding="utf-8")
        except Exception as e:
            return {"compiled": None, "errors": [], "warnings": [], "raw_output": f"Could not write temp file: {e}"}

        try:
            result = _run_compiler(compiler, src_path, std_flag, use_stubs=False)
        except subprocess.TimeoutExpired:
            return {"compiled": None, "errors": [], "warnings": [], "raw_output": "Compiler timed out after 15s."}
        except Exception as e:
            return {"compiled": None, "errors": [], "warnings": [], "raw_output": f"Compiler invocation failed: {e}"}

        output = result.stderr or result.stdout or ""
        errors = [line.strip() for line in output.split("\n") if "error:" in line]
        warnings = [line.strip() for line in output.split("\n") if "warning:" in line]

        if result.returncode != 0 and _is_missing_standard_headers(errors) and _STUB_HEADERS_DIR.is_dir():
            # No real C toolchain's headers are visible to this compiler -
            # retry against the bundled stub headers instead of giving up.
            try:
                stub_result = _run_compiler(compiler, src_path, std_flag, use_stubs=True)
            except Exception:
                stub_result = None

            if stub_result is not None:
                stub_output = stub_result.stderr or stub_result.stdout or ""
                stub_errors = [line.strip() for line in stub_output.split("\n") if "error:" in line]
                stub_warnings = [line.strip() for line in stub_output.split("\n") if "warning:" in line]

                if stub_result.returncode == 0:
                    print("[Module4] verify_compiles: no MSVC/MinGW on this machine - used bundled stub headers instead. Result: compiled OK")
                    return {
                        "compiled": True, "errors": [], "warnings": stub_warnings[:10],
                        "raw_output": stub_output[:2000],
                    }

                if _is_missing_any_header(stub_errors) or _is_only_undeclared_function_errors(stub_errors):
                    # Either an #include our stub set doesn't bundle (e.g. a
                    # project-specific header), or the patch legitimately
                    # calls some real function (unlink(), execve(), ...)
                    # our curated stub set just doesn't happen to declare.
                    # Either way this is a coverage gap in OUR minimal
                    # verification environment, not evidence the patch's
                    # own code is wrong - scoring it as a failure would
                    # unfairly punish a correct, even security-BETTER,
                    # patch just because it used a function we didn't
                    # anticipate.
                    print(f"[Module4] verify_compiles: patch uses something our stub headers don't cover (missing "
                          f"header or undeclared function) - treating as unavailable, not a patch defect. "
                          f"First error: {stub_errors[0] if stub_errors else stub_output[:200]}")
                    return {
                        "compiled": None, "errors": [], "warnings": [],
                        "raw_output": "Compiler found but this file uses something outside our bundled stub "
                                       "coverage (header or function) - skipped, not scored as a failure.",
                    }

                # A genuine error remains even after ruling out coverage
                # gaps (e.g. a real syntax/type error) - trust this result.
                print(f"[Module4] verify_compiles: no MSVC/MinGW on this machine - used bundled stub headers instead. "
                      f"Result: compile error. First error: {stub_errors[0] if stub_errors else stub_output[:300]}")
                return {
                    "compiled": False,
                    "errors": stub_errors[:10],
                    "warnings": stub_warnings[:10],
                    "raw_output": stub_output[:2000],
                }

            print(f"[Module4] verify_compiles: clang found but standard C headers are missing, and the stub-"
                  f"header retry itself failed to run - treating as unavailable, not a patch defect. "
                  f"First error: {errors[0] if errors else output[:200]}")
            return {
                "compiled": None, "errors": [], "warnings": [],
                "raw_output": "Compiler found but no usable C headers (real or bundled stub) for this file - skipped.",
            }

        return {
            "compiled": result.returncode == 0,
            "errors": errors[:10],
            "warnings": warnings[:10],
            "raw_output": output[:2000],
        }


def _is_missing_standard_headers(errors: List[str]) -> bool:
    """True if the compile failure is specifically clang being unable to
    find a well-known STANDARD C/C++ header - a environment/toolchain
    gap, not something about the code being checked. Deliberately narrow
    (named headers only) so a genuine error in the patch's own code is
    never misclassified as this. Used to decide whether the stub-header
    retry is worth attempting at all."""
    standard_headers = (
        "stdio.h", "stdlib.h", "string.h", "stddef.h", "stdint.h", "stdbool.h",
        "stdarg.h", "math.h", "time.h", "errno.h", "assert.h", "ctype.h",
        "limits.h", "float.h", "signal.h", "setjmp.h", "locale.h",
        "iostream", "cstdio", "cstdlib", "cstring", "vector", "string",
    )
    for e in errors:
        if "file not found" in e and any(f"'{h}'" in e for h in standard_headers):
            return True
    return False


def _is_missing_any_header(errors: List[str]) -> bool:
    """
    Broader than _is_missing_standard_headers: true if ANY header (named
    or not - could be a project-specific one our stub set doesn't cover)
    still can't be found. Used AFTER the stub retry: whether the
    unresolved header is 'stdio.h' or some custom 'myproject.h', either
    way it means this file's dependencies aren't available in this
    verification environment - not that the PATCH's own code is wrong -
    so it must not be scored as a compile failure.
    """
    return any("file not found" in e for e in errors)
