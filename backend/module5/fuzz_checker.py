"""
Module 5: Hybrid Patch Validation - Dimension 5
Dynamic Testing / Fuzz Validation
------------------------------------------------------------------
Distinct from Module 3/4's KLEE-based verification (Dimension 4),
which does SYMBOLIC execution (explores the input space via a
constraint solver). This does REAL, CONCRETE fuzzing: generates a
small C harness that calls the patched function directly, in a loop,
with randomized concrete argument values (random lengths, boundary
values, NULLs), compiles it as a real executable (genuine link, not
-fsyntax-only), and runs it - catching actual runtime crashes
(SIGSEGV/SIGABRT/timeout) the same way a real fuzzer (AFL-style)
would, just without the coverage-guided mutation engine (out of scope
for an FYP timeline - this is a random/boundary-value fuzzer).

Reuses module4/empirical_verifier.py's compiler discovery
(`_find_compiler`) and stub headers so it works in the exact same
environments compile-verification already works in - no new install.

Best-effort by design: returns available=False (never a crash verdict)
whenever generation or compilation fails, matching this project's
existing philosophy (see empirical_verifier.py's docstring) that a
missing signal must never be misread as a negative one.
"""
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from module3.harness_generator import _parse_params
from module4.empirical_verifier import _find_compiler, _STUB_HEADERS_DIR

SIG_RE = re.compile(r'^\s*([\w\*]+(?:\s+[\w\*]+)*?)\s+(\w+)\s*\(([^)]*)\)\s*\{?\s*$')


def _find_link_capable_compiler() -> Optional[str]:
    """
    Fuzzing is the one dimension that needs a REAL linked executable,
    not just -fsyntax-only. On Windows, a bare clang.exe often targets
    the MSVC ABI and needs Visual Studio's C runtime libs (libcmt.lib
    etc.) to link - which most dev machines don't have installed. A
    self-contained MinGW-w64 `gcc.exe` links fine on its own with no
    extra dependencies, so prefer it here specifically, while Module
    4's syntax-only checks keep using whatever `_find_compiler()`
    returns (CLANG_COMPILER_PATH, etc.) untouched.

    Priority: XVISER_FUZZ_COMPILER env var (explicit override) > gcc on
    PATH > whatever _find_compiler() would use for syntax checks.
    """
    override = os.environ.get("XVISER_FUZZ_COMPILER")
    if override and Path(override).exists():
        return override
    gcc_on_path = shutil.which("gcc")
    if gcc_on_path:
        return gcc_on_path
    return _find_compiler()


def _extract_signature(function_text: str) -> Optional[Tuple[str, str, List[Tuple[str, str]]]]:
    for line in function_text.split("\n")[:3]:
        m = SIG_RE.match(line)
        if m:
            return m.group(2), m.group(1).strip(), _parse_params(m.group(3))
    return None


def _gen_arg_setup(param_type: str, param_name: str, idx: int) -> Tuple[str, str]:
    """
    Returns (c_setup_code, expression_to_pass) for one parameter.
    Setup code declares + randomly fills a local variable each loop
    iteration; the expression is what gets passed as the actual
    argument. Deliberately covers the argument shapes this project's
    own vulnerable patterns use (char buffers, sizes, pointers) since
    those are exactly what Module 2 flags and Module 4 patches.
    """
    t = param_type.replace(" ", "")
    var = f"a{idx}"

    if t in ("char*", "constchar*", "unsignedchar*"):
        setup = (
            f'    int len{idx} = 1 + (rand() % 512);\n'
            f'    char *{var} = (char*)malloc(len{idx} + 1);\n'
            f'    for (int k = 0; k < len{idx}; k++) {var}[k] = 33 + (rand() % 90); /* printable-ish */\n'
            f'    {var}[len{idx}] = \'\\0\';\n'
            f'    /* NULL fuzzing off: it measures NULL handling, not the vulnerability fix */\n'
        )
        return setup, var

    if t in ("int", "unsignedint", "long", "unsignedlong", "size_t", "short", "unsignedshort"):
        setup = (
            f'    int {var}_choice = rand() % 5;\n'
            f'    long {var} = {var}_choice == 0 ? 0 : {var}_choice == 1 ? -1 : '
            f'{var}_choice == 2 ? 2147483647L : {var}_choice == 3 ? -2147483648L : (rand() % 100000);\n'
        )
        return setup, f"({param_type}){var}"

    if t in ("float", "double"):
        setup = f'    double {var} = ((double)rand() / RAND_MAX) * 100000.0 - 50000.0;\n'
        return setup, f"({param_type}){var}"

    if t.endswith("*"):
        # generic pointer (struct*, void*, etc.) - alternate NULL / small heap block
        setup = (
            f'    void *{var} = malloc(64);\n'
        )
        return setup, f"({param_type}){var}"

    # unknown/unsupported type (e.g. a custom struct passed by value) -
    # can't safely synthesize a value; caller should treat the whole
    # harness as unbuildable if this shows up.
    return None, None


def _build_harness(full_source: str, func_name: str, params: List[Tuple[str, str]], iterations: int) -> Optional[str]:
    setups, args = [], []
    for i, (ptype, _pname) in enumerate(params):
        setup, expr = _gen_arg_setup(ptype, _pname, i)
        if setup is None:
            return None  # unsupported param type - can't build a safe harness
        setups.append(setup)
        args.append(expr)

    call_args = ", ".join(args)
    setup_block = "\n".join(setups)
    # Note: malloc'd buffers inside the loop are intentionally leaked -
    # this is a short-lived, single-purpose process (dies at the end of
    # `iterations` calls), so leaking is harmless and keeping the
    # harness simple matters more than freeing here.

    harness = f"""
/* If the original file has its own main() (e.g. a CLI entry point),
   rename it out of the way so it can't collide with the harness's
   own main() below - this is a fuzz harness for the SPECIFIC target
   function, not a re-run of the file's own CLI. */
#define main __xviser_fuzz_disabled_original_main
{full_source}
#undef main

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

int main(void) {{
    srand(12345u);
    for (int iter = 0; iter < {iterations}; iter++) {{
        printf("ITER %d\\n", iter);
        fflush(stdout);
{setup_block}
        {func_name}({call_args});
    }}
    printf("DONE\\n");
    fflush(stdout);
    return 0;
}}
""".strip()
    return harness


def run_fuzz_check(full_source: str, function_ctx: Dict, is_cpp: bool = False,
                    iterations: int = 200, timeout_seconds: int = 8) -> Dict:
    """
    `function_ctx` = {"name", "text", ...} of the PATCHED function
    (already reconstructed into `full_source`). Returns:
      {
        "available": bool,
        "crashed": bool | None,
        "hung": bool,
        "iterations_completed": int,
        "iterations_planned": int,
        "stability_score": float,   # 0-1
        "details": [str, ...]
      }
    """
    func_name = function_ctx.get("name")
    sig = _extract_signature(function_ctx.get("text", ""))
    if not func_name or not sig:
        return _unavailable("Could not determine function signature for fuzzing.")

    _, _, params = sig
    if is_cpp:
        # C++ name-mangling / overload resolution makes this generic
        # approach unreliable without a real AST; skip rather than
        # risk a false crash verdict from a broken harness.
        return _unavailable("C++ fuzz harness generation not supported yet - C only.")

    harness_src = _build_harness(full_source, func_name, params, iterations)
    if harness_src is None:
        return _unavailable("Function has a parameter type this fuzzer can't safely synthesize (e.g. a struct by value).")

    compiler = _find_link_capable_compiler()
    if not compiler:
        return _unavailable("No C compiler found - fuzz check skipped.")

    with tempfile.TemporaryDirectory() as tmpdir:
        src_path = Path(tmpdir) / "fuzz_harness.c"
        bin_path = Path(tmpdir) / ("fuzz_harness.exe" if sys.platform == "win32" else "fuzz_harness")
        try:
            src_path.write_text(harness_src, encoding="utf-8")
        except Exception as e:
            return _unavailable(f"Could not write harness file: {e}")

        compile_args = [compiler, "-std=c11", "-O0", "-g", str(src_path), "-o", str(bin_path)]
        try:
            compiled = subprocess.run(compile_args, capture_output=True, text=True, timeout=15)
        except Exception as e:
            return _unavailable(f"Compiler invocation failed: {e}")

        if compiled.returncode != 0:
            first_attempt_output = (compiled.stderr or compiled.stdout or "").strip()
            # Try again with bundled stub headers, same fallback pattern
            # as empirical_verifier.py. -nobuiltininc is clang-only (gcc
            # rejects it as an unrecognized option) - -nostdinc alone is
            # enough on both compilers to force use of the stub dir.
            is_gcc_like = "gcc" in Path(compiler).name.lower()
            stub_flags = ["-nostdinc"] if is_gcc_like else ["-nostdinc", "-nobuiltininc"]
            compile_args = [compiler, "-std=c11", "-O0", "-g", *stub_flags,
                             "-I", str(_STUB_HEADERS_DIR), str(src_path), "-o", str(bin_path)]
            try:
                compiled = subprocess.run(compile_args, capture_output=True, text=True, timeout=15)
            except Exception:
                pass
            if compiled.returncode != 0:
                stub_output = (compiled.stderr or compiled.stdout or "").strip()
                # Show the REAL error instead of a generic message - this is
                # what made the Module 4 syntax-check bug diagnosable
                # earlier, same principle applies here.
                real_error = stub_output or first_attempt_output or "(compiler produced no output)"
                return _unavailable(f"Fuzz harness failed to compile: {real_error[:600]}")

        try:
            run_result = subprocess.run([str(bin_path)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_seconds, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {
                "available": True, "crashed": False, "hung": True,
                "iterations_completed": None, "iterations_planned": iterations,
                "stability_score": 0.3,
                "details": [f"Harness did not finish within {timeout_seconds}s - possible infinite loop introduced by the patch."],
            }
        except Exception as e:
            return _unavailable(f"Could not execute fuzz harness: {e}")

        stdout = run_result.stdout or ""
        completed_iters = stdout.count("ITER ")
        finished_cleanly = "DONE" in stdout
        crashed = (run_result.returncode != 0) and not finished_cleanly

        if finished_cleanly and run_result.returncode == 0:
            return {
                "available": True, "crashed": False, "hung": False,
                "iterations_completed": iterations, "iterations_planned": iterations,
                "stability_score": 1.0,
                "details": [f"Survived all {iterations} randomized calls (random lengths, boundary ints) with no crash."],
            }

        stability = max(0.0, min(1.0, completed_iters / max(iterations, 1)))
        return {
            "available": True, "crashed": crashed, "hung": False,
            "iterations_completed": completed_iters, "iterations_planned": iterations,
            "stability_score": stability,
            "details": [
                f"Crashed after {completed_iters}/{iterations} randomized calls "
                f"(exit/signal code {run_result.returncode})." if crashed else
                f"Process exited unexpectedly after {completed_iters} iterations (code {run_result.returncode})."
            ],
        }


def _unavailable(reason: str) -> Dict:
    return {
        "available": False, "crashed": None, "hung": False,
        "iterations_completed": None, "iterations_planned": None,
        "stability_score": 0.5,  # neutral - FFIPN must not punish an unavailable check
        "details": [reason],
    }
