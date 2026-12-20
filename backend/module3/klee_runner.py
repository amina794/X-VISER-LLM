"""
Module 3: Exploit Validation - KLEE Runner
-------------------------------------------
Orchestrates Docker calls to compile a harness to LLVM bitcode using the
toolchain bundled inside the official `klee/klee` Docker image, run KLEE
symbolic execution on it, and (for confirmed crashes) natively replay the
concrete counterexample for independent confirmation.
"""
import subprocess
import shutil
import uuid
from pathlib import Path

DOCKER_IMAGE = "klee/klee"
WORKSPACE_ROOT = Path(__file__).resolve().parent / "klee_workspace"

_klee_include_cache = None

SIGNAL_NAMES = {
    4: "SIGILL (illegal instruction)",
    6: "SIGABRT (abort)",
    7: "SIGBUS (bus error)",
    8: "SIGFPE (arithmetic error)",
    11: "SIGSEGV (segmentation fault)",
}


def _run_docker(args, timeout=60):
    """Runs a docker command, returns (success, stdout, stderr)."""
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout
        )
        return result.returncode == 0, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return False, "", "Docker command timed out"
    except FileNotFoundError:
        return False, "", "Docker is not installed or not on PATH"


def _discover_klee_include():
    """Locates klee/klee.h inside the Docker image once, and caches the
    include directory to pass to clang."""
    global _klee_include_cache
    if _klee_include_cache:
        return _klee_include_cache

    ok, out, err = _run_docker([
        "docker", "run", "--rm", DOCKER_IMAGE,
        "bash", "-c", "find / -name klee.h 2>/dev/null | head -1"
    ], timeout=30)

    if ok and out.strip():
        header_path = out.strip()
        include_dir = str(Path(header_path).parent.parent)
        _klee_include_cache = include_dir
        return include_dir

    return None


def compile_and_run(harness_code, workspace_name, max_time_seconds=30, is_cpp=False):
    """
    Writes harness_code to a fresh workspace folder, compiles it to LLVM
    bitcode inside the klee/klee container (using clang++ for C++ sources,
    clang for C), then runs KLEE on it.
    """
    workspace = WORKSPACE_ROOT / f"{workspace_name}_{uuid.uuid4().hex[:6]}"
    workspace.mkdir(parents=True, exist_ok=True)

    ext = "cpp" if is_cpp else "c"
    harness_filename = f"harness.{ext}"
    harness_path = workspace / harness_filename
    harness_path.write_text(harness_code, encoding="utf-8")

    include_dir = _discover_klee_include()
    include_flag = f"-I {include_dir}" if include_dir else ""

    workspace_str = str(workspace)
    compiler = "clang++" if is_cpp else "clang"
    std_flag = "-std=c++11" if is_cpp else ""

    compile_cmd = (
        f"{compiler} {include_flag} {std_flag} -emit-llvm -g -c -O0 -Xclang -disable-O0-optnone "
        f"-o /work/harness.bc /work/{harness_filename}"
    )
    ok, out, err = _run_docker([
        "docker", "run", "--rm",
        "-v", f"{workspace_str}:/work",
        DOCKER_IMAGE, "bash", "-c", compile_cmd
    ], timeout=60)

    if not ok:
        return {
            "success": False,
            "workspace": workspace,
            "error": "Compilation to LLVM bitcode failed",
            "compile_log": err or out,
            "klee_log": "",
        }

    klee_cmd = (
        f"klee --libc=uclibc --posix-runtime "
        f"--output-dir=/work/klee-out --exit-on-error "
        f"--max-time={max_time_seconds} /work/harness.bc "
        f"-sym-stdin 64 -sym-args 0 2 64"
    )
    ok2, out2, err2 = _run_docker([
        "docker", "run", "--rm",
        "-v", f"{workspace_str}:/work",
        DOCKER_IMAGE, "bash", "-c", klee_cmd
    ], timeout=max_time_seconds + 30)

    klee_out_dir = workspace / "klee-out"

    return {
        "success": klee_out_dir.exists(),
        "workspace": workspace,
        "error": "" if klee_out_dir.exists() else "KLEE did not produce output",
        "compile_log": out,
        "klee_log": out2 + err2,
        "is_cpp": is_cpp,
    }


def dump_ktest(workspace, ktest_filename):
    """Runs ktest-tool inside the container to dump a .ktest file as text."""
    workspace_str = str(workspace)
    ok, out, err = _run_docker([
        "docker", "run", "--rm",
        "-v", f"{workspace_str}:/work",
        DOCKER_IMAGE, "bash", "-c",
        f"ktest-tool /work/klee-out/{ktest_filename}"
    ], timeout=30)
    return out if ok else ""


def native_replay(workspace, ktest_filename, is_cpp=False):
    """
    Compiles harness NATIVELY (not to bitcode) linked against KLEE's own
    libkleeRuntest, then replays the exact concrete counterexample KLEE
    found on real, compiled code - an independent, non-symbolic
    confirmation of the finding.
    """
    workspace_str = str(workspace)
    ext = "cpp" if is_cpp else "c"
    compiler = "clang++" if is_cpp else "clang"

    script = (
        "INCDIR=$(find / -name klee.h 2>/dev/null | head -1 | xargs dirname | xargs dirname); "
        "LIBDIR=$(find / -name 'libkleeRuntest.so' 2>/dev/null | head -1 | xargs dirname); "
        "if [ -z \"$INCDIR\" ] || [ -z \"$LIBDIR\" ]; then echo REPLAY_SKIPPED:paths_not_found; exit 0; fi; "
        f"sed 's/klee_warning([^)]*);//' /work/harness.{ext} > /work/harness_replay.{ext}; "
        f"{compiler} -I \"$INCDIR\" -L \"$LIBDIR\" -Wl,-rpath,\"$LIBDIR\" "
        f"-o /work/native_replay /work/harness_replay.{ext} -lkleeRuntest 2>/work/replay_compile.log; "
        "COMPILE_STATUS=$?; "
        "if [ $COMPILE_STATUS -ne 0 ]; then echo REPLAY_COMPILE_FAILED; cat /work/replay_compile.log; exit 0; fi; "
        f"KTEST_FILE=/work/klee-out/{ktest_filename} /work/native_replay; "
        "echo NATIVE_EXIT_CODE:$?"
    )

    ok, out, err = _run_docker([
        "docker", "run", "--rm",
        "-v", f"{workspace_str}:/work",
        DOCKER_IMAGE, "bash", "-c", script
    ], timeout=40)

    combined = out + err

    if "REPLAY_SKIPPED" in combined:
        return "Dynamic replay skipped: could not locate KLEE's runtime library inside the container."
    if "REPLAY_COMPILE_FAILED" in combined:
        return f"Dynamic replay skipped: native compile failed ({combined[:200]})"

    match = None
    for line in combined.splitlines():
        if line.startswith("NATIVE_EXIT_CODE:"):
            match = line.split(":")[1].strip()

    if match is None:
        return "Dynamic replay inconclusive: could not determine exit status."

    exit_code = int(match)
    if exit_code >= 128:
        sig = exit_code - 128
        sig_name = SIGNAL_NAMES.get(sig, f"signal {sig}")
        return f"Crash observed: program terminated by {sig_name} when replayed natively with KLEE's concrete input (real, non-symbolic execution)."
    elif exit_code != 0:
        return f"Program exited with non-zero status {exit_code} when replayed natively (no crash signal, but abnormal exit)."
    else:
        return "Program ran to completion without crashing when replayed natively with this concrete input."


def cleanup_workspace(workspace):
    """Removes the temporary workspace folder after analysis."""
    try:
        shutil.rmtree(workspace, ignore_errors=True)
    except Exception:
        pass
