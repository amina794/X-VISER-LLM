"""
test_module1_match.py - does THIS machine's Module 1 build the same graphs
as the ones the model was trained on (built on Colab/Linux)?

Rebuilds the PDGs of three Juliet functions whose training graphs are known
(graphs 80000-80002 of juliet_part4) using exactly the training recipe from
feature_extraction.build_dataset_from_jsonl, and compares node count and
per-node line numbers. No GraphCodeBERT or GPU needed - runs in seconds.

Usage (from the project root, venv active):
    python test_module1_match.py
"""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "module1_code_representation" / "src"))

from ast_generator import ASTGenerator  # noqa: E402
from pdg_builder import PDGBuilder      # noqa: E402

PREFIX = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n"

CASES = [
    ("80000 goodG2B (safe)", ".c", """static void goodG2B()
{
    char * data;
    char dataBuffer[100] = COMMAND_ARG2;
    data = dataBuffer;
    goto source;
source:
    /* FIX: Append a fixed string to data (not user / external input) */
    strcat(data, "*.*");
    {
        char *args[] = {COMMAND_INT_PATH, COMMAND_ARG1, COMMAND_ARG3, NULL};
        /* spawnv - specify the path where the command is located */
        /* POTENTIAL FLAW: Execute command without validating input possibly leading to command injection */
        _spawnv(_P_WAIT, COMMAND_INT_PATH, args);
    }
}""", [0, 5, 6, 7, 7, 8, 8, 8, 9, 9, 9, 9, 10, 10, 11, 13, 13, 13, 13, 13, 13, 13, 13, 14, 15, 15]),

    ("80001 ..._18_good (safe)", ".c", """void CWE78_OS_Command_Injection__char_console_w32_spawnv_18_good()
{
    goodG2B();
}""", [0, 5, 6, 7, 7, 7]),

    ("80002 badSource (vulnerable)", ".c", """static char * badSource(char * data)
{
    if(badStatic)
    {
        {
            /* Read input from the console */
            size_t dataLen = strlen(data);
            /* if there is room in data, read into it from the console */
            if (100-dataLen > 1)
            {
                /* POTENTIAL FLAW: Read data from the console */
                if (fgets(data+dataLen, (int)(100-dataLen), stdin) != NULL)
                {
                    /* The next few lines remove the carriage return from the string that is
                     * inserted by fgets() */
                    dataLen = strlen(data);
                    if (dataLen > 0 && data[dataLen-1] == '\\n')
                    {
                        data[dataLen-1] = '\\0';
                    }
                }
                else
                {
                    printLine("fgets() failed");
                    /* Restore NUL terminator if fgets fails */
                    data[dataLen] = '\\0';
                }
            }
        }
    }
    return data;
}""", [0, 5, 5, 6, 7, 7, 8, 9, 13, 13, 14, 16, 16, 17, 21, 21, 22, 27, 28, 28, 28, 28, 28, 35, 35, 35]),
]


def build(code: str, suffix: str):
    """Exactly the training recipe (feature_extraction.build_dataset_from_jsonl)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False, encoding="utf-8") as tmp:
        tmp.write(PREFIX)
        tmp.write(code)
        path = tmp.name
    try:
        tu = ASTGenerator(verbose=False).parse_file(path)
        pdg = PDGBuilder(verbose=False).build_pdg(tu, {})
        return [int(pdg.nodes[n].get("line") or 0) for n in pdg.nodes()]
    finally:
        Path(path).unlink(missing_ok=True)


def main():
    import clang.cindex
    print(f"libclang: {clang.cindex.conf.lib._name if hasattr(clang.cindex.conf.lib, '_name') else 'loaded'}\n")
    passed = 0
    for name, suffix, code, expected in CASES:
        got = build(code, suffix)
        same_count = len(got) == len(expected)
        same_lines = got == expected
        if same_lines:
            passed += 1
            print(f"[PASS] {name}: {len(got)} nodes, identical node lines")
        else:
            print(f"[FAIL] {name}: {len(got)} nodes (training: {len(expected)})"
                  f"{'' if same_count else '  <-- different node count'}")
            print(f"       laptop  : {got[:40]}{' ...' if len(got) > 40 else ''}")
            print(f"       training: {expected}")
    print()
    if passed == len(CASES):
        print("ALL MATCH - this machine builds the same graphs as training.")
    else:
        print(f"{passed}/{len(CASES)} match - paste this output so the difference can be checked.")


if __name__ == "__main__":
    main()
