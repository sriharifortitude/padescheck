"""Check that the README's examples are what padescheck prints.

    python3 scripts/check_readme.py PADESCHECK

Each fenced block in README.md that starts with "$ padescheck" is run in testdata/examples,
whose files the examples name. The lines shown must be the lines printed; a line "..."
stands for any number of lines left out.
"""

import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def blocks(text: str):
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        if lines[i].startswith("```") and i + 1 < len(lines) and lines[i + 1].startswith("$ padescheck"):
            j = i + 1
            while not lines[j].startswith("```"):
                j += 1
            yield lines[i + 1], lines[i + 2:j]
            i = j
        i += 1


def matches(shown: list[str], printed: list[str]) -> bool:
    if "..." not in shown:
        return shown == printed
    k = shown.index("...")
    head, tail = shown[:k], shown[k + 1:]
    return printed[:len(head)] == head and (not tail or printed[-len(tail):] == tail) and len(printed) >= len(head) + len(tail)


def main() -> int:
    binary = Path(sys.argv[1])
    if not binary.exists() and binary.with_suffix(".exe").exists():
        binary = binary.with_suffix(".exe")
    found = list(blocks((ROOT / "README.md").read_text(encoding="utf-8")))
    if not found:
        sys.exit("no examples found in README.md")
    failed = 0
    for command, shown in found:
        args = shlex.split(command[2:])[1:]
        out = subprocess.run([str(binary.resolve()), *args], capture_output=True, text=True, encoding="utf-8",
                             cwd=ROOT / "testdata" / "examples")
        printed = out.stdout.rstrip("\n").split("\n")
        if matches(shown, printed):
            print(f"{command[:70]}: matches")
        else:
            failed += 1
            print(f"{command}: differs; printed:\n" + "\n".join(printed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
