"""Applies this update to your phishing-triage folder. In VS Code, open this file and click the play button (top right).

Put the unzipped `update-4` folder INSIDE your phishing-triage folder first. The script copies the new files over the old
ones. It never touches .env, .git, your inbox emails, your cases or your cache, and it refuses to write outside the project.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = HERE / "files"
REPO = HERE.parent
PROTECTED_TOP = {".env", ".git", "cases", "cases-demo", ".cache", ".venv"}


def main() -> int:
    if not ((REPO / "phishtriage").is_dir() and (REPO / "config").is_dir()):
        print("This does not look like the phishing-triage folder.")
        print("Drag the whole 'update-4' folder into the phishing-triage folder (next to 'phishtriage' and 'config'), then run this again.")
        return 1
    added = replaced = unchanged = 0
    for src in sorted(FILES.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(FILES)
        dest = (REPO / rel).resolve()
        if REPO.resolve() not in dest.parents:
            print("refusing to write outside the project:", rel)
            return 1
        if rel.parts[0] in PROTECTED_TOP or (rel.parts[0] == "inbox" and rel.name != ".gitkeep"):
            continue
        if dest.exists() and dest.read_bytes() == src.read_bytes():
            unchanged += 1
            continue
        existed = dest.exists()
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        replaced, added = replaced + existed, added + (not existed)
        print(("replaced " if existed else "added    ") + str(rel))
    print(f"\nDone: {added} added, {replaced} replaced, {unchanged} already up to date.")
    print("Now delete the 'update-4' folder, then run the task '2. Run the tests'. It should end with: 160 passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
