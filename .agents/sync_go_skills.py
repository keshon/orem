"""Check sibling repositories against OREM's Go skills. Use --write to sync clean copies."""
import argparse
import subprocess
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent
TARGETS = ("datastore", "gektor", "melodix", "pixelita", "server-domme")
SKILLS = ("go-style", "go-architecture")


def sync(root, names, write=False):
    changes = []
    for skill in SKILLS:
        relative = Path(".agents", "skills", skill, "SKILL.md")
        content = (root / relative).read_text(encoding="utf-8")
        if not content.startswith(f"---\nname: {skill}\n") or "\n---\n" not in content:
            raise ValueError(f"Invalid source: {relative}")
        for name in names:
            repo = root.parent / name
            target = repo / relative
            if not (repo / ".git").exists() or not (repo / "go.mod").is_file():
                raise ValueError(f"Missing Go checkout: {repo}")
            if target.resolve() != target:
                raise ValueError(f"Unexpected symlink: {target}")
            if target.exists() and target.read_text(encoding="utf-8") == content:
                continue
            print(f"{name}: {relative}")
            if write:
                status = subprocess.check_output(
                    ["git", "-C", str(repo), "status", "--porcelain", "--", relative.as_posix()]
                )
                if status:
                    raise ValueError(f"Local changes in {target}. Review them before syncing.")
            changes.append((target, content))
    if write:
        for target, content in changes:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content.encode("utf-8"))
    return 1 if changes and not write else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Update the two Go skills only")
    parser.add_argument("repos", nargs="*", help="Sibling names, default all: " + ", ".join(TARGETS))
    args = parser.parse_args()
    if set(args.repos) - set(TARGETS):
        parser.error("Unknown repository")
    try:
        raise SystemExit(sync(SOURCE, args.repos or TARGETS, args.write))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
