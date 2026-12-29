# Repository instructions

- Follow [development conventions](docs/conventions.md). Apply the repository's
  [Go style](.agents/skills/go-style/SKILL.md) and
  [Go architecture](.agents/skills/go-architecture/SKILL.md) where relevant.
- Run focused tests while working, then the local checks in conventions before
  completing a Go change. Report actual results and checks that could not run.
- Keep documentation with its owning subject. Update operating instructions
  when defaults, state, deployment or recovery behavior changes.
- Preserve state, rollback and cancellation contracts. A passing static check
  does not replace behavior tests or the documented deployment verification.

## Shared Go skills

Use a substantive `<package>.go` for new or restructured multi-file packages
and `cmd/<command>/main.go` for commands. Keep project-specific rules here. The two Go
skills in this repository are the source for the other Go projects.
Run `python .agents/sync_go_skills.py` to compare sibling checkouts or
append repository names to select a subset. Exit codes are 0 for agreement,
1 for drift and 2 for an invalid checkout or local conflict. Use `--write`
to copy just the two skills after reviewing the differences. No Git history
is changed. These commands are only needed for cross-project maintenance.
