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
