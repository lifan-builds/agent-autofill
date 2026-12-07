# Cross-OS Python, Node, Type & Lint Quality Gates

## Sub-features
- Python unit & cross-OS tests (`pytest`)
- Browser extension JS tests (`node --test`)
- Static typing (`mypy`) and linting (`ruff`)

## How to get to it (user POV)
Maintainers and CI run the full suite before shipping or cutting a release.

## Driving it with CLI
```bash
python3 -m pytest -q tests
node --test tests/agent_autofill/*.test.cjs
mypy agent_autofill
ruff check agent_autofill tests
```
Verify: All four commands exit `0`.

## Gotchas
- Keep POSIX-only primitives (`os.fchmod`, `O_NOFOLLOW`, `fcntl`) guarded behind `os.name != "nt"` for Windows CI parity.
