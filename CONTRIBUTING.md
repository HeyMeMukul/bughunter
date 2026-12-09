# Contributing to Bughunter

Thanks for taking the time to contribute. Bughunter is an open-source security testing framework; the best contributions make it safer, clearer or more useful for authorized work.

## Ways to contribute

- **Bug reports** — a reproducible defect in the framework, tools, docs or adapters.
- **Skills** — a new vulnerability methodology with an oracle and negative-result rules.
- **Tests** — fixtures that prove a gate, oracle, scope decision or evidence path.
- **Harness adapters** — Claude Code, Codex, Gemini, Cursor, Aider or another runtime.
- **Documentation** — installation, credentials, troubleshooting, examples.
- **Performance** — fewer requests, less context, faster preflight.

## Before you start

- Open an issue for a large change so we can agree on the shape.
- Do not include real target data, credentials, cookies, client evidence or personal information in an issue, fixture or example.
- Security vulnerabilities in Bughunter itself: follow [`SECURITY.md`](SECURITY.md), not a public issue.
- By contributing, you agree that your contribution is licensed under the project's MIT license.

## Development setup

```bash
git clone https://github.com/HeyMeMukul/bughunter.git
cd bughunter
python3 -m pip install -r requirements-dev.txt
python3 -m pip install --user websockets
./setup.sh --preflight
```

## Checks before a pull request

```bash
python3 -m pytest -q tests
python3 tools/schema_check.py
python3 tools/kb/cli.py verify --json
python3 tools/skill_lint.py skills
bash -n setup.sh
python3 -m compileall -q tools
```

If you changed a skill, add or update its tests and the negative-result rules. If you changed a schema, update the fixture and `python3 tools/schema_check.py`. If you changed a network tool, keep the scope gate and request caps intact.

## Style

- Python: standard library first, type hints where the file already uses them, no new heavy dependencies.
- Shell: `set -euo pipefail`, quote paths, no silent `sudo`.
- Markdown: short sections, real commands, no placeholder claims.
- Commits: one logical change per commit, present tense, explain the why.

## Working with target data

Never commit engagement artifacts to this repository. That includes `engagement/`, `state.json`, `target_prompt.md`, `results/`, task files, credentials, cookies, client names and unredacted evidence.

- Keep live engagements in a private clone or fork.
- Enable the local guard: `git config core.hooksPath .githooks`.
- Read [`docs/PRIVATE_WORKSPACES.md`](docs/PRIVATE_WORKSPACES.md).

If a secret reaches a commit, rotate it and rewrite history. Deleting it in a later commit is not enough.

## Pull request checklist

- [ ] The change is scoped and described.
- [ ] Tests pass locally.
- [ ] No secrets, target data or personal information.
- [ ] Scope, rate limits and stop conditions are preserved.
- [ ] Docs or examples are updated.
- [ ] The contribution is MIT licensed.

## Code of conduct

By participating, you agree to the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
