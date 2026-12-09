# Working privately

Bughunter is designed to be used on real, authorized engagements. Those engagements produce exactly the data that must **not** enter this public repository: target names, cookies, credentials, evidence, reports and client details.

This page describes the two-workspace model.

## The two workspaces

| Workspace | What it is | What it contains |
|-----------|------------|------------------|
| **Public repo** (`bughunter`) | The open-source project | Framework code, skills, tools, schemas, docs, tests |
| **Private workspace** | A separate clone/fork | The public code **plus** `engagement/`, `state.json`, `target_prompt.md`, results and evidence |

Keep them separate. A commit in the private workspace does not change the public repo unless you explicitly push that commit to it.

## What must never be committed

- `engagement/` — spider, mapping, evidence, findings, reports
- `state.json`, `state.json.bak`
- `target_prompt.md`, `target_prompt.generated.md`
- `results/`, `tasks/task-*`
- `engagement/.creds.sh`, any `.creds.sh`, `.env`
- browser state, cookies, `.playwright-mcp/`
- private keys, client names, unredacted screenshots, report text

The public `.gitignore` already lists most of these. That is a convenience, not a security boundary: a `git add -f`, a new filename, or a target name in a document can still leak.

## Enable the local guard

The repository ships a pre-commit hook that rejects staged engagement paths and credential patterns.

```bash
git config core.hooksPath .githooks
```

Run it manually too:

```bash
python3 tools/precommit_guard.py
```

It blocks the usual paths and high-confidence secret patterns. It does not understand context; review your diff as well.

## Publishing framework changes from a private workspace

Do not `git add -A` in a workspace that has engagement data. Copy only the framework files into a branch of the public repo.

```bash
# in the public repo, create a branch
git switch -c fix/skill-name

# copy only the files you changed, for example
cp ../private-bughunter/skills/idor/SKILL.md skills/idor/SKILL.md
cp ../private-bughunter/tools/example.py tools/example.py

git diff --stat
python3 tools/precommit_guard.py
python3 -m pytest -q tests
git add <specific files>
git commit -m "fix: describe the change"
```

If a change touches a target-specific artifact by accident, stop and remove it before committing. Do not rely on deleting it in a later commit.

## If something leaks

1. Rotate the credential or revoke access immediately.
2. Remove the file from the current tree and from git history (for example with `git filter-repo`).
3. Force-push the rewritten branch and tell collaborators to re-clone.
4. If a client or program is affected, follow their disclosure and notification rules.

A public repository is public the moment it is pushed. The local guard reduces accidents; it does not make a mistake reversible.
