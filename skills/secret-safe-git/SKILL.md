---
name: secret-safe-git
description: Prevent credentials from entering Git history. Use before any git add, commit, or push, and whenever staged changes may contain secrets.
---

# Secret-safe Git

Before any `git add`, `git commit`, or `git push`:

1. List staged files (for example, `git diff --cached --name-only`).
2. Scan staged diffs for credentials, keys, tokens, private keys, and `.env` files (for example, `git diff --cached`). Check untracked files before staging, too.
3. Do not stage or publish secrets or `.env` files.

Safe-tools blocks commit and push automatically when it finds secrets. If blocked:

- Never bypass the block: no `--no-verify`, environment tricks, or other workarounds.
- Remove the secret from Git history; do not leave it in an earlier commit.
- Tell the user to rotate the exposed credential.
