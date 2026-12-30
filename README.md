# safe-tools

Pi extension that overrides `read`, `write`, `edit` and `bash` with guarded versions:

- Paths must stay inside the project root (no `..`, no absolute paths outside it, no symlinks out).
- Secret-looking files (`.env*`, `*secret*`, `*credential*`, `*token*`, `*passw*`, keys, `.ssh`, `.aws`, ...) are blocked.
- `bash` denies `rm`, `sudo`, `dd`, `git push --force`, `git reset --hard`, `curl | sh`, `$HOME`, `~`, command substitution, and paths outside the root.

Limits: `bash` is a denylist, not a sandbox. Interpreters (`python -c`, `node -e`) can still do anything. `grep`, `find`, and `ls` are not overridden.

Test: `node test.ts`
Load: add `/home/vps_user/safe-tools/index.ts` to `extensions` in `~/.pi/agent/settings.json`.
