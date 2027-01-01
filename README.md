# safe-tools

Pi extension that overrides `read`, `write`, `edit` and `bash` with guarded versions:

- Paths must stay inside the project root (no `..`, no symlinks out).
- `/tmp` is scratch (read and write).
- `~/.pi/agent` is read-only, except `~/.pi/agent/git/github.com/kevinjelnl/pi-safe-tools/`, which is writable.
- Inside that checkout, `guard.ts`, `index.ts` and `test.ts` are locked: the agent can read them but not write them, and bash cannot change them through write commands or interpreters.
- `~/.pi/agent/sessions/` is blocked for reads and writes (session history can hold pasted secrets).
- Credential-like names under `~/.pi/agent` are blocked for reads and writes: `auth.json`, `trust.json`, `*token*`, `*credential*`, `*secret*`, `*.key`.
- Secret-looking files are blocked: `.env*` (except `.example`, `.sample`, `.template`), `*secret*`, `*credential*`, `*token*`, `*passw*`, keys, `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.safe-tools.json`.
- Unknown named variables (`$X` with no assignment in the command and none in the environment) are refused. Positionals (`$1`), `$@`, and `for` loop variables pass.
- `bash` denies `rm` on directories or with flags/globs, `sudo`, `su`, `dd`, `mkfs`, `eval`, `git push --force`, `git reset --hard`, `git clean`, `curl | sh`, recursive chmod/chown, and `$(`, `${`, `$'...'`, `$"..."`. Prose-sensitive words only count in command position.
- Quoted text with spaces and no path, dot-file or secret marker is treated as prose and not checked. Commit messages (`-m`, `-am`, `--message`) are never checked.
- Before commit/push: staged changes are checked (or the whole tree for `git add -A`, `git add .`, `commit -a`) for secret file names and key shapes (private key headers, AWS keys, GitHub tokens, `sk-` keys, `token`/`password` with real values). The repo is the last `cd` or `git -C` target.
- Per-repo allowlist `.safe-tools.json` in the repo root: `{"allow": ["honcho/.env.example", "keep/*.pem"]}`. Entries are exact paths or globs that skip the name rules only. The agent cannot read or write this file; edit it by hand.

Limits: `bash` is a denylist, not a sandbox. Interpreters (`python -c`, `node -e`, `awk`) can still do anything the OS user can do, including writing the locked files if they reach them without a name or path the checks see. Locking by name does not stop the agent's user from running `chmod`; OS-level protection needs a separate owner for the guard files. `grep`, `find`, and `ls` are not overridden.

Test: `npm test`
