---
name: project-make
description: Run and maintain project tasks through a Makefile across stacks (Go, Python, Docker, Ansible, Bash). Use when building, testing, linting, deploying, or when a project has no Makefile.
---

# Project make

Every project exposes the same targets in one root `Makefile`: `help`, `fmt`, `lint`, `test`, `build`, `up`, `down`, `deploy`, `clean`. Run `make <target>` instead of retyping raw commands.

## Detect the stack

| Marker | Stack | Default recipe |
|---|---|---|
| `go.mod` | Go | fmt: `gofmt -w .`; lint: `go vet ./...`; test: `go test ./...`; build: `go build ./...` |
| `pyproject.toml`, `requirements.txt` | Python | test: `pytest`; lint and fmt: `ruff` only if the project already uses it |
| `Dockerfile`, `compose.yaml` | Docker | build: `docker compose build`; up: `docker compose up -d`; down: `docker compose down` |
| `ansible.cfg`, `playbooks/` | Ansible | lint: `ansible-lint`; test: `ansible-playbook --syntax-check`; deploy: see rules |
| `*.sh` | Bash | lint: `shellcheck`; fmt: `shfmt -w` if installed |

## Rules

- Read the existing Makefile first. Reuse its targets; do not rename them.
- Add a missing target with the smallest recipe from the table. Check the tool exists (`command -v`) before using it.
- Mixed repos: prefix per-stack targets (`go-test`, `py-test`, `ansible-lint`) and let `test` depend on them.
- `deploy`, `clean`, and anything that deletes or pushes must require an explicit `CONFIRM=1`. Without it, print what would run and stop.
- Deleting: the bash tool allows `rm <file>` for one file inside the project. Directories, flags, globs and chains are refused, so `clean` targets remove named build outputs only, never variables or wildcards.
- Never echo environment values or secrets. Keep `.env` git-ignored.
- Compose config and env files stay out of Git; never commit `.env`.
- After editing a Makefile, run `make help` and the target you changed.
