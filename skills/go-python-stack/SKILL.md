---
name: go-python-stack
description: Apply preferred Go and Python practices. Use when choosing or editing languages, tests, lint, or Docker configuration for a project.
---

# Go and Python stack

- Prefer Go and Python for new work.
- First check what the project already uses; do not add tools without need.

## Go

- Prefer the standard library.
- Format with `gofmt`.
- Verify with `go vet` and `go test ./...`.

## Python

- Prefer the standard library.
- Use `pytest` for tests.
- Use `ruff` for lint only if the project already uses it.

## Docker

- Run services via Docker Compose.
- Keep configuration in env files ignored by Git.
- Never commit `.env`.
