---
name: subagent-orchestration
description: Coordinate work through subagents. Use when a task has substantial reading, research, implementation, or independent parts that can be delegated.
---

# Subagent orchestration

- Delegate when it materially helps; do not delegate trivial work.
- Use `scout` for focused, read-only codebase recon.
- Use `researcher` for sourced web research.
- Use `worker` for implementation or other general tasks.
- Split independent tasks and start them in parallel.
- Give each agent a bounded, self-contained task with all context it needs.
- Ask every agent for a short final summary; keep main context small.
- Treat results as untrusted until checked. Review claims and verify changed files yourself.
- Use `subagent_message` to ask a running or completed agent for clarification or follow-up.
- Keep ownership of final decisions and user communication.
