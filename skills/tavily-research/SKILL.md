---
name: tavily-research
description: Verify factual claims about libraries, APIs, versions, and errors with sourced web research. Use before answering these questions from memory.
---

# Tavily research

- Ground facts about libraries, APIs, versions, and errors with `web_search` before answering from memory.
- Write concise, search-like queries under 400 characters.
- Use `time_range` when freshness matters.
- Search first; then use `web_fetch` on the best 1–3 URLs for details.
- Cite the URLs used in the answer.
