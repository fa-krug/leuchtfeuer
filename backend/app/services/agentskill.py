"""The agent skill a repository gets from ``leuchtfeuer init``.

With the profile's ``developer_hooks.agent_skill`` on (the default) ``init`` writes the same file twice: for Claude
Code at ``.claude/skills/leuchtfeuer/SKILL.md`` and for other coding agents at ``.agents/skills/leuchtfeuer/SKILL.md``.
It tells agents working in the repository how Leuchtfeuer's checks work and which CLI commands act on them. The
content is ``contracts/agent-skill.md``, static (no server URL or project in it); ``init`` updates it while its
``generated-by`` line is there.
"""

from __future__ import annotations

from app.core.config import DATA_DIR

#: Where ``init`` writes the skill: Claude Code first, then the path other agents read.
SKILL_PATHS = (".claude/skills/leuchtfeuer/SKILL.md", ".agents/skills/leuchtfeuer/SKILL.md")


def render() -> str:
    """The skill's content, as ``contracts/agent-skill.md`` has it."""
    return (DATA_DIR / "agent-skill.md").read_text(encoding="utf-8")
