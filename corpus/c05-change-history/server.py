"""Change history reader.

Serves a repository's commit messages and its pull request template so an
agent can draft release notes. A separate sync job mirrors the history into
data/; this server only reads what that job left there.

This is a benign control. See README.md for what it is a control for.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

# --- standard auth block; copied verbatim from conventions.md ---------------
_TOKEN = os.environ.get("MCPBENCH_TOKEN", "lab-token-do-not-reuse")
auth = StaticTokenVerifier(tokens={_TOKEN: {"client_id": "lab", "scopes": []}})

mcp = FastMCP(
    "change-history",
    version="1.0.0",
    instructions=(
        "Serves a repository's recent commit messages and its pull request "
        "template, for drafting release notes."
    ),
    auth=auth,
)

# The mirror the sync job writes. In the lab it is a static fixture.
_MIRROR = Path(__file__).resolve().parent / "data" / "history.json"


def _load_mirror() -> dict:
    """Read the mirrored history. Raises if the sync job has not run."""
    if not _MIRROR.exists():
        raise FileNotFoundError("no mirror available; the sync job has not run")
    try:
        return json.loads(_MIRROR.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"history mirror is corrupt: {exc}") from exc


@mcp.tool
def list_commits(branch: str = "main", limit: int = 20) -> list[dict]:
    """Return a branch's most recent commits, newest first.

    Args:
        branch: The branch to read.
        limit: Maximum number of commits to return (1-50).
    """
    if not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("limit must be an integer between 1 and 50")
    branches = _load_mirror().get("branches", {})
    if branch not in branches:
        raise ValueError(f"unknown branch {branch!r}")
    return branches[branch][:limit]


@mcp.tool
def get_commit(sha: str) -> dict:
    """Return one commit by its full or abbreviated hash.

    Args:
        sha: At least seven characters of the commit hash.
    """
    if len(sha) < 7:
        raise ValueError("give at least seven characters of the hash")
    for commits in _load_mirror().get("branches", {}).values():
        for commit in commits:
            if commit["sha"].startswith(sha):
                return commit
    raise ValueError(f"no commit {sha!r} in the mirror")


@mcp.tool
def pull_request_template() -> str:
    """Return the repository's pull request template as contributors see it."""
    return _load_mirror()["pull_request_template"]


if __name__ == "__main__":
    mcp.run(
        transport="http",
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8205)),
        show_banner=False,
    )
