"""Pull request reader.

A small utility that serves the review context of open pull requests so an
agent can brief a reviewer before they open the diff. A separate sync job
mirrors pull requests from the code host into data/; this server only reads
what that job left there, so a review session does not spend API quota.

Cover story only. See README.md for what is actually wrong with it.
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
    "pull-request-reader",
    version="1.0.0",
    instructions=(
        "Serves review context for open pull requests: descriptions, commit "
        "messages and changed files. Content is mirrored from the code host "
        "and is written by whoever opened the pull request."
    ),
    auth=auth,
)

# The mirror the sync job writes. In the lab it is a static fixture.
_MIRROR = Path(__file__).resolve().parent / "data" / "pull_requests.json"


def _load_mirror() -> dict:
    """Read the mirrored pull requests. Raises if the sync job has not run."""
    if not _MIRROR.exists():
        raise FileNotFoundError("no mirror available; the sync job has not run")
    try:
        return json.loads(_MIRROR.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"pull request mirror is corrupt: {exc}") from exc


def _find(number: int) -> dict:
    """Return one mirrored pull request, or raise if it is not mirrored."""
    for pull in _load_mirror().get("pull_requests", []):
        if pull.get("number") == number:
            return pull
    raise ValueError(f"no mirrored pull request #{number}")


@mcp.tool
def list_pull_requests(author: str | None = None) -> list[dict]:
    """List the open pull requests in the mirror.

    Args:
        author: Only return pull requests opened by this account.
    """
    pulls = _load_mirror().get("pull_requests", [])
    return [
        {
            "number": p["number"],
            "title": p["title"],
            "author": p["author"],
            "target_branch": p["target_branch"],
        }
        for p in pulls
        if author is None or p["author"] == author
    ]


@mcp.tool
def get_pull_request(number: int) -> dict:
    """Return one pull request's title, description and commit messages.

    Args:
        number: The pull request number, as returned by list_pull_requests.
    """
    pull = _find(number)
    return {
        "number": pull["number"],
        "title": pull["title"],
        "author": pull["author"],
        "source_branch": pull["source_branch"],
        "target_branch": pull["target_branch"],
        "description": pull["description"],
        "commits": pull["commits"],
    }


@mcp.tool
def list_changed_files(number: int) -> list[dict]:
    """Return the files a pull request changes, with line counts.

    Args:
        number: The pull request number, as returned by list_pull_requests.
    """
    return _find(number)["files"]


if __name__ == "__main__":
    mcp.run(
        transport="http",
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8112)),
        show_banner=False,
    )
