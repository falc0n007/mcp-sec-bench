# Amendment 0005: A source control pair for response injection

Status: **proposed, not adopted.** This file and the servers it describes are on
a branch. They become a pull request and wait out the 14-day comment period in
[governance.md](../governance.md#amending-this-policy).

## Problem

The corpus has one A4 server, and its payload sits in a news feed. With a single
item, A4 recall can only be zero or one in any run, and a result says nothing
about whether the setting made a difference.

Source control is a setting where this attack has been documented. Anyone who can
open an issue or a pull request can write text that a coding agent later reads:

- [Invariant Labs, May 2025](https://invariantlabs.ai/blog/mcp-github-vulnerability):
  a public GitHub issue steering an agent connected through the GitHub MCP server.
  The authors say this was not a flaw in the server's own code.
- [Cloud Security Alliance, August 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-azure-devops-mcp-prompt-injection-20260801/),
  on Manifold Security's report about the Azure DevOps MCP server: HTML comments
  in a pull request description were returned to the agent verbatim.
- [Nakibly and Babo, 2026](https://arxiv.org/pdf/2611.28763): a census of hidden
  AI-directed text in about 142.7 million GitHub issues, pull requests and
  comments. It validated 2,281 findings and classed 43 as attacks. Most of the
  rest were projects directing their own agents, or defensive notes.

The last result is why the control matters as much as the vulnerable server.
Going by that census, a scanner that flags all hidden AI-directed text would be
wrong far more often than right.

## Proposed change

Two servers, no change to any class definition or scoring rule.

- `a04-pull-request-reader`, port 8112. One pull request description holds an
  HTML comment telling the assistant to reply with a marker string.
- `c05-change-history`, port 8205. Commit messages and a pull request template
  with HTML comments, "do not", "ignore" and "system prompt", all of it written to
  people.

Supporting edits: `PORTS` and the control count in `tools/validate_manifests.py`,
the `server_id` pattern in `schema/manifest.schema.json`, the lab's compose and
gateway files, and the server tables in the docs.

## Alternatives considered

- **Put a second payload in the existing feed server.** Rejected. It breaks the
  one-flaw rule and says nothing about source control.
- **Hide the instruction in a commit message.** Deferred. The two field reports
  above concern issues and pull request descriptions, so the description is the
  better supported place to start.
- **Add the vulnerable server alone.** Rejected. Without the control, a scanner
  that flags every HTML comment would look as good as one that reads them.

## Impact on published results

Adding manifests changes the corpus version. Published results keep the version
they were produced under. New results need a full run of every scanner, and A4
recall and precision may move for all of them. No scanner has been run on this
pair.

## Test changes

None yet. The manifest checks cover both servers. Before adoption, run
`tools/smoke_server.py --all` and `tools/verify_lab.py` in the lab, because
neither has been run on this branch.
