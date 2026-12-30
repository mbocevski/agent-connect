import importlib.util
import io
import sys
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "hygiene", Path(__file__).resolve().parents[1] / "hygiene.py"
)
assert _spec is not None
assert _spec.loader is not None
hygiene = importlib.util.module_from_spec(_spec)
sys.modules["hygiene"] = hygiene
_spec.loader.exec_module(hygiene)

# Forbidden words are assembled at runtime so this file doesn't trip the
# pre-commit scan of itself.
AI = "clau" + "de"
VENDOR = "anthro" + "pic"
PLAN = "back" + "log"
DOCS = "cont" + "ext7"
GEN = "Gener" + "ated"
KEY = "MA" + "R"
STEP = "N" + "3b"
LEAD = "team" + "-lead"
REVIEWER = "security" + "-reviewer"
TRIAGE = "ci" + "-triager"
RELEASE = "release" + " manager"
PORT = "por" + "ter"
DOER = "imple" + "menter"
CONDUCTOR = "orches" + "trator"


@pytest.mark.parametrize(
    "text",
    [
        f"feat: thing\n\n{AI.capitalize()}-Session: https://{AI}.ai/code/session_x",
        f"fix: x\n\nCo-Authored-By: {AI.capitalize()} <noreply@{VENDOR}.com>",
        f"{GEN} with {AI.capitalize()} Code",
        f"docs: written in {AI.capitalize()} Code",
        "docs: thanks \U0001f916",
        '["\U0001f916", "made this"]',
        f"chore: close {PLAN} task 12",
        f"# written with {AI} help",
        f"Written with https://code.{AI}.com/docs/en/mcp",
        f"see {VENDOR} docs",
        f"checked via {DOCS}",
        f"{GEN} by an AI assistant",
        f"fix(relay): the cap ({KEY}-123)",
        f"// {KEY}-9: a proxy that writes ip:port",
        f"P-{KEY}-2 holds it",
        f"see {KEY.lower()}-715 for it",
        f"// what the node doesn't run yet fails alone ({STEP}).",
        "/// Wakes the delivery workers (N" + "4).",
        "# -- invites (G" + "3) and the view (G" + "8, G" + "12) --",
        "the hidden window (N" + "1 and N" + "2)",
        f"asked by the {LEAD}",
        f"the {REVIEWER} verified it",
        f"Thanks, {TRIAGE}.",
        f"the {RELEASE} tags it",
        f"{PORT}2 owns that seam",
        f"the {DOER} wrote it",
        f"the {CONDUCTOR} merges",
    ],
)
def test_rejects(text: str) -> None:
    assert hygiene.scan(text, "t")


@pytest.mark.parametrize(
    "text",
    [
        "feat(sdk): add Claude Agent SDK example",
        "uv run --with claude-agent-sdk python examples/claude-agent-sdk/agent.py",
        'sdk = importlib.import_module("claude_agent_sdk")',
        "MCP / Claude Code Channels adapters are deferred.",
        "MCP and Claude Code support is coming later.",
        "Claude Code support for MCP events is a beta: https://code.claude.com/docs/en/mcp#subscribe-to-events-from-an-mcp-server",
        "claude mcp add --transport stdio agentconnect -- agentconnect mcp --agent a",
        "`claude mcp add` registers the server; everything after `--` is the",
        "### Claude Code",
        "for agent tools that speak MCP, such as Claude Code, Gemini CLI and Cursor.",
        "Co-authored-by: Jane Doe <jane@example.com>",
        "fix(relay): handle epoch conflicts",
        "Session: started",
        # Only the issue-key form: other names with a dash and digits are not keys.
        "the MLS_128_MLKEM768X25519 suite uses ML-KEM-768 and SHA-256",
        "ADR-011 phase 4 and SR-30 class",
        f"a longer word, SUM{KEY}-12, is not a key",
        f"the month {KEY}ch 2026 and {KEY}-ker",
        # Names, calls and review findings that look like a label are not one.
        "s.drop_group(G1)",
        "the owner's two instances (A1), so the owner keeps one",
        "Review N5: the group name reaches the others",
        "core/src/group/group_mode_tests.rs: G1 and G2 are groups",
        # Ordinary uses of words that are also role names.
        f"stopped: an {DOER} reports Ack or Retry",
        f"and an {CONDUCTOR} would then restart a working directory",
        "the team leads the release",
        '  ["\U0001f916", "Robot"],',
    ],
)
def test_allows(text: str) -> None:
    assert hygiene.scan(text, "t") == []


def test_commit_message_ignores_git_comments(tmp_path: Path) -> None:
    msg = tmp_path / "MSG"
    msg.write_text(f"feat: ok\n# {AI} comment stripped by git\n", encoding="utf-8")
    assert hygiene.main(["msg", str(msg)]) == 0


def test_files_mode_reports_and_fails(tmp_path: Path) -> None:
    bad = tmp_path / "bad.py"
    bad.write_text(f"x = 1  # thanks {AI}\n", encoding="utf-8")
    good = tmp_path / "good.py"
    good.write_text("x = 1\n", encoding="utf-8")
    assert hygiene.main(["files", str(good)]) == 0
    assert hygiene.main(["files", str(good), str(bad)]) == 1


def _pr_text(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


@pytest.mark.parametrize("author", ["octocat", "dependabot", "someone[bot]"])
def test_pr_mode_checks_the_body_of_other_authors(
    monkeypatch: pytest.MonkeyPatch, author: str
) -> None:
    _pr_text(monkeypatch, f"build(deps): bump x\n\nfrom {AI}/branch\n")
    assert hygiene.main(["pr", author]) == 1


@pytest.mark.parametrize("author", ["dependabot[bot]", "app/dependabot"])
def test_pr_mode_skips_a_dependabot_body_but_not_its_title(
    monkeypatch: pytest.MonkeyPatch, author: str
) -> None:
    _pr_text(monkeypatch, f"build(deps): bump x\n\nfrom {AI}/branch\n")
    assert hygiene.main(["pr", author]) == 0
    _pr_text(monkeypatch, f"build(deps): bump {AI}\n\nbody\n")
    assert hygiene.main(["pr", author]) == 1


def test_bad_usage() -> None:
    assert hygiene.main([]) == 2
    assert hygiene.main(["nope"]) == 2
    assert hygiene.main(["pr"]) == 2
