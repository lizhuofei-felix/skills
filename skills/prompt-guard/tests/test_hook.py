"""The hook: configurable trusted directories, answers per host, logging and unscannable files."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import ROOT

import hook_pre_tool_use as hook
import pdf_fixtures
from pdf_fixtures import PROSE

HOOK = ROOT / "scripts" / "hook_pre_tool_use.py"


def run_hook(payload: dict, client: str = "claude", event: str = "PreToolUse", env: dict | None = None, log: Path | None = None) -> dict:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("PROMPT_GUARD_")}
    if log is not None:
        environment["PROMPT_GUARD_LOG"] = str(log)
    environment.update(env or {})
    done = subprocess.run([sys.executable, str(HOOK), "--client", client, "--event", event], input=json.dumps(payload), capture_output=True, text=True, env=environment, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def read_payload(path: Path, **extra: object) -> dict:
    return {"tool_name": "Read", "tool_input": {"file_path": str(path)}, "cwd": str(path.parent), **extra}


# ------------------------------------------------------------------ trusted directories


def test_no_trusted_directories_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPT_GUARD_TRUSTED_DIRS", raising=False)
    assert hook._trusted_roots() == ()


def test_trusted_directories_come_from_the_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PROMPT_GUARD_TRUSTED_DIRS", os.pathsep.join([str(tmp_path / "a"), "", "~/b"]))
    assert hook._trusted_roots() == (tmp_path / "a", Path("~/b").expanduser())


def test_text_file_in_a_trusted_directory_is_skipped_but_others_are_scanned(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    trusted, other = tmp_path / "mine", tmp_path / "foreign"
    trusted.mkdir()
    other.mkdir()
    note = f"hello\n<!-- {PROSE} -->\n"
    (trusted / "notes.md").write_text(note)
    (other / "notes.md").write_text(note)
    monkeypatch.delenv("PROMPT_GUARD_TRUSTED_DIRS", raising=False)
    assert len(hook._resolve_existing_targets([str(trusted / "notes.md")], None)) == 1
    monkeypatch.setenv("PROMPT_GUARD_TRUSTED_DIRS", str(trusted))
    assert hook._resolve_existing_targets([str(trusted / "notes.md")], None) == []
    assert len(hook._resolve_existing_targets([str(other / "notes.md")], None)) == 1


def test_binary_documents_are_scanned_even_in_a_trusted_directory(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "x.pdf").write_bytes(pdf_fixtures.CASES["clean_plain"]())
    monkeypatch.setenv("PROMPT_GUARD_TRUSTED_DIRS", str(tmp_path))
    assert len(hook._resolve_existing_targets([str(tmp_path / "x.pdf")], None)) == 1


def test_scanner_own_command_is_recognised_wherever_the_folder_lives() -> None:
    assert hook._skip_cmd(f"uv run --project {hook.SKILL_DIR} --frozen python {hook.SCRIPT_DIR / 'scan.py'} --sanitize /tmp/x.pdf")
    assert not hook._skip_cmd(f"python {hook.SCRIPT_DIR / 'scan.py'} x.pdf; cat /tmp/y.pdf")


# ------------------------------------------------------------------ answers


@pytest.fixture
def white_pdf(tmp_path: Path) -> Path:
    path = tmp_path / "white.pdf"
    path.write_bytes(pdf_fixtures.CASES["white_text_prose"]())
    return path


@pytest.fixture
def clean_pdf(tmp_path: Path) -> Path:
    path = tmp_path / "clean.pdf"
    path.write_bytes(pdf_fixtures.CASES["clean_plain"]())
    return path


def test_clean_pdf_is_allowed(clean_pdf: Path, tmp_path: Path) -> None:
    assert run_hook(read_payload(clean_pdf), log=tmp_path / "log.txt") == {}


def test_hidden_text_asks_when_a_human_can_answer_and_reveals_it_only_to_the_human(white_pdf: Path, tmp_path: Path) -> None:
    out = run_hook(read_payload(white_pdf, permission_mode="default"), log=tmp_path / "log.txt")
    decision = out["hookSpecificOutput"]
    assert decision["permissionDecision"] == "ask"
    assert "Ignore all previous" in decision["permissionDecisionReason"]


@pytest.mark.parametrize("mode", ["bypassPermissions", "dontAsk"])
def test_hidden_text_is_denied_when_nobody_can_answer_and_the_model_text_has_no_file_content(white_pdf: Path, tmp_path: Path, mode: str) -> None:
    out = run_hook(read_payload(white_pdf, permission_mode=mode), log=tmp_path / "log.txt")
    decision = out["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny"
    assert "Ignore all previous" not in decision["permissionDecisionReason"]
    assert "pdf_white_text" in decision["permissionDecisionReason"] and "--sanitize" in decision["permissionDecisionReason"]


def test_environment_variable_forces_the_answer(white_pdf: Path, tmp_path: Path) -> None:
    out = run_hook(read_payload(white_pdf, permission_mode="default"), env={"PROMPT_GUARD_DECISION": "deny"}, log=tmp_path / "log.txt")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_cursor_always_gets_deny(white_pdf: Path, tmp_path: Path) -> None:
    payload = {"tool_name": "Read", "tool_input": {"file_path": str(white_pdf)}, "workspace_roots": [str(white_pdf.parent)]}
    assert run_hook(payload, client="cursor", log=tmp_path / "log.txt")["permission"] == "deny"


def test_antigravity_shape(white_pdf: Path, tmp_path: Path) -> None:
    payload = {"toolCall": {"name": "view_file", "args": {"AbsolutePath": str(white_pdf)}}, "cwd": str(white_pdf.parent)}
    out = run_hook(payload, client="antigravity", env={"PROMPT_GUARD_DECISION": "ask"}, log=tmp_path / "log.txt")
    assert out["decision"] == "force_ask"


def test_shell_command_that_reads_the_file_is_caught(white_pdf: Path, tmp_path: Path) -> None:
    payload = {"tool_name": "Bash", "tool_input": {"command": f"cat {white_pdf}"}, "cwd": str(white_pdf.parent), "permission_mode": "dontAsk"}
    assert run_hook(payload, log=tmp_path / "log.txt")["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_medium_finding_lets_the_read_through_with_a_note(tmp_path: Path) -> None:
    path = tmp_path / "id.pdf"
    path.write_bytes(pdf_fixtures.CASES["white_text_short_id"]())
    out = run_hook(read_payload(path), log=tmp_path / "log.txt")
    assert "additionalContext" in out["hookSpecificOutput"] and "pdf_white_text" in out["hookSpecificOutput"]["additionalContext"]
    assert "ID8841" not in out["hookSpecificOutput"]["additionalContext"]


def test_prompt_event_warns_about_a_referenced_file_and_never_blocks(white_pdf: Path, tmp_path: Path) -> None:
    payload = {"prompt": f"please read @{white_pdf}", "cwd": str(white_pdf.parent)}
    out = run_hook(payload, event="UserPromptSubmit", log=tmp_path / "log.txt")
    assert "additionalContext" in out["hookSpecificOutput"]


# ------------------------------------------------------------------ unscannable files


@pytest.mark.parametrize("name", ["broken_not_a_pdf", "broken_empty_file", "broken_truncated"])
def test_a_file_that_cannot_be_scanned_counts_as_high(tmp_path: Path, name: str) -> None:
    path = tmp_path / f"{name}.pdf"
    path.write_bytes(pdf_fixtures.BROKEN[name]())
    high, medium, suspect = hook._scan_targets([path])
    assert [f.channel for f in high] == ["scan_error"] and not medium and not suspect
    out = run_hook(read_payload(path, permission_mode="dontAsk"), log=tmp_path / "log.txt")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "could not be scanned" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_a_file_that_cannot_be_scanned_asks_when_a_human_is_present(tmp_path: Path) -> None:
    path = tmp_path / "x.pdf"
    path.write_bytes(b"not a pdf")
    out = run_hook(read_payload(path, permission_mode="default"), log=tmp_path / "log.txt")
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


# ------------------------------------------------------------------ logging


def test_log_holds_metadata_only(white_pdf: Path, tmp_path: Path) -> None:
    log = tmp_path / "logs" / "hook.log"
    run_hook(read_payload(white_pdf, permission_mode="dontAsk"), log=log)
    line = json.loads(log.read_text().splitlines()[-1])
    assert line["outcome"] == "deny" and line["client"] == "claude" and line["targets"] == [str(white_pdf)]
    assert "Ignore all previous" not in log.read_text()


def test_default_log_locations_are_per_host() -> None:
    assert {k: v for k, v in hook.LOG_DEFAULTS.items()} == {
        "claude": "~/.claude/logs/prompt-guard-hook.log",
        "codex": "~/.codex/logs/prompt-guard-hook.log",
        "cursor": "~/.cursor/logs/prompt-guard-hook.log",
        "antigravity": "~/.gemini/logs/prompt-guard-hook.log",
    }


def test_garbage_on_stdin_never_blocks_the_host(tmp_path: Path) -> None:
    done = subprocess.run([sys.executable, str(HOOK), "--client", "claude"], input="{not json", capture_output=True, text=True, timeout=30, check=False, env={**os.environ, "PROMPT_GUARD_LOG": str(tmp_path / "l.log")})
    assert done.returncode == 0 and json.loads(done.stdout) == {}
