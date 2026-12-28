from __future__ import annotations

import io

from agent_autofill import star_hint


class TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_verified_success_marks_once_and_hints_on_stderr(monkeypatch, tmp_path):
    monkeypatch.setattr(star_hint.Path, "home", lambda: tmp_path)
    stderr = TTY()

    assert star_hint.note_verified_success("login", stderr) is True
    assert "Star Agent Autofill on GitHub:" in stderr.getvalue()
    assert star_hint.note_verified_success("otp", stderr) is False
    assert stderr.getvalue().count("Star Agent Autofill on GitHub:") == 1
    assert (tmp_path / ".agent-autofill" / "star-hint-v1").exists()


def test_marker_is_written_without_stdout_protocol_noise(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(star_hint.Path, "home", lambda: tmp_path)

    assert star_hint.mark_verified_success("otp") is True
    assert capsys.readouterr().out == ""
    assert star_hint.mark_verified_success("otp") is False
    assert capsys.readouterr().out == ""
