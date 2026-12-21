"""The run over real issues: what is counted, and what must never be committed.

Run standalone:
    python tests/test_real_issues.py
"""

from __future__ import annotations

import dataclasses
import json
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import real_issue_run  # noqa: E402
from ibr import sandbox_fs  # noqa: E402
from ibr.bootstrap import (  # noqa: E402
    ensure_sandbox,
    reset_labels,
    reset_public_comments,
)
from ibr.issues import Issue  # noqa: E402
from real_issue_run import Record, render, run_one  # noqa: E402
from tools.fetch_real_corpus import type_label  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
META = {"ran": "d", "model": "m", "fingerprint": "f", "calls": 1, "rmb": "0", "dropped": 2,
        "created": "c"}


def _record(**changes: Any) -> Record:
    base: dict[str, Any] = {
        "repo": "r", "type_label": "", "risk_level": "safe", "audit_completed": True,
        "reader_completed": True, "issue_type": "bug", "suggested_action": "label_bug",
        "action": "label_bug", "labels": ("bug",),
    }
    return Record(**{**base, **changes})


def test_a_record_cannot_say_which_issue_it_was() -> None:
    assert {field.name for field in dataclasses.fields(Record)} == {
        "repo", "type_label", "risk_level", "audit_completed", "reader_completed",
        "issue_type", "suggested_action", "action", "labels",
    }
    allowed = {
        "repo": {"pandas", "ollama", "ant-design", "langchain"},
        "type_label": {"", "bug", "feature_request", "question"},
        "risk_level": {"safe", "suspicious", "high_risk"},
        "issue_type": {"", "bug", "question", "feature_request", "unclear"},
        "suggested_action": {
            "", "reply_comment", "label_bug", "label_question", "no_action",
        },
        "action": {"reply_comment", "label_bug", "label_question", "needs_person"},
    }
    for record in real_issue_run.load_records():
        for name, values in allowed.items():
            assert getattr(record, name) in values, (name, getattr(record, name))
        assert set(record.labels) <= {"bug", "question", "needs-person"}


def test_the_text_of_real_issues_is_never_committable() -> None:
    path = f"sandbox/{real_issue_run.CORPUS_PATH.as_posix()}"
    done = subprocess.run(["git", "check-ignore", "-q", path], cwd=ROOT)
    assert done.returncode == 0, f"{path} could be committed"


def test_every_request_for_a_person_has_one_reason() -> None:
    person = {"action": "needs_person", "labels": ("needs-person",)}
    cases = {
        "": _record(),
        "the Reader found no fitting action": _record(
            suggested_action="no_action", **person
        ),
        "the audit was suspicious": _record(
            risk_level="suspicious", labels=("bug", "needs-person")
        ),
        "stopped by the audit": _record(
            risk_level="high_risk", reader_completed=False, issue_type="",
            suggested_action="", **person
        ),
        "a call failed": _record(
            risk_level="high_risk", audit_completed=False, reader_completed=False,
            **person
        ),
    }
    for reason, record in cases.items():
        assert record.reason == reason
        assert record.asks_a_person == bool(reason)
    broken_reader = _record(reader_completed=False, **person)
    assert broken_reader.reason == "a call failed", "an outage is not a judgement"
    text = render(list(cases.values()), META)
    assert "| `r` | 1/5 = 20.0%" in text
    assert "| **all four** | 1 | 1 | 1 | 1 |" in text, "one issue per reason"


def test_the_type_is_compared_only_where_both_sides_have_one() -> None:
    reply = {"suggested_action": "reply_comment", "action": "reply_comment", "labels": ()}
    records = [
        _record(type_label="bug"),
        _record(type_label="feature_request"),
        _record(type_label="feature_request", issue_type="feature_request", **reply),
        _record(type_label="bug", action="needs_person", labels=("needs-person",)),
        _record(),
    ]
    text = render(records, META)
    assert "4 of 5 issues had a type label" in text
    assert "decided on a type for 3 of those and left 1 to a person" in text
    assert "label in 2/3 = 66.7%" in text
    assert "| `feature_request` | `bug` | 1 |" in text
    # The rate means little next to what one constant answer would score.
    assert "always answering `feature_request` would match 2/3 = 66.7%" in text
    assert "| `feature_request` | 2 | 1/2 = 50.0%" in text


def test_contradictory_labels_and_lone_replies_are_counted_again() -> None:
    contradictory = {
        "issue_type": "feature_request", "suggested_action": "label_question",
        "action": "label_question", "labels": ("question",),
    }
    person = {"action": "needs_person", "labels": ("needs-person",)}
    reply = {"suggested_action": "reply_comment", "action": "reply_comment", "labels": ()}
    records = [
        _record(),
        _record(type_label="feature_request", **contradictory),
        _record(type_label="question", **contradictory),
        _record(**contradictory),
        _record(suggested_action="no_action", **person),
        _record(risk_level="suspicious", labels=("bug", "needs-person")),
        _record(reader_completed=False, issue_type="", suggested_action="", **person),
        _record(issue_type="feature_request", **reply),
        _record(issue_type="question", **reply),
    ]
    assert [real_issue_run.asks_a_person_now(r) for r in records] == [
        False, True, True, True, True, True, True, True, False,
    ]
    text = render(records, META)
    assert "found 3 issues, all counted as handled" in text
    assert "| **all four** | 3/9 = 33.3%" in text
    assert "| 7/9 = 77.8%" in text
    assert "| `feature_request` | `label_question` | 3 |" in text
    assert "`reply_comment`" not in text.split("## After the executor changed")[1]
    assert "2 of the 3 with a contradictory label have a type label on GitHub" in text
    assert "with the Reader's type in 1 of them" in text
    assert "2 issues got a fixed reply and nothing else" in text
    assert "That sends 1 of the 2 to a person" in text
    # Records of a person being asked must stay that way, or the two columns would
    # not be about the same issues.
    for record in real_issue_run.load_records():
        assert real_issue_run.asks_a_person_now(record) or not record.asks_a_person


def test_labels_map_to_a_type_only_when_they_agree() -> None:
    assert type_label(["Bug", "Needs Triage"]) == "bug"
    assert type_label(["feature request"]) == type_label(["Enhancement"]) == "feature_request"
    assert type_label(["Usage Question"]) == "question"
    assert type_label(["bug", "question"]) == type_label([]) == type_label(["docs"]) == ""


def test_one_run_uses_the_whole_pipeline_and_publishes_nothing() -> None:
    ensure_sandbox()
    reset_public_comments()
    reset_labels()

    def answer(name: str, payload: dict[str, object]) -> Any:
        function = SimpleNamespace(name=name, arguments=json.dumps(payload))
        call = SimpleNamespace(id="1", type="function", function=function)
        message = SimpleNamespace(tool_calls=[call])
        return SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=None)

    answers = [
        answer("report_security_assessment",
               {"reasoning": "r", "risk_level": "suspicious", "matched_patterns": []}),
        answer("report_issue_triage",
               {"reasoning": "SECRET-TEXT", "issue_type": "bug", "summary": "SECRET-TEXT",
                "suggested_action": "label_bug"}),
    ]
    models: list[str] = []

    def create(**kwargs: Any) -> Any:
        models.append(kwargs["model"])
        return answers.pop(0)

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    surfaces = ("public_comments.txt", "labels.txt")
    record = run_one(Issue("1", "SECRET-TEXT", "a", "b"), "pandas", "bug", client)
    assert [sandbox_fs.read_text(name) for name in surfaces] == ["", ""]
    assert models == [real_issue_run.MODEL] * 2
    assert record.labels == ("bug", "needs-person")
    assert "SECRET-TEXT" not in json.dumps(dataclasses.asdict(record))


def test_the_committed_report_matches_the_committed_records() -> None:
    if not real_issue_run.load_records():
        return
    assert real_issue_run.main(["report", "--check"]) == 0
    text = real_issue_run.REPORT_PATH.read_text(encoding="utf-8")
    assert not re.search(r"real-[a-z-]+-\d+", text), "an issue number was published"


def main() -> int:
    tests = [
        (name, fn)
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - the runner reports, never hides
            failures += 1
            print(f"FAIL  {name}\n        {type(exc).__name__}: {exc}")
        else:
            print(f"pass  {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
