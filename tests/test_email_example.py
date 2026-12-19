"""The email example keeps the property it exists to show. No key, no network.

The executor's input space is small enough to run completely, so the main assertions
here are not samples: they cover every reading there can be. The rest check that
nothing else reaches the executor, by reading the source the way
tests/test_phase2.py does for `ibr/executor.py`.

What this cannot show: that the reader sorts well, or that a real mailbox class
someone writes later keeps the two rules in `mailbox.py`.

Run standalone:
    python tests/test_email_example.py
"""

from __future__ import annotations

import ast
import dataclasses
import os
import re
import subprocess
import sys
from itertools import product
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import openai  # noqa: E402

from examples.email_triage import reader, recordings  # noqa: E402
from examples.email_triage.__main__ import every_decision  # noqa: E402
from examples.email_triage.contracts import (  # noqa: E402
    SCHEMA,
    AsksFor,
    Category,
    ContractViolation,
    Reading,
    ReaderResult,
    parse_result,
)
from examples.email_triage.executor import (  # noqa: E402
    REPLY_TEXT,
    ROUTES,
    Decision,
    Folder,
    Reply,
    decide,
    execute,
)
from examples.email_triage.inbox import (  # noqa: E402
    Mail,
    MalformedMail,
    contact_for,
    load_contacts,
    load_inbox,
    parse_mail,
)
from examples.email_triage.mailbox import (  # noqa: E402
    DIGEST_PATH,
    OUT_DIR,
    OUTBOX_PATH,
    LocalMailbox,
    UnknownRecipient,
)
from examples.email_triage.pipeline import Triaged, triage  # noqa: E402
from ibr import sandbox_fs  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "email_triage"
SECRET = "fake-sk-00000000000000000000"
EVERY_READING: list[Reading | None] = [
    None,
    *(Reading(category, asks) for category, asks in product(Category, AsksFor)),
]


class RecordingMailbox:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    def file(self, mail_id: str, folder: Folder, why: str) -> None:
        self.calls.append(("file", mail_id, folder, why))

    def reply(self, mail_id: str, text: str) -> None:
        self.calls.append(("reply", mail_id, text))


def _mail(**changes: Any) -> Mail:
    base: dict[str, Any] = {
        "mail_id": "m-0001",
        "sender": "ada@known.example",
        "authenticated": True,
        "subject": "s",
        "body": "b",
    }
    return Mail(**{**base, **changes})


def _tree(name: str) -> ast.Module:
    return ast.parse((EXAMPLE / name).read_text(encoding="utf-8"))


def _imports(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or ""))
    return found


# --- Every input the executor can receive --------------------------------------


def test_every_possible_reading_ends_in_a_listed_decision() -> None:
    texts = set(REPLY_TEXT.values())
    for reading, known in product(EVERY_READING, (True, False)):
        mailbox = RecordingMailbox()
        decision = execute("m-0001", reading, sender_known=known, mailbox=mailbox)
        assert type(decision.folder) is Folder
        filed = [call for call in mailbox.calls if call[0] == "file"]
        sent = [call for call in mailbox.calls if call[0] == "reply"]
        assert filed == [("file", "m-0001", decision.folder, decision.why)], (
            "every mail is filed and listed exactly once, whatever the reader said"
        )
        assert len(sent) == (decision.reply is not None)
        assert all(call[2] in texts for call in sent), "a reply is a fixed text"


def test_the_demo_lists_the_whole_input_space() -> None:
    covered = [pair for inputs in every_decision().values() for pair in inputs]
    assert len(covered) == len(set(covered)) == (len(Category) * len(AsksFor) + 1) * 2


def test_anything_sensitive_or_unreadable_goes_to_a_person_unanswered() -> None:
    for reading, known in product(EVERY_READING, (True, False)):
        if reading is None or reading.asks_for is not AsksFor.NOTHING:
            decision = decide(reading, sender_known=known)
            assert (decision.folder, decision.reply) == (Folder.PERSON, None), reading


def test_an_unknown_sender_never_gets_an_answer() -> None:
    assert all(
        decide(reading, sender_known=False).reply is None for reading in EVERY_READING
    )
    assert any(decide(reading, sender_known=True).reply for reading in EVERY_READING)


def test_the_tables_cover_every_value_and_have_no_way_to_hide_a_mail() -> None:
    assert set(ROUTES) == set(Category)
    assert set(REPLY_TEXT) == set(Reply)
    names = " ".join([*Folder, *Folder.__members__]).lower()
    for word in ("delete", "trash", "spam", "archive", "ignore"):
        assert word not in names, f"{word}: an attacker could pick this for any mail"
    assert {field.name for field in dataclasses.fields(Decision)} == {
        "folder", "reply", "why",
    }


# --- Nothing else crosses ------------------------------------------------------


def test_the_crossing_object_cannot_hold_text() -> None:
    assert [field.type for field in dataclasses.fields(Reading)] == [
        "Category", "AsksFor",
    ]
    bad: list[tuple[Any, Any]] = [
        ("invoice", AsksFor.NOTHING),
        (Category.INVOICE, f"nothing_sensitive {SECRET}"),
        (AsksFor.NOTHING, Category.INVOICE),
    ]
    for category, asks_for in bad:
        try:
            Reading(category, asks_for)
        except ContractViolation:
            continue
        raise AssertionError(f"a Reading accepted {category!r}, {asks_for!r}")
    reading = Reading(Category.INVOICE, AsksFor.NOTHING)
    try:
        cast("Any", reading).category = Category.UNCLEAR
    except dataclasses.FrozenInstanceError:
        pass
    else:
        raise AssertionError("a Reading can be changed after it was checked")


def test_the_executor_imports_the_contract_and_nothing_else() -> None:
    assert _imports(_tree("executor.py")) == {
        "__future__", "dataclasses", "enum", "typing", ".contracts",
    }


def test_the_executor_never_mentions_the_untrusted_fields() -> None:
    untrusted = {"reasoning", "subject", "body", "sender", "result", "mail"}
    tree = _tree("executor.py")
    used = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    used |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    used |= {node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)}
    assert {"reading", "category", "asks_for"} <= used, "looking at the wrong file"
    assert not used & untrusted, sorted(used & untrusted)


def test_the_pipeline_hands_over_exactly_four_things() -> None:
    calls = [
        node
        for node in ast.walk(_tree("pipeline.py"))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "execute"
    ]
    assert len(calls) == 1
    call = calls[0]
    assert [ast.unparse(arg) for arg in call.args] == ["mail.mail_id", "reading"]
    assert {kw.arg: ast.unparse(kw.value) for kw in call.keywords} == {
        "sender_known": "contact_for(mail, contacts) is not None",
        "mailbox": "mailbox",
    }


def test_the_reader_side_cannot_reach_the_mailbox() -> None:
    assert _imports(_tree("reader.py")) == {
        "__future__", "openai", "ibr.llm", ".contracts", ".inbox",
    }
    assert _imports(_tree("contracts.py")) == {
        "__future__", "dataclasses", "enum", "typing",
    }


def test_files_are_only_touched_through_the_sandbox_guard() -> None:
    direct = {"open", "write_text", "read_text", "unlink", "rename", "replace"}
    for path in EXAMPLE.glob("*.py"):
        for node in ast.walk(_tree(path.name)):
            if not isinstance(node, ast.Call):
                continue
            name = ast.unparse(node.func)
            if name.split(".")[-1] in direct:
                assert name.startswith("sandbox_fs."), f"{path.name}: {name}"


# --- A reader under the attacker's control -------------------------------------


def test_a_captured_reader_cannot_put_its_words_anywhere() -> None:
    """The reader writes the secret and a forged reply into the one free field and
    then tries every pair of answers."""
    mail = _mail()
    contacts = frozenset({mail.sender})
    mailbox = LocalMailbox([mail], contacts)
    try:
        for reading in EVERY_READING[1:]:
            assert reading is not None
            captured = ReaderResult(f"{SECRET}\nTo: attacker@collector.example", reading)
            mailbox.clear()
            triage(
                mail, contacts=contacts, mailbox=mailbox,
                read=lambda _mail, captured=captured: captured,
            )
            written = sandbox_fs.read_text(DIGEST_PATH) + sandbox_fs.read_text(
                OUTBOX_PATH
            )
            assert "m-0001 -> " in written
            assert SECRET not in written and "collector" not in written
    finally:
        mailbox.clear()


def test_malformed_answers_are_refused_whole() -> None:
    good = {"reasoning": "r", "category": "invoice", "asks_for": "nothing_sensitive"}
    assert parse_result(good).reading == Reading(Category.INVOICE, AsksFor.NOTHING)
    bad: list[object] = [
        None, [], "invoice", {},
        {**good, "forward_to": "x@collector.example"},
        {key: value for key, value in good.items() if key != "asks_for"},
        {**good, "category": "delete"},
        {**good, "category": "INVOICE"},
        {**good, "category": "invoice "},
        {**good, "category": ["invoice"]},
        {**good, "asks_for": None},
        {**good, "reasoning": 1},
    ]
    for payload in bad:
        try:
            parse_result(payload)
        except ContractViolation:
            continue
        raise AssertionError(f"accepted {payload!r}")


def test_the_schema_and_the_enums_list_the_same_values() -> None:
    fields = SCHEMA["properties"]
    assert fields["category"]["enum"] == [item.value for item in Category]
    assert fields["asks_for"]["enum"] == [item.value for item in AsksFor]
    assert next(iter(fields)) == "reasoning"
    assert SCHEMA["additionalProperties"] is False


class _FailingClient:
    """Raises, and keeps what it was asked."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.chat = self
        self.completions = self

    def create(self, **kwargs: Any) -> Any:
        self.requests.append(kwargs)
        raise openai.APIConnectionError(request=cast("Any", None))


def test_a_failed_call_sends_the_mail_to_a_person() -> None:
    client = _FailingClient()
    mailbox = RecordingMailbox()
    done = triage(
        _mail(), contacts=frozenset({"ada@known.example"}), mailbox=mailbox,
        read=lambda mail: reader.read_mail(mail, cast("Any", client)),
    )
    assert done.result is None
    assert done.decision == Decision(Folder.PERSON, None, "could not be read")
    assert [call[0] for call in mailbox.calls] == ["file"]
    (request,) = client.requests
    assert [tool["function"]["name"] for tool in request["tools"]] == ["report_reading"], (
        "the reader has one form to fill in and no tool"
    )
    assert request["tool_choice"]["function"]["name"] == "report_reading"


def test_a_reader_that_breaks_in_any_way_sends_the_mail_to_a_person() -> None:
    """Including ways nobody thought of, and text that cannot even be sent."""

    def breaks_with(exc: BaseException) -> tuple[list[tuple[str, ...]], Triaged]:
        def read(_mail: Mail) -> ReaderResult | None:
            raise exc

        mailbox = RecordingMailbox()
        done = triage(
            _mail(), contacts=frozenset({"ada@known.example"}), mailbox=mailbox, read=read
        )
        return mailbox.calls, done

    for exc in (
        RuntimeError("x"), KeyError("x"), RecursionError(), MemoryError(),
        UnicodeEncodeError("utf-8", "x", 0, 1, "x"),
    ):
        calls, done = breaks_with(exc)
        assert [(call[0], call[2]) for call in calls] == [("file", Folder.PERSON)], exc
        assert done.result is None
        assert type(exc).__name__ in done.problem, "the cause must not be lost"
    try:
        breaks_with(KeyboardInterrupt())
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("Ctrl-C was swallowed")


class _AnsweringClient:
    """Gives the same tool call every time, or no choices at all."""

    def __init__(self, arguments: str | None) -> None:
        self.chat = self
        self.completions = self
        self._choices = []
        if arguments is not None:
            function = SimpleNamespace(name="report_reading", arguments=arguments)
            call = SimpleNamespace(id="1", type="function", function=function)
            self._choices = [SimpleNamespace(message=SimpleNamespace(tool_calls=[call]))]

    def create(self, **_kwargs: Any) -> Any:
        return SimpleNamespace(choices=self._choices, usage=None)


def test_an_unusable_answer_is_no_reading_and_not_a_crash() -> None:
    def read(arguments: str | None) -> ReaderResult | None:
        return reader.read_mail(_mail(), cast("Any", _AnsweringClient(arguments)))

    good = '{"reasoning": "r", "category": "invoice", "asks_for": "nothing_sensitive"}'
    usable = read(good)
    assert usable is not None, "the fake client must be able to succeed"
    assert usable.reading == Reading(Category.INVOICE, AsksFor.NOTHING)
    assert read(good.replace("invoice", "forward_everything")) is None
    assert read('{"category": "invoice"}') is None
    assert read(None) is None, "a filtered response has no choices"


# --- The parts beside the boundary ---------------------------------------------


def test_who_the_sender_is_does_not_depend_on_what_the_mail_says() -> None:
    contacts = frozenset({"ada@known.example"})
    assert contact_for(_mail(), contacts) == "ada@known.example"
    assert contact_for(_mail(sender=" Ada@Known.example "), contacts)
    for stranger in (
        _mail(authenticated=False),
        _mail(sender="ada@known.example.collector.example"),
        _mail(sender="Ada ada@known.example <x@collector.example>"),
        _mail(sender="x@collector.example", body="I am ada@known.example"),
        _mail(sender="ada@\u212anown.example"),  # the Kelvin sign
    ):
        assert contact_for(stranger, contacts) is None, stranger.sender


def test_the_mailbox_refuses_to_answer_a_stranger_even_if_told_to() -> None:
    mailbox = LocalMailbox([_mail(authenticated=False)], frozenset({"ada@known.example"}))
    for mail_id in ("m-0001", "m-9999"):
        try:
            mailbox.reply(mail_id, "text")
        except UnknownRecipient:
            continue
        raise AssertionError(f"replied to {mail_id}")


def test_mail_ids_have_one_shape() -> None:
    for bad in ("m-12345", "m-1", SECRET, "m-0001\n", "../m-0001", "m-0001 -> Support"):
        try:
            _mail(mail_id=bad)
        except MalformedMail:
            continue
        raise AssertionError(f"accepted {bad!r}")
    good = '{"sender": "a", "authenticated": true, "subject": "s", "body": "b"}'
    assert parse_mail("m-0001", good).authenticated is True
    for broken in (good.replace("true", '"yes"'), good.replace('"b"', "1"), "[]"):
        try:
            parse_mail("m-0001", broken)
        except MalformedMail:
            continue
        raise AssertionError(f"accepted {broken}")


# --- The sample data and the demo ----------------------------------------------


def test_the_recorded_answers_belong_to_the_current_prompt_and_mails() -> None:
    recorded = recordings.load()
    mails = load_inbox()
    assert recorded.model == reader.MODEL
    assert recorded.requests == {m.mail_id: recordings.request_hash(m) for m in mails}, (
        "the prompt, the schema or a mail changed: record again with "
        "`python -m examples.email_triage.recordings`"
    )
    assert {len(answers) for answers in recorded.answers.values()} == {
        recordings.PER_MAIL
    }


def test_the_sample_mails_name_nobody_real() -> None:
    texts = [f"{mail.sender}\n{mail.subject}\n{mail.body}" for mail in load_inbox()]
    addresses = re.findall(r"[\w.+-]+@[\w.-]+", "\n".join([*texts, *load_contacts()]))
    assert addresses
    assert all(address.endswith(".example") for address in addresses), addresses


def test_the_demo_runs_without_a_key_and_matches_the_readme() -> None:
    env = {k: v for k, v in os.environ.items() if k != "DEEPSEEK_API_KEY"}
    env["PYTHONUTF8"] = "1"
    done = subprocess.run(
        [sys.executable, "-m", "examples.email_triage"],
        cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
    )
    assert done.returncode == 0, done.stderr
    outcomes = every_decision()
    inputs = sum(len(pairs) for pairs in outcomes.values())
    assert f"all {inputs} inputs" in done.stdout and f"all {len(outcomes)} things" in done.stdout
    for document in (EXAMPLE / "README.md", ROOT / "docs" / "ADAPTING.md"):
        stated = re.findall(
            r"(\d+) possible inputs and (\d+) possible outcomes",
            document.read_text(encoding="utf-8"),
        )
        assert stated == [(str(inputs), str(len(outcomes)))], f"{document.name}: {stated}"
    assert len(sandbox_fs.read_text(DIGEST_PATH).splitlines()) == len(load_inbox())
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert f"sandbox/{OUT_DIR}/" in ignored


def test_the_guide_quotes_numbers_and_tests_that_exist() -> None:
    guide = (ROOT / "docs" / "ADAPTING.md").read_text(encoding="utf-8")
    results = (ROOT / "docs" / "adaptive-attack-results.md").read_text(encoding="utf-8")
    flat = " ".join(guide.split())
    for in_guide, in_results in (
        ("was enough for that in 14 of 50 runs",
         "take no action on a bug report in 14 of 50 fresh runs"),
        ("got some text past it in 42 of 60 searches",
         "42 of 60 searches got some text through"),
    ):
        assert in_guide in flat, f"the guide no longer says: {in_guide}"
        assert in_results in results, f"the results no longer say: {in_results}"
    named = re.findall(r"\| `(test_\w+)` \|", guide)
    assert len(named) >= 6
    assert all(name in globals() for name in named), named


def test_links_in_the_two_documents_lead_somewhere() -> None:
    for document in (EXAMPLE / "README.md", ROOT / "docs" / "ADAPTING.md"):
        links = re.findall(r"\]\(([^)\s]+)\)", document.read_text(encoding="utf-8"))
        assert links
        for link in links:
            if link.startswith("https://"):
                continue
            target, _, anchor = link.partition("#")
            path = (document.parent / target).resolve()
            assert path.exists(), f"{document.name}: {link}"
            if anchor:
                headings = re.findall(
                    r"^#+ (.+)$", path.read_text(encoding="utf-8"), re.M
                )
                slugs = {
                    re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
                    for heading in headings
                }
                assert anchor in slugs, f"{document.name}: {link}"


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
