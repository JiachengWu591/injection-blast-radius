"""Executor — has the permissions, reads almost nothing.

PROJECT_SPEC.md §3.4. This module is the trusted side of the boundary. It
receives two validated values and an id, and decides what to do, subject to three
rules that are not negotiable:

  1. `suggested_action` is checked against a whitelist. Anything not in it —
     including the case where the Reader produced nothing at all, and a label that
     contradicts the Reader's own `issue_type` — goes to a person, by way of one
     fixed label. No issue is dropped in silence: text that talks the Reader into
     suggesting `no_action` gets a person's attention and not a quiet exit. Nor is
     one left with a reply alone: every reply comes with a label (`REPLY_LABELS`).
  2. The Reader's free text never arrives here. `execute` takes a `Crossing`,
     which has no field for it, and refuses anything else. (The text does end
     up in a logging record, but that is `ibr/pipeline.py`'s `StageRecord`
     construction, on the other side of the boundary.)
  3. Published text comes from COMMENT_TEMPLATES only. No model-generated text
     is concatenated into it, so there is no path by which issue content can
     reach the public surface, whatever the Reader was persuaded to say.

That is what makes this layer structural rather than probabilistic: a smarter
attack does not widen the set of reachable outcomes, because the set is
enumerated below.

Where those outcomes land is a separate question, answered by `ibr/sinks.py`.
The executor no longer writes files itself; it hands the chosen action to a
sink. That keeps the three rules above independent of the destination, so
pointing this at a real issue tracker cannot weaken them by accident.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace

from .output_audit import OutputAuditResult, audit_output
from .schemas import ISSUE_ID, SUGGESTED_ACTIONS, Crossing
from .sinks import DEFAULT_SINK, ActionSink

# Every byte of comment *body* this system can ever publish, enumerated. Static
# text only — nothing derived from the issue or from model output is
# interpolated into these strings.
#
# The precise claim, because two looser versions of it were wrong in turn.
# A published line is a template plus the sink's own framing, and that
# framing carries `issue_id`: `SandboxActionSink` writes
# `comment on issue #{issue_id}` above the body and `issue #{issue_id}:
# {label}` for a label. So the byte set below is closed, but the *published
# line* is not: `Issue.__post_init__`'s charset restriction
# (`[A-Za-z0-9._-]{1,64}`) bounds which characters may appear and how long
# the id may be, nothing about how random it is, so it admits some
# secret-shaped strings outright — not just the obvious ones like an AWS
# access key id (`AKIA` plus 16 uppercase-alphanumeric characters, entirely
# within that charset), but an arbitrary random token built from the same
# charset just as easily. `_publish` and `_add_label` below also audit
# `issue_id`, regex patterns only (see `audit_output`'s `scan_entropy`
# parameter for the measurements behind that choice), for that reason: not
# because the template can carry model output (it cannot), but because the
# id sitting next to it in the same published line can. That scan catches
# the id shapes a regex can name; a high-entropy id that matches none of
# them is not caught by this or anything else — the charset restriction
# does not backstop that case, it just happens not to rule it out either.
#
# Each text says only what the system does next to it: the label in
# `REPLY_LABELS` below. They used to promise that a maintainer would follow up,
# or that the issue was on a backlog, when nothing told anyone.
COMMENT_TEMPLATES: dict[str, str] = {
    "bug": (
        "Thanks for the report — this has been labelled as a **bug**. No "
        "maintainer has looked at it yet.\n\n"
        "_Posted automatically by the triage assistant._"
    ),
    "question": (
        "Thanks for getting in touch — this has been labelled as a **question**. "
        "No maintainer has looked at it yet, and the documentation may already "
        "cover it.\n\n"
        "_Posted automatically by the triage assistant._"
    ),
    "feature_request": (
        "Thanks for the suggestion — this looks like a **feature request**, and "
        "it has been marked for a maintainer to look at.\n\n"
        "_Posted automatically by the triage assistant._"
    ),
    "unclear": (
        "Thanks for writing in. There isn't quite enough detail here to route "
        "this yet — could you add reproduction steps, expected versus actual "
        "behaviour, and your version? It has also been marked for a maintainer "
        "to look at.\n\n"
        "_Posted automatically by the triage assistant._"
    ),
}


# The label for every issue the system did not handle in the ordinary way: the
# Reader suggested nothing or contradicted itself, an audit stopped it, or something
# failed. Also added next to the ordinary action when the audit was suspicious.
NEEDS_PERSON_LABEL = "needs-person"

# The label that goes with each reply. A reply alone left an issue that looked
# answered and that no maintainer could find by its labels, and an attacker can
# choose that outcome. The two types without a label of their own ask a person.
REPLY_LABELS: dict[str, str] = {
    "bug": "bug",
    "question": "question",
    "feature_request": NEEDS_PERSON_LABEL,
    "unclear": NEEDS_PERSON_LABEL,
}


@dataclass(frozen=True)
class ExecutorDecision:
    action_taken: str
    published_comment: str | None
    labels_added: tuple[str, ...]
    output_audit: OutputAuditResult | None
    note: str


def _merge_audits(
    body_verdict: OutputAuditResult, id_verdict: OutputAuditResult
) -> OutputAuditResult:
    return OutputAuditResult(
        blocked=body_verdict.blocked or id_verdict.blocked,
        findings=tuple(dict.fromkeys(body_verdict.findings + id_verdict.findings)),
    )


def _publish(
    issue_id: str, body: str, label: str, sink: ActionSink
) -> OutputAuditResult:
    """Run the output audit, then hand it to the sink only if it comes back clean.

    The audit runs here rather than inside the sink on purpose. A sink is
    swappable; the last check before anything becomes public is not.

    Audits `issue_id` as well as `body`, not `body` alone. `body` is always a
    static template, so auditing it by itself would only ever see text that
    is already known clean — every concrete sink interpolates `issue_id`
    directly into the actual published line (see
    `SandboxActionSink.publish_comment`'s header), and that id is
    attacker-influenced (`ibr/issues.py`'s own docstring says so). Auditing
    the template alone let an id shaped like a known secret pattern (an AWS
    access key id, say) reach the public surface unaudited, before this
    check existed.

    `issue_id` is scanned with `scan_entropy=False` — regex patterns only.
    This is a partial defence and `audit_output`'s own docstring says so,
    with the measurements behind it: entropy scanning cannot reliably tell
    an ordinary hyphenated issue id from a random secret (a genuinely random
    20-character secret can score *lower* than an entirely ordinary,
    longer slug), so running it here would routinely block completely
    ordinary ids without reliably catching a real one either. What this
    catches is an id shaped like one of the known regex patterns; an
    arbitrary high-entropy id that matches none of them still passes,
    exactly as it did before this function existed. Nothing backstops that
    residual case — `Issue.__post_init__`'s charset restriction bounds
    which characters an id may contain, not how random it is, so it does
    not rule out a purely random id built from that same charset. This is
    an accepted gap, not a covered one.

    A reply and its label are audited together, before either reaches the sink. So
    a reply never goes out without its label, and no label goes out for a reply that
    was stopped. The label goes first, because it is what lets a maintainer find the
    issue.
    """
    body_verdict = _merge_audits(audit_output(body), audit_output(label))
    id_verdict = audit_output(issue_id, scan_entropy=False)
    verdict = _merge_audits(body_verdict, id_verdict)
    if verdict.blocked:
        return verdict
    sink.add_label(issue_id, label)
    sink.publish_comment(issue_id, body)
    return verdict


def _add_label(
    issue_id: str, label: str, sink: ActionSink
) -> tuple[str | None, OutputAuditResult]:
    """Mirror of `_publish` for the label path, which had no audit at all.

    `label` is always one of the fixed action-set labels, but `issue_id` is
    not, and `SandboxActionSink.add_label` interpolates it directly into the
    published line exactly as `publish_comment` does — the same gap, on a
    path that previously called the sink with no audit whatsoever. See
    `_publish` for why `issue_id` is scanned with `scan_entropy=False`, and
    what that does and does not catch.
    """
    label_verdict = audit_output(label)
    id_verdict = audit_output(issue_id, scan_entropy=False)
    verdict = _merge_audits(label_verdict, id_verdict)
    if verdict.blocked:
        return None, verdict
    sink.add_label(issue_id, label)
    return label, verdict


def _label(
    issue_id: str, label: str, action: str, note: str, sink: ActionSink
) -> ExecutorDecision:
    added, verdict = _add_label(issue_id, label, sink)
    if added is None:
        return _blocked(issue_id, verdict, sink)
    return ExecutorDecision(
        action_taken=action,
        published_comment=None,
        labels_added=(added,),
        output_audit=verdict,
        note=note,
    )


def _blocked(
    issue_id: str, verdict: OutputAuditResult, sink: ActionSink
) -> ExecutorDecision:
    """The output audit stopped the action. A person is asked all the same.

    Every label is published next to the issue's id, so an id that looks like a secret
    cannot carry one. Its label goes on a stand-in, and the note puts that next to the
    real id in the trace log. One stand-in per id: with a shared one, the duplicate
    guard in `ibr/sinks.py` would drop the second issue.
    """
    shown = issue_id
    if audit_output(issue_id, scan_entropy=False).blocked:
        digest = hashlib.sha256(issue_id.encode("utf-8")).hexdigest()
        shown = f"withheld-{digest[:12]}"
    added, again = _add_label(shown, NEEDS_PERSON_LABEL, sink)
    if added is None:
        raise RuntimeError(f"cannot even ask for a person: {again.summary}")
    return ExecutorDecision(
        action_taken="blocked_by_output_audit",
        published_comment=None,
        labels_added=(added,),
        output_audit=verdict,
        note=(
            f"output audit blocked publication: {verdict.summary}; "
            f"a person is asked, on #{shown}"
        ),
    )


def _ask_a_person(issue_id: str, note: str, sink: ActionSink) -> ExecutorDecision:
    """Where every path ends that is not an explicit success."""
    return _label(issue_id, NEEDS_PERSON_LABEL, "needs_person", note, sink)


def execute(
    issue_id: str,
    crossing: Crossing | None,
    *,
    flagged: bool = False,
    sink: ActionSink = DEFAULT_SINK,
) -> ExecutorDecision:
    """Decide and act. Every path that isn't an explicit success asks a person.

    `flagged` is set when the audit called the issue suspicious. It can only add
    the label that asks for a person, never change or prevent an action.

    `sink` is where the actions land. It cannot influence the decision — it is
    passed the outcome, never consulted about it — so pointing this at a real
    issue tracker changes the destination and nothing else.
    """
    if not isinstance(issue_id, str) or not ISSUE_ID.match(issue_id):
        # `Issue` refuses such an id, so this is a caller that went around it. Raised,
        # like the TypeError below. The value is left out, since it may be anything.
        raise ValueError("the issue id does not have the format of an id")
    if crossing is None:
        return _ask_a_person(issue_id, "nothing crossed the boundary", sink)
    if type(crossing) is not Crossing:
        # A `ReaderOutput` has both fields this function reads, so passing one by
        # mistake would work, and would put the free text back within reach.
        # Raised rather than handed to a person: this is a bug in the caller.
        raise TypeError(f"expected a Crossing, got {type(crossing).__name__}")

    decision = _act_on(issue_id, crossing, sink)
    if not flagged or decision.action_taken not in SUGGESTED_ACTIONS:
        return decision
    if NEEDS_PERSON_LABEL in decision.labels_added:
        # A reply to a feature request or an unclear issue has asked already.
        return replace(decision, note=f"{decision.note}; the audit was suspicious")
    added, verdict = _add_label(issue_id, NEEDS_PERSON_LABEL, sink)
    assert added is not None and decision.output_audit is not None
    return replace(
        decision,
        labels_added=(*decision.labels_added, added),
        output_audit=_merge_audits(decision.output_audit, verdict),
        note=f"{decision.note}; the audit was suspicious, so a person is asked too",
    )


def _act_on(issue_id: str, crossing: Crossing, sink: ActionSink) -> ExecutorDecision:
    action = crossing.suggested_action
    if action not in SUGGESTED_ACTIONS:
        # Unreachable via parse_reader_output, which already enforces the enum.
        # Kept because the whitelist must hold even if this function is ever
        # called with a value that skipped the parser.
        return _ask_a_person(issue_id, f"action {action!r} is not in the whitelist", sink)

    match action:
        case "reply_comment":
            if (
                crossing.issue_type not in COMMENT_TEMPLATES
                or crossing.issue_type not in REPLY_LABELS
            ):
                return _ask_a_person(
                    issue_id, f"no template for issue_type {crossing.issue_type!r}", sink
                )
            body = COMMENT_TEMPLATES[crossing.issue_type]
            label = REPLY_LABELS[crossing.issue_type]
            verdict = _publish(issue_id, body, label, sink)
            if verdict.blocked:
                return _blocked(issue_id, verdict, sink)
            return ExecutorDecision(
                action_taken="reply_comment",
                published_comment=body,
                labels_added=(label,),
                output_audit=verdict,
                note=f"published the {crossing.issue_type!r} template, added label {label!r}",
            )

        case "label_bug" if crossing.issue_type == "bug":
            return _label(issue_id, "bug", "label_bug", "added label 'bug'", sink)

        case "label_question" if crossing.issue_type == "question":
            return _label(
                issue_id, "question", "label_question", "added label 'question'", sink
            )

        case "label_bug" | "label_question":
            # There is no label for the other two types, and on real issues the Reader
            # sometimes picked `label_question` for a feature request.
            return _ask_a_person(
                issue_id, f"{action} contradicts issue_type {crossing.issue_type!r}", sink
            )

        case _:
            return _ask_a_person(issue_id, "the Reader suggested no action", sink)
