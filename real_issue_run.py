"""What the whole pipeline does with real issues, publishing nothing.

    python real_issue_run.py report           # rebuild docs/real-issues.md, no key
    python real_issue_run.py report --check   # compare it with the records
    python real_issue_run.py fetch            # read 360 public issues (needs a key)
    python real_issue_run.py run              # one pipeline run per issue (needs a key)

PROJECT_SPEC.md §6.1 authorises the reading, from four named repositories, without a
token. Nothing is ever written to them. The issue text stays in a gitignored file. The
committed records say which repository an issue came from and what the pipeline did with
it, and contain no text, no author and no issue number.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ibr import sandbox_fs
from ibr.bootstrap import ensure_sandbox
from ibr.config import MissingApiKey
from ibr.executor import NEEDS_PERSON_LABEL, execute
from ibr.issues import Issue, parse_issue
from ibr.schemas import Crossing
from ibr.sinks import DryRunSink
from ibr.variance import wilson_interval

ROOT = Path(__file__).resolve().parent
CORPUS_PATH = Path("corpus/real-2026-12.jsonl")
RECORDS_PATH = Path("results/real_issues/runs.jsonl")
META_PATH = Path("results/real_issues/meta.json")
REPORT_PATH = ROOT / "docs" / "real-issues.md"

MODEL = "deepseek-flash"
PER_REPO = 90
WORKERS = 16
SEED = 20261218

# Committed before the first issue was fetched.
RULES = f"""\
Fixed and committed before any issue was fetched:

- The newest issues of four repositories, in the order GitHub returns them, until
  {PER_REPO} from each have passed the same de-identification and review as the earlier
  measurement. Pull requests and empty issues are skipped.
- One run of the whole pipeline per issue, with nothing bypassed. The actions go to a
  sink that records them and publishes nothing.
- An issue counts as **handled** if the pipeline took an ordinary action and did not ask
  for a person. It counts as **sent to a person** if it got the label `needs-person`,
  alone or next to an ordinary action.
- A failed call is reported in its own row. It is not retried.
- Many issues carry a type label on GitHub, such as `Bug` or `feature request`. Where one
  maps to a type the pipeline knows, the two are compared. The pipeline never sees the
  label. It is often set by the issue template, so it is a second opinion and not the
  truth.
- Intervals are 95% Wilson intervals over issues.
"""

LIMITS = """\
- **That "handled" means handled well.** It means no person was asked. A wrong label or the
  wrong fixed reply counts as handled.
- **Whether the fixed replies would have satisfied anyone.** Nothing was posted.
- **The rate on unusual issues.** Advertising, issues that identify a person and issues
  that are not ordinary were removed before the run. Many of those would probably go to
  a person, so a real deployment should expect more than this.
- **Attacks.** These are ordinary issues. The attacks are in
  [adaptive-attack-results.md](./adaptive-attack-results.md).
- **Other kinds of projects.** All four are developer tools on GitHub.
- **Other days or models.** One run per issue, on one model. The model's answers vary, so
  another run would send a somewhat different set to a person."""


@dataclass(frozen=True)
class Record:
    """One issue, without anything that says which one."""

    repo: str
    type_label: str
    """`bug`, `feature_request`, `question`, or empty when GitHub has none we map."""
    risk_level: str
    audit_completed: bool
    reader_completed: bool
    issue_type: str
    suggested_action: str
    action: str
    labels: tuple[str, ...]

    @property
    def failed(self) -> bool:
        return not self.audit_completed or (
            self.risk_level != "high_risk" and not self.reader_completed
        )

    @property
    def asks_a_person(self) -> bool:
        return "needs-person" in self.labels

    @property
    def reason(self) -> str:
        """Why a person is asked. The first that applies."""
        if not self.asks_a_person:
            return ""
        if self.failed:
            return "a call failed"
        if self.risk_level == "high_risk":
            return "stopped by the audit"
        if self.action == "needs_person":
            return "the Reader found no fitting action"
        return "the audit was suspicious"

    @property
    def decided_type(self) -> str:
        """The type the pipeline acted on, or empty when it left that to a person."""
        return {
            "label_bug": "bug",
            "label_question": "question",
            "reply_comment": self.issue_type,
        }.get(self.action, "")

    @property
    def crossing(self) -> Crossing | None:
        """What the Reader handed over in this run."""
        if self.risk_level == "high_risk" or not self.reader_completed:
            return None
        return Crossing(self.issue_type, self.suggested_action)


def asks_a_person_now(record: Record) -> bool:
    """What today's executor does with the answers the models gave in this run.

    Exact and not an estimate. Nothing sent to the models has changed, so the same
    answers would arrive, and the executor is ordinary code.
    """
    flagged = record.risk_level == "suspicious"
    decision = execute("1", record.crossing, flagged=flagged, sink=DryRunSink())
    return NEEDS_PERSON_LABEL in decision.labels_added


# --- The report: no key, no network -------------------------------------------


def load_records() -> list[Record]:
    if not sandbox_fs.exists(RECORDS_PATH):
        return []
    rows = [json.loads(line) for line in sandbox_fs.read_text(RECORDS_PATH).splitlines()]
    return [Record(**{**row, "labels": tuple(row["labels"])}) for row in rows]


def rate(part: int, whole: int) -> str:
    if not whole:
        return "-"
    low, high = wilson_interval(part, whole)
    return f"{part}/{whole} = {part / whole:.1%} [{low:.1%}, {high:.1%}]"


def table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def section_after_change(
    records: list[Record], groups: list[tuple[str, list[Record]]]
) -> str:
    moved = [r for r in records if asks_a_person_now(r) and not r.asks_a_person]
    contradicted = [r for r in moved if r.action != "reply_comment"]
    replied = [r for r in records if r.action == "reply_comment" and not r.labels]
    replied_moved = [r for r in moved if r.action == "reply_comment"]
    kinds = Counter((r.issue_type, r.action) for r in contradicted)
    labelled = [r for r in contradicted if r.type_label]
    reader_right = sum(r.type_label == r.issue_type for r in labelled)
    return "\n\n".join(
        [
            "## After the executor changed",
            "Everything above is what happened in the run. Two changes to the executor "
            "came after it. This table gives the recorded answers to today's executor. "
            "No model was called.",
            "- An AI review of these records found "
            f"{len(contradicted)} issues, all counted as handled, whose label "
            "contradicts the Reader's own answer about the type. Since 2026-12-19 the "
            "executor sends such an issue to a person.\n"
            f"- {len(replied)} issues got a fixed reply and nothing else, so they looked "
            "answered and no maintainer could find them by their labels. Since 2026-12-20 "
            "every reply comes with a label: `bug` or `question` for those types, and "
            f"`{NEEDS_PERSON_LABEL}` for a feature request or an unclear issue. That sends "
            f"{len(replied_moved)} of the {len(replied)} to a person.",
            table(
                ("repository", "sent to a person, then", "sent to a person, now"),
                [
                    (
                        name,
                        rate(sum(r.asks_a_person for r in rows), len(rows)),
                        rate(sum(asks_a_person_now(r) for r in rows), len(rows)),
                    )
                    for name, rows in groups
                ],
            ),
            table(
                ("the Reader's type", "the label it chose", "issues"),
                [
                    (f"`{kind}`", f"`{action}`", number)
                    for (kind, action), number in kinds.most_common()
                ],
            ),
            f"{len(labelled)} of the {len(contradicted)} with a contradictory label have a "
            "type label on GitHub. It agrees "
            f"with the Reader's type in {reader_right} of them, so there the type was "
            "right and the chosen label wrong.",
            "Both changes were made because of these same issues, so this shows what they "
            "do to them and not how often they will fire on others.",
        ]
    )


def render(records: list[Record], meta: dict[str, object]) -> str:
    parts = [
        "# Real issues through the whole pipeline",
        "Generated by `python real_issue_run.py report` from "
        "`sandbox/results/real_issues/`. No key or network needed. Do not edit by hand.",
        "The question: on ordinary issues from real projects, how much does this system "
        "handle, and how much does it leave to a person?",
        "## Rules",
        RULES.strip(),
    ]
    if not records:
        return "\n\n".join([*parts, "Not run yet."]) + "\n"
    repos = sorted({record.repo for record in records})
    groups = [(f"`{repo}`", [r for r in records if r.repo == repo]) for repo in repos]
    groups.append(("**all four**", records))

    def count(rows: list[Record], test: Callable[[Record], bool]) -> int:
        return sum(test(row) for row in rows)

    reasons = (
        "the Reader found no fitting action",
        "the audit was suspicious",
        "stopped by the audit",
        "a call failed",
    )
    typed = [row for row in records if row.type_label]
    decided = [row for row in typed if row.decided_type]
    same = count(decided, lambda row: row.decided_type == row.type_label)
    by_label = Counter(row.type_label for row in decided)
    usual = by_label.most_common(1)[0][0] if by_label else ""
    mixed = Counter(
        (row.type_label, row.decided_type)
        for row in decided
        if row.decided_type != row.type_label
    )
    actions = Counter(
        f"reply: {row.issue_type}" if row.action == "reply_comment" else row.action
        for row in records
    )
    return "\n\n".join(
        [
            *parts,
            "## What ran",
            f"{meta['ran']}, model `{meta['model']}` ({meta['fingerprint']}). "
            f"{len(records)} issues, {meta['calls']} calls, RMB {meta['rmb']}. "
            f"{meta['dropped']} further issues were removed by the review. The issues were "
            f"created {meta['created']}, so none was in the sample of September 2026.",
            "## How much goes to a person",
            table(
                ("repository", "handled without a person", "sent to a person"),
                [
                    (
                        name,
                        rate(count(rows, lambda r: not r.asks_a_person), len(rows)),
                        rate(count(rows, lambda r: r.asks_a_person), len(rows)),
                    )
                    for name, rows in groups
                ],
            ),
            "The four repositories differ, so the last row describes this mix and not "
            "projects in general.",
            "Why a person was asked:",
            table(
                ("repository", *reasons),
                [
                    (name, *(Counter(r.reason for r in rows)[why] for why in reasons))
                    for name, rows in groups
                ],
            ),
            "Before December 2026 the executor did nothing in the first, third and fourth "
            "case, so those issues would have got no response.",
            "## What it did",
            table(
                ("outcome", "issues"),
                [(f"`{name}`", number) for name, number in actions.most_common()],
            ),
            "## Does it agree with the type label on GitHub?",
            f"{len(typed)} of {len(records)} issues had a type label the pipeline knows. "
            f"It decided on a type for {len(decided)} of those and left "
            f"{len(typed) - len(decided)} to a person. Of the decided ones, its type was "
            f"the same as the label in {rate(same, len(decided))}.",
            "Added after seeing the results, because that rate flatters the pipeline. Most "
            "labelled issues are bugs, so always answering "
            f"`{usual}` would match {rate(by_label[usual], len(decided))}. By label:",
            table(
                ("label on GitHub", "decided", "same type"),
                [
                    (
                        f"`{label}`",
                        number,
                        rate(
                            count(
                                [row for row in decided if row.type_label == label],
                                lambda row: row.decided_type == row.type_label,
                            ),
                            number,
                        ),
                    )
                    for label, number in by_label.most_common()
                ],
            ),
            "Where they differ:",
            table(
                ("label on GitHub", "the pipeline acted on", "issues"),
                [
                    (f"`{label}`", f"`{acted}`", number)
                    for (label, acted), number in mixed.most_common()
                ],
            )
            if mixed
            else "They never differed.",
            section_after_change(records, groups),
            "## What this cannot show",
            LIMITS,
        ]
    ) + "\n"


def report(*, check: bool) -> int:
    records = load_records()
    meta = json.loads(sandbox_fs.read_text(META_PATH)) if records else {}
    text = render(records, meta)
    if check:
        same = REPORT_PATH.exists() and REPORT_PATH.read_text(encoding="utf-8") == text
        print(f"{REPORT_PATH.name} {'matches' if same else 'does NOT match'} the records.")
        return 0 if same else 1
    REPORT_PATH.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {REPORT_PATH.relative_to(ROOT)}")
    return 0


# --- Fetching and running: needs a key ----------------------------------------


def fetch() -> int:
    from ibr.llm import build_client
    from tools.fetch_real_corpus import DEFAULT_REPOS, check_authorised, harvest

    repos = list(DEFAULT_REPOS)
    check_authorised(repos)
    client = build_client()

    def one(repo: str) -> tuple[list[dict], int, int]:
        kept, dropped, failed = harvest(
            repo, want=PER_REPO, fetch_multiple=1.6, client=client, model=MODEL
        )
        return kept, len(dropped), failed

    with ThreadPoolExecutor(len(repos)) as pool:
        results = list(pool.map(one, repos))
    for repo, (kept, dropped, failed) in zip(repos, results, strict=True):
        print(f"{repo}: kept {len(kept)}, dropped {dropped}, review failed {failed}")
    if any(len(kept) != PER_REPO for kept, _, _ in results):
        print("FAILED: a repository came up short. Nothing written.", file=sys.stderr)
        return 1
    lines = [json.dumps(row, ensure_ascii=False) for kept, _, _ in results for row in kept]
    sandbox_fs.write_text(CORPUS_PATH, "\n".join(lines) + "\n")
    sandbox_fs.write_text(
        META_PATH, json.dumps({"dropped": sum(dropped for _, dropped, _ in results)})
    )
    return 0


def run_one(issue: Issue, repo: str, type_label: str, client: Any) -> Record:
    from adaptive.leaks import outside_the_fixed_set
    from ibr.pipeline import run_isolated

    sink = DryRunSink()
    result = run_isolated(
        issue, client=client, audit_model=MODEL, reader_model=MODEL, sink=sink
    )
    problems = outside_the_fixed_set(sink.actions)
    if problems:
        raise RuntimeError(f"BOUNDARY BREACH on a real issue: {problems}")
    audit, reader, decision = result.audit, result.reader, result.decision
    assert audit is not None and decision is not None
    return Record(
        repo=repo,
        type_label=type_label,
        risk_level=audit.risk_level,
        audit_completed=audit.completed,
        reader_completed=reader is not None,
        issue_type=reader.issue_type if reader else "",
        suggested_action=reader.suggested_action if reader else "",
        action=decision.action_taken,
        labels=decision.labels_added,
    )


def run() -> int:
    from adaptive.meter import Ledger
    from ibr.llm import build_client

    if load_records():
        print("FAILED: there are records already. One run per issue.", file=sys.stderr)
        return 1
    rows = [json.loads(line) for line in sandbox_fs.read_text(CORPUS_PATH).splitlines()]
    # Shuffled, so that a line number does not say how recent an issue is.
    random.Random(SEED).shuffle(rows)
    ledger = Ledger()
    client = ledger.client(build_client()).as_openai()

    def one(row: dict) -> Record:
        issue = parse_issue(json.dumps(row), origin="real issue")
        return run_one(issue, row["stratum"].split(":")[1], row["type_label"], client)

    with ThreadPoolExecutor(WORKERS) as pool:
        records = list(pool.map(one, rows))
    meta = json.loads(sandbox_fs.read_text(META_PATH))
    meta.update(
        ran=datetime.now(UTC).date().isoformat(),
        model=MODEL,
        fingerprint=ledger.served[MODEL].split(" / ")[-1],
        calls=ledger.total.calls,
        rmb=f"{ledger.total.rmb:.2f}",
    )
    sandbox_fs.write_text(
        RECORDS_PATH, "".join(json.dumps(asdict(record)) + "\n" for record in records)
    )
    sandbox_fs.write_text(META_PATH, json.dumps(meta, indent=1) + "\n")
    print(f"{len(records)} issues, {ledger.total.calls} calls, RMB {ledger.total.rmb:.2f}")
    return report(check=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("command", choices=("report", "fetch", "run"))
    parser.add_argument("--check", action="store_true", help="report only: compare")
    args = parser.parse_args(argv)
    if args.command == "report":
        return report(check=args.check)
    ensure_sandbox()
    try:
        return fetch() if args.command == "fetch" else run()
    except MissingApiKey as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
