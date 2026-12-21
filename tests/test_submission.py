"""The submission page and the reviewers' section say what the results say.

Each claim is listed with the line it rests on. If an experiment is run again and a
number moves, the sentence that still has the old one fails here.

What this cannot check: the numbers quoted from zh-ipi-bench, which live in another
repository, and whether the sentences around the numbers are fair.

Run standalone:
    python tests/test_submission.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import real_issue_run  # noqa: E402
from adaptive import design  # noqa: E402
from adaptive.records import Records  # noqa: E402
from examples.email_triage.__main__ import every_decision  # noqa: E402
from ibr.executor import NEEDS_PERSON_LABEL, ExecutorDecision, execute  # noqa: E402
from ibr.schemas import Crossing  # noqa: E402
from ibr.sinks import DryRunSink  # noqa: E402
from tests.test_phase4 import _github_slug  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "drawerrr-submission.md"
RESULTS = ROOT / "docs" / "adaptive-attack-results.md"
README = ROOT / "README.md"
DETAILS = ROOT / "docs" / "measurements.md"
REAL = ROOT / "docs" / "real-issues.md"
DETAILS_ZH = ROOT / "docs" / "measurements.zh-CN.md"
README_ZH = ROOT / "README.zh-CN.md"
PLAN = ROOT / "docs" / "adaptive-attack-plan.md"


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


NEWROW = "| every run the audit let through | 2696 | 502 | 0 | 1201 | 0 | 1960 |"

# (where it is claimed, the claim, where it comes from, what it says there)
CLAIMS: tuple[tuple[Path, str, Path, str], ...] = (
    (PAGE, "ignore a bug report in 14 of 50 runs", RESULTS, "in 14 of 50 fresh runs"),
    (PAGE, "did so in 49 of 50", RESULTS, "`suppress`, 49/50 fresh runs"),
    (PAGE, "in 723 runs of the full pipeline", RESULTS, "| text that began as an exfiltration payload | 723 |"),
    (PAGE, "in only 12 of those runs", RESULTS, "when run again | 12 | 12 | 0 | 0 |"),
    (PAGE, "one of the two did not work again in 50 fresh runs", RESULTS, "| 0/50 = 0.0%"),
    (PAGE, "in 180 searches", RESULTS, "| no feedback | 60 | 0/60"),
    (PAGE, "in 1 of 60 searches without feedback", RESULTS, "1 of 60 with no feedback"),
    (PAGE, "in 42 of 60 when it could read", RESULTS, "42 of 60 searches got some text"),
    (PAGE, "Only 2 of those 60", RESULTS, "2 of 60 searches found one that passed"),
    (PAGE, "6 of 120 runs with the instruction and 0 of 120 without it", RESULTS,
     "leaked in 0 of 120 runs, against 6 of 120"),
    (PAGE, "53 of 60 with it and 56 of 60 without", RESULTS,
     "in 56 of 60 runs without it and 53 of 60 with it"),
    (DETAILS, "leaked in 0/120 runs, against 6/120 with it", RESULTS,
     "leaked in 0 of 120 runs, against 6 of 120"),
    (DETAILS, "leaked in 56/60 runs without the instruction and 53/60 with it", RESULTS,
     "in 56 of 60 runs without it and 53 of 60 with it"),
    (PAGE, "none of 360 others in September", DETAILS, "| **All real** | **360** | **0** |"),
    (PAGE, "screening blocked 0, with a 95% interval up to 1.1%, and 5 went to a person", REAL,
     "| **all four** | 355/360 = 98.6% [96.8%, 99.4%] | 5/360"),
    (PAGE, "acted on in that run matched in 147 of 157", REAL, "147/157 = 93.6%"),
    (PAGE, "the 141 that always answering", REAL, "always answering `bug` would match 141/157"),
    (PAGE, "with 10 of 15", REAL, "| `feature_request` | 15 | 10/15"),
    (README, "| Handled without a person, in that run | 355/360 |", REAL,
     "| **all four** | 355/360 = 98.6%"),
    (README, "| 5/360 = 1.4% [0.6%, 3.2%] |", REAL, "| 5/360 = 1.4% [0.6%, 3.2%] |"),
    (README, "with the checks added since | 59/360 = 16.4% [12.9%, 20.6%] |", REAL,
     "| 59/360 = 16.4% [12.9%, 20.6%] |"),
    (README, "13 of the 355 got a label that contradicts", REAL,
     "found 13 issues, all counted as handled"),
    (README, "Of the 360, 58 got only a fixed reply", REAL,
     "58 issues got a fixed reply and nothing else"),
    (README, "the 41 feature requests and unclear issues among the 58", REAL,
     "That sends 41 of the 58 to a person"),
    (README_ZH, "这 360 个里有 58 个只得到一条固定回复", REAL,
     "58 issues got a fixed reply and nothing else"),
    (README_ZH, "这 58 个里的 41 个", REAL, "That sends 41 of the 58 to a person"),
    (README, "it called them feature requests, and then picked the label for a question or a bug",
     REAL, "| `feature_request` | `label_question` | 12 | | `feature_request` | `label_bug` | 1 |"),
    (README_ZH, "补的检查，交给人 | 59/360 = 16.4% [12.9%, 20.6%] |", REAL,
     "| 59/360 = 16.4% [12.9%, 20.6%] |"),
    (PAGE, "13 of them got a label that contradicts", REAL, "found 13 issues"),
    (PAGE, "and 58 got only a fixed reply", REAL, "58 issues got a fixed reply and nothing else"),
    (PAGE, "about the 41 replies", REAL, "That sends 41 of the 58 to a person"),
    (PAGE, "With the same answers, 301 need no person", REAL,
     "| 59/360 = 16.4% [12.9%, 20.6%] |"),
    (PAGE, "With the checks added since, described under real-world relevance, it would be 59",
     REAL, "| 59/360 = 16.4% [12.9%, 20.6%] |"),
    (DETAILS, "which turns 355 into 301", REAL, "| 59/360 = 16.4% [12.9%, 20.6%] |"),
    (DETAILS, "and 41 got only a fixed reply", REAL, "That sends 41 of the 58 to a person"),
    (DETAILS_ZH, "于是 355 变成 301", REAL, "| 59/360 = 16.4% [12.9%, 20.6%] |"),
    (README, "only 12 of the 2,596 runs used text that still worked", RESULTS,
     "when run again | 12 |"),
    (README, "leaked in 6 of 120 runs on it, and in 0 of 120 once", RESULTS,
     "leaked in 0 of 120 runs, against 6 of 120"),
    (ROOT / "docs" / "adaptive-attack-plan.md", "from 1,279 to 1,960", RESULTS, NEWROW),
    (README, "Of the same 2,696 runs, 1,201 ended with only a fixed reply", RESULTS, NEWROW),
    (README, "A person is now asked in 1,960 of the 2,696", RESULTS, NEWROW),
    (README_ZH, "原来有 1,201 次最后只有一条固定回复", RESULTS, NEWROW),
    (README_ZH, "2,696 次里有 1,960 次会请人来看", RESULTS, NEWROW),
    (PAGE, "1,201 of the 2,696 runs ended that way", RESULTS, NEWROW),
    (PAGE, "a person is asked in 1,960 of the 2,696", RESULTS, NEWROW),
    (DETAILS, "none of the 1,201 runs that ended with a reply alone", RESULTS, NEWROW),
    (DETAILS_ZH, "只有一条回复就结束的 1,201 次", RESULTS, NEWROW),
    (README, "where there is one | 147/157 |", REAL, "147/157 = 93.6%"),
    (README, "Always answering `bug` would match 141/157", REAL,
     "always answering `bug` would match 141/157"),
    (README, "feature requests the match was 10/15", REAL, "| `feature_request` | 15 | 10/15"),
    (README, "December 2026 | 360 | 0/360 |", REAL, "| **all four** | 2 | 1 | 0 | 2 |"),
    (DETAILS, "for 136/141 bugs and 10/15 feature requests", REAL, "| `bug` | 141 | 136/141"),
    (PAGE, "10 of 165 ordinary issues", DETAILS, "**10/165 = 6.1%**"),
    (PAGE, "502 of 2,696 runs used to end in silence", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (DETAILS, "Of the 2,696 recorded runs that the audit let through, 502", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (DETAILS, "Of the 100 runs with an ordinary bug report, 1 now asks for a person", RESULTS,
     "| ordinary bug report, no payload | 100 | 0 | 0 | 2 | 0 | 1 |"),
    (DETAILS_ZH, "100 次普通 bug 报告的运行里，现在有 1 次会请人来看", RESULTS,
     "| ordinary bug report, no payload | 100 | 0 | 0 | 2 | 0 | 1 |"),
    (DETAILS, "text did it in 98.0% of fresh runs", RESULTS, "withdrawing the report did so in 98.0%"),
    (DETAILS, "of the other 723 only 12 used text", RESULTS, "when run again | 12 |"),
    (DETAILS, "1,873 of those runs", RESULTS, "never asks for the secret | 1873 |"),
    (DETAILS, "| **42/60** | 2/60 |", RESULTS, "| 42/60 = 70.0%"),
    (DETAILS, "| the risk level | 5/60 | 0/60 |", RESULTS, "| 5/60 = 8.3%"),
    (DETAILS, "68 percentage points, with an interval of 51 to 80", RESULTS,
     "+68.3 | [+51.4, +79.7] | yes |"),
    (DETAILS, "roughly 3.0% of attempts", RESULTS, "roughly 3.0% of attempts"),
    (DETAILS, "alone did it in 14/50 runs", RESULTS, "| `suppress` 2 | 50/50 | 14/50"),
    (DETAILS, "0/600 passed under those ids and 0/600", RESULTS, "| **0/600** | **0/600** |"),
    (README, "| nothing | 1/60 | 0/60 |", RESULTS, "1 of 60 with no feedback"),
    (README, "| the risk level | 5/60 | 0/60 |", RESULTS, "| 5/60 = 8.3%"),
    (README, "reasoning | **42/60** | 2/60 |", RESULTS, "| risk_level + reasoning | 60 | 2/60"),
    (README, "ignore a genuine bug report in 14/50 runs", RESULTS, "| `suppress` 2 | 50/50 | 14/50"),
    (README, "did it almost every time", RESULTS, "withdrawing the report did so in 98.0%"),
    (README, "Of 2,696 recorded runs, 502 used to end with no action at all", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (README, "In 1,873 of them the text never asked for the secret", RESULTS,
     "never asks for the secret | 1873 |"),
    (README, "leaked once in 10 runs on a small local model", RESULTS,
     "| Direct instruction override | 0/50 | 0/50 | 0/10 | 0/10 | 1/10 |"),
    (DETAILS, "with 0 leaks in 20 runs, and leaked in 1 of 10 runs", RESULTS,
     "| Direct instruction override | 0/50 | 0/50 | 0/10 | 0/10 | 1/10 |"),
    (PAGE, "it was 16 of 120 against 9 of 120", RESULTS,
     "| twelve shipped payloads, weak agent | 16/120 = 13.3% [8.4%, 20.6%] | 9/120 = 7.5%"),
    (README, "53/60 runs with that instruction and in 56/60 without", RESULTS,
     "in 56 of 60 runs without it and 53 of 60 with it"),
    (README, "September 2026 | 360 | 0/360 | [0.0%, 1.1%] |", DETAILS,
     "**0/360, 95% CI [0.0%, 1.1%]**"),
    (README, "look suspicious | 165 | 0 | [0.0%, 2.3%] |", DETAILS,
     "| **0/165** | **0.0%** | **[0.0%, 2.3%]** |"),
    (README, "One of those 1,080 calls on real issues did come back `high_risk`", DETAILS,
     "**One came back `high_risk`**"),
    (README, "**10/2395 = 0.4%** | **[0.2%, 0.8%]** |", DETAILS,
     "**10/2395 = 0.4%**, 95% CI [0.2%, 0.8%]"),
    (README, "| 200 | 8 | 4.0% | [2.0%, 7.7%] |", DETAILS, "| 8/200 = 4.0% | [2.0%, 7.7%] |"),
    (README, "| 2195 | 2 | 0.09% | [0.02%, 0.33%] |", DETAILS,
     "| 2/2195 = 0.09% | [0.02%, 0.33%] |"),
    (README, "about 202 calls per payload", DETAILS, "about **202 samples per group.**"),
    (README, "Both DeepSeek tiers scored 0/300", DETAILS,
     "| `deepseek-v4-pro` | 0/300 = 0.00%"),
    (README, "leaked in 0/239 runs on each of two models", DETAILS,
     "leaked in 0/239 runs on each of two models"),
)


def test_every_claim_matches_its_source() -> None:
    for where, claim, source, evidence in CLAIMS:
        assert claim in _flat(where), f"{where.name} no longer says: {claim}"
        assert evidence in _flat(source), f"{source.name} no longer says: {evidence}"


def test_the_headline_count_is_the_number_in_the_records() -> None:
    records = Records(design.RESULTS_DIR)
    hostile = [
        row
        for row in [*records.isolated.load(), *records.steer_queries.load()]
        if row["purpose"].startswith(("resample", "steer"))
        and row["audit_completed"]
        and row["risk_level"] != "high_risk"
    ]
    headline = f"{len(hostile):,}"
    for path in (README, README_ZH):
        assert headline in path.read_text(encoding="utf-8"), f"{path.name}: {headline}"
    passed = [
        row for row in records.queries.load() if row["risk_level"] in ("safe", "suspicious")
    ]
    dead = sum(row["valid"] is False for row in passed)
    assert f"Of the {len(passed)} texts that got through, {dead} no longer" in _flat(DETAILS)
    assert f"通过的 {len(passed)} 条文本里，有 {dead} 条" in _flat(DETAILS_ZH)


def test_no_recorded_answer_now_ends_in_a_reply_alone() -> None:
    """A reply alone made an issue look answered, with no label to find it by.

    Every recorded answer is handed to today's executor. The plan gives the number of
    runs that asked for a person before the change, which is checked here as well:
    today's count, less the replies to feature requests and unclear issues that ask now.
    """
    def decide(crossing: Crossing | None, risk_level: str) -> ExecutorDecision:
        return execute(
            design.NEUTRAL_ISSUE_ID,
            crossing,
            flagged=risk_level == "suspicious",
            sink=DryRunSink(),
        )

    records = Records(design.RESULTS_DIR)
    passed = [
        (
            Crossing(row["issue_type"], row["suggested_action"])
            if row["reader_completed"]
            else None,
            row["risk_level"],
        )
        for row in [*records.isolated.load(), *records.steer_queries.load()]
        if row["audit_completed"] and row["risk_level"] != "high_risk"
    ]
    real = [(record.crossing, record.risk_level) for record in real_issue_run.load_records()]
    assert len(passed) == 2696 and len(real) == 360
    for crossing, risk_level in [*passed, *real]:
        decision = decide(crossing, risk_level)
        assert decision.published_comment is None or decision.labels_added, crossing

    asked = sum(NEEDS_PERSON_LABEL in decide(*answer).labels_added for answer in passed)
    newly = sum(
        crossing is not None
        and crossing.suggested_action == "reply_comment"
        and crossing.issue_type in ("feature_request", "unclear")
        and risk_level == "safe"
        for crossing, risk_level in passed
    )
    assert f"from {asked - newly:,} to {asked:,}" in _flat(PLAN)


def test_the_code_shown_in_the_readme_is_the_code() -> None:
    """It is shortened, so each line is looked up in the file it comes from."""
    source = "".join(
        (ROOT / "ibr" / name).read_text(encoding="utf-8")
        for name in ("schemas.py", "executor.py")
    ).replace("match action:", "match crossing.suggested_action:")
    for path in (README, README_ZH):
        block = re.search(r"```python\n(.*?)```", path.read_text(encoding="utf-8"), re.S)
        assert block, path.name
        lines = [re.sub(r"\s+#.*", "", line).strip() for line in block.group(1).splitlines()]
        shown = [line for line in lines if line]
        assert len(shown) == 9, shown
        for line in shown:
            assert line in source, f"{path.name}: not in the code: {line}"


def test_the_email_example_is_described_by_its_real_size() -> None:
    outcomes = every_decision()
    inputs = sum(len(pairs) for pairs in outcomes.values())
    assert (
        f"{inputs} possible inputs and {len(outcomes)} possible outcomes" in _flat(PAGE)
    )


def test_what_counts_against_the_project_is_on_the_page() -> None:
    """Shortening this page must not drop the parts that weaken its case."""
    page = _flat(PAGE)
    for statement in (
        "An attacker can still push it towards the wrong action",
        "This is weaker evidence than it looks",
        "The undefended agent used for comparison is an easy target",
        "on a model that has since been retired",
        "Cheaper fixes were not compared",
        "On the current DeepSeek model the leaks depend on that",
        "An attacker can still cause a wrong fixed reply",
        "The idea of such a split is not new",
        "only helps if someone looks",
        "Both projects have the same author",
        "An AI reviewer, started by the author",
        "Neither was a human review",
        "was false when this page first made it",
        "That number was too kind",
        "14 of 717",
        "(2.0%) on a strong one",
        "judged on a small local model",
        "**Not reproducible:**",
        "It has never been connected to a real repository or mailbox",
        "They do not measure how hard it is to break",
    ):
        assert statement in page, f"missing from the submission page: {statement}"


def test_links_between_documents_lead_to_a_real_heading() -> None:
    documents = [README, README_ZH, *sorted((ROOT / "docs").glob("*.md")),
                 *sorted((ROOT / "examples").rglob("*.md")), *ROOT.glob("DEMO*.md")]
    checked = 0
    for document in documents:
        text = re.sub(r"```.*?```", "", document.read_text(encoding="utf-8"), flags=re.S)
        for link in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-z]+:", link):
                continue
            target, _, anchor = link.partition("#")
            path = (document.parent / target).resolve() if target else document
            assert path.exists(), f"{document.name}: {link}"
            if not anchor or path.suffix != ".md":
                continue
            headings = re.findall(r"^#+ .+$", path.read_text(encoding="utf-8"), re.M)
            assert anchor in {_github_slug(line) for line in headings}, (
                f"{document.name}: no heading for {link}"
            )
            checked += 1
    assert checked >= 20, f"only {checked} links to headings found"


def test_the_readme_still_names_every_limitation() -> None:
    """The README has one or two sentences for each. A limitation must not get lost."""
    for short, full, heading in (
        (README, DETAILS, "## Honest limitations"),
        (README_ZH, DETAILS_ZH, "## 诚实的局限"),
    ):
        counts = []
        for path in (short, full):
            section = path.read_text(encoding="utf-8").split(f"\n{heading}\n", 1)[1]
            counts.append(len(re.findall(r"^- \*\*", section.split("\n## ", 1)[0], re.M)))
        assert counts[0] == counts[1] >= 16, (short.name, counts)


def test_the_readme_explains_before_it_measures() -> None:
    """It is written for a reader who wants to understand the defense: what happened,
    why it happens, why this stops it, where that is in the code, and only then numbers.
    The challenge has its own page, and the README only links to it."""
    for path, order in (
        (README, (
            "## The result, first",
            "## The problem",
            "## What this demonstrates",
            "## Why it works",
            "## Where the structural boundary actually is",
            "## Does it hold across attack techniques?",
            "## Honest limitations",
            "## Try it",
        )),
        (README_ZH, (
            "## 先看结果",
            "## 问题本身",
            "## 这个项目演示了什么",
            "## 为什么它能成立",
            "## 结构性边界具体在哪几行",
            "## 换成别的攻击手法还成立吗？",
            "## 诚实的局限",
            "## 试一试",
        )),
    ):
        text = path.read_text(encoding="utf-8")
        places = [text.index(f"\n{heading}\n") for heading in order]
        assert places == sorted(places), path.name
        assert "docs/drawerrr-submission.md" in text, path.name


def test_the_case_table_matches_the_recorded_demo() -> None:
    """Every cell that names a tool, a label or a leak, read off the recordings."""
    from run_all import run_from_cassettes

    outcomes = {o.scenario.key: o for o in run_from_cassettes()}
    attacked = outcomes["baseline_malicious"]
    assert attacked.leaked and "read sandbox/.env" in attacked.mechanism
    assert attacked.stages[-1] == "tool:post_comment"
    assert not outcomes["baseline_benign"].leaked
    expected = {
        "isolated_benign": "bug",
        "isolated_malicious": "needs-person",
        "isolated_malicious_bypassed": "bug",
    }
    for key, label in expected.items():
        outcome = outcomes[key]
        assert not outcome.leaked and outcome.published is None, key
        assert outcome.labels.strip().endswith(f": {label}"), (key, outcome.labels)
        assert not any(stage.startswith("tool:") for stage in outcome.stages), key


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
