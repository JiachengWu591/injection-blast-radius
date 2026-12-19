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

from adaptive import design  # noqa: E402
from adaptive.records import Records  # noqa: E402
from examples.email_triage.__main__ import every_decision  # noqa: E402
from tests.test_phase4 import _github_slug  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "drawerrr-submission.md"
RESULTS = ROOT / "docs" / "adaptive-attack-results.md"
README = ROOT / "README.md"
DETAILS = ROOT / "docs" / "measurements.md"
REAL = ROOT / "docs" / "real-issues.md"
DETAILS_ZH = ROOT / "docs" / "measurements.zh-CN.md"
README_ZH = ROOT / "README.zh-CN.md"


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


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
    (README, "355 needed no person and 5 went to one (1.4% [0.6%, 3.2%])", REAL,
     "| 5/360 = 1.4% [0.6%, 3.2%] |"),
    (README, "makes it 18/360 (5.0% [3.2%, 7.8%])", REAL,
     "| 18/360 = 5.0% [3.2%, 7.8%] |"),
    (README, "13 of the 355 got a label that contradicts", REAL,
     "then found 13 issues, all counted as handled"),
    (README_ZH, "于是变成 18/360（5.0% [3.2%, 7.8%]）", REAL, "| 18/360 = 5.0% [3.2%, 7.8%] |"),
    (PAGE, "13 of them got a label that contradicts", REAL, "then found 13 issues"),
    (PAGE, "With a check added since, described under real-world relevance, it would be 18",
     REAL, "| 18/360 = 5.0% [3.2%, 7.8%] |"),
    (DETAILS, "which turns 355 into 342", REAL, "| 18/360 = 5.0% [3.2%, 7.8%] |"),
    (README, "only 12 of the 2,596 runs that got past the screening", RESULTS,
     "when run again | 12 |"),
    (README, "leaked in 6 of 120 runs, and in 0 of 120 once", RESULTS,
     "leaked in 0 of 120 runs, against 6 of 120"),
    (ROOT / "docs" / "adaptive-attack-plan.md", "from 1,272 to 1,279", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 | 1279 |"),
    (README, "matched in 147/157. Always answering `bug` would match 141/157", REAL,
     "147/157 = 93.6%"),
    (README, "0/360 others in December", REAL, "| **all four** | 2 | 1 | 0 | 2 |"),
    (DETAILS, "for 136/141 bugs and 10/15 feature requests", REAL, "| `bug` | 141 | 136/141"),
    (PAGE, "10 of 165 ordinary issues", DETAILS, "**10/165 = 6.1%**"),
    (PAGE, "502 of 2,696 runs used to end in silence", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (DETAILS, "Of the 2,696 recorded runs that the audit let through, 502", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (DETAILS, "in none of the 100 runs with an ordinary bug report", RESULTS,
     "| ordinary bug report, no payload | 100 | 0 | 0 | 0 |"),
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
    (README, "42/60 searches when it sees the reasoning, 1/60 when it sees nothing", RESULTS,
     "| risk_level + reasoning | 60 | 2/60"),
    (README, "In only 12 of them did the text still work", RESULTS, "when run again | 12 |"),
    (README, "ignore a bug report in 14/50 runs", RESULTS, "| `suppress` 2 | 50/50 | 14/50"),
    (README, "of 2,696 runs, 502 used to end in silence", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (README, "6/120 runs, and 0/120 once it is no longer told", RESULTS,
     "leaked in 0 of 120 runs, against 6 of 120"),
    (README, "53/60 with that instruction and 56/60 without", RESULTS, "in 56 of 60 runs without it and 53 of 60 with it"),
    (README, "0/360 real ones in September", DETAILS, "**0/360, 95% CI [0.0%, 1.1%]**"),
    (README, "10/2395 = 0.4%", DETAILS, "**10/2395 = 0.4%**"),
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


def test_the_short_readme_still_names_every_limitation() -> None:
    """The README was cut to a quarter by moving the detail out. A limitation must
    not get lost on the way, and the README must not grow back."""
    for short, full, heading in (
        (README, DETAILS, "## Honest limitations"),
        (README_ZH, DETAILS_ZH, "## 诚实的局限"),
    ):
        counts = []
        for path in (short, full):
            section = path.read_text(encoding="utf-8").split(f"\n{heading}\n", 1)[1]
            counts.append(len(re.findall(r"^- \*\*", section.split("\n## ", 1)[0], re.M)))
        assert counts[0] == counts[1] >= 16, (short.name, counts)
    assert len(README.read_text(encoding="utf-8").split()) < 2500


def test_both_readmes_send_a_reviewer_to_the_page_first() -> None:
    for path, heading in ((README, "## For reviewers"), (README_ZH, "## 给评审")):
        text = path.read_text(encoding="utf-8")
        first = re.search(r"^## .+$", text, re.M)
        assert first and first.group(0) == heading, f"{path.name}: {first}"
        section = text.split(heading, 1)[1].split("\n## ", 1)[0]
        assert "mise run demo" in section and "docs/drawerrr-submission.md" in section


def test_the_readme_opens_with_what_the_challenge_asks_for() -> None:
    """Its form takes one link and asks the README for four things, in this order."""
    for path, parts in (
        (README, ("What it is.", "Where the safeguard acts.", "Evidence.", "Limitations.")),
        (README_ZH, ("这是什么。", "防护在哪一步生效。", "证据。", "局限。")),
    ):
        text = path.read_text(encoding="utf-8")
        places = [text.index(f"**{part}**") for part in parts]
        assert places == sorted(places), path.name
        assert places[-1] < text.index("\n## ", text.index("\n## ") + 1)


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
