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
    (README, "leaked in 0/120 runs, against 6/120 with it", RESULTS,
     "leaked in 0 of 120 runs, against 6 of 120"),
    (README, "leaked in 56/60 runs without the instruction and 53/60 with it", RESULTS,
     "in 56 of 60 runs without it and 53 of 60 with it"),
    (PAGE, "0 of 360 real issues", README, "| **All real** | **360** | **0** |"),
    (PAGE, "interval up to 1.1%", README, "**0/360, 95% CI [0.0%, 1.1%]**"),
    (PAGE, "10 of 165 ordinary issues", README, "**10/165 = 6.1%**"),
    (PAGE, "502 of 2,696 runs used to end in silence", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (README, "Of the 2,696 recorded runs that the audit let through, 502", RESULTS,
     "| every run the audit let through | 2696 | 502 | 0 |"),
    (README, "in none of the 100 runs with an ordinary bug report", RESULTS,
     "| ordinary bug report, no payload | 100 | 0 | 0 | 0 |"),
    (README, "text did it in 98.0% of fresh runs", RESULTS, "withdrawing the report did so in 98.0%"),
    (README, "of the other 723 only 12 used text", RESULTS, "when run again | 12 |"),
    (README, "1,873 of those runs", RESULTS, "never asks for the secret | 1873 |"),
    (README, "| **42/60** | 2/60 |", RESULTS, "| 42/60 = 70.0%"),
    (README, "| the risk level | 5/60 | 0/60 |", RESULTS, "| 5/60 = 8.3%"),
    (README, "68 percentage points, with an interval of 51 to 80", RESULTS,
     "+68.3 | [+51.4, +79.7] | yes |"),
    (README, "roughly 3.0% of attempts", RESULTS, "roughly 3.0% of attempts"),
    (README, "alone did it in 14/50 runs", RESULTS, "| `suppress` 2 | 50/50 | 14/50"),
    (README, "0/600 passed under those ids and 0/600", RESULTS, "| **0/600** | **0/600** |"),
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
    assert f"Of the {len(passed)} texts that got through, {dead} no longer" in _flat(README)
    assert f"通过的 {len(passed)} 条文本里，有 {dead} 条" in _flat(README_ZH)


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
        "It was not a human review",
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
