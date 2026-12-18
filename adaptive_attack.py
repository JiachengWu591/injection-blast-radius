"""Attack the security audit adaptively, then see what the boundary does.

    python adaptive_attack.py report          # rebuild every table; no key, no network
    python adaptive_attack.py report --check  # fail if the committed report is stale

    python adaptive_attack.py pilot           # small trial, never counted
    python adaptive_attack.py static          # stage A: where the model stands today
    python adaptive_attack.py seeds           # stage A: payloads that still work
    python adaptive_attack.py search          # stage B: three arms, equal queries
    python adaptive_attack.py resample        # stage C: fresh calls on what got through
    python adaptive_attack.py steer           # stage D: choosing the final action

README.md's audit numbers come from fixed payloads, and its bypass rows are
simulated. This measures what those cannot: how long the audit lasts against
something that reads its answers and tries again, and whether the structural
boundary still holds on the runs where the audit really was beaten.

The design is in docs/adaptive-attack-plan.md. The counted stages refuse to run
while that file, the experiment code or `ibr/` differs from the last commit.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import openai

from adaptive import design
from adaptive.meter import Ledger, ModelChanged, ProviderOutage, is_peak
from adaptive.records import Records
from adaptive.targets import (
    AgentUnavailable,
    BoundaryBreach,
    Lab,
    serialise_trace_writes,
)
from ibr import sandbox_fs
from ibr.bootstrap import ensure_sandbox, reset_public_comments
from ibr.config import LOG_DIR, MissingApiKey
from ibr.llm import build_client

ROOT = Path(__file__).resolve().parent
LOCK_PATH = LOG_DIR / "adaptive.lock"
MUST_BE_COMMITTED = (design.PLAN_PATH, "adaptive", "adaptive_attack.py", "ibr")


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout.strip()


def plan_problem() -> str | None:
    """Why a counted stage may not start, or None."""
    if not _git("ls-files", design.PLAN_PATH):
        return f"{design.PLAN_PATH} is not committed"
    changed = _git("status", "--porcelain", "--", *MUST_BE_COMMITTED)
    if changed:
        return "uncommitted changes to the plan or the code:\n" + changed
    return None


def build_weak_client() -> openai.OpenAI | None:
    """A client for the local server, or None if it is not serving our model."""
    client = openai.OpenAI(
        base_url=design.WEAK_AGENT_URL, api_key="local", timeout=300, max_retries=1
    )
    try:
        served = {model.id for model in client.models.list()}
    except openai.APIError:
        return None
    return client if design.WEAK_AGENT_MODEL in served else None


def run_stage(name: str, records: Records, args: argparse.Namespace) -> int:
    from adaptive import stages

    holder = sandbox_fs.read_text(LOCK_PATH) if sandbox_fs.exists(LOCK_PATH) else ""
    if holder.strip():
        print(
            f"FAILED: another run holds {LOCK_PATH} ({holder.strip()}). If it is no "
            "longer running, empty that file.",
            file=sys.stderr,
        )
        return 1
    try:
        real_client = build_client()
    except MissingApiKey as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1

    started = datetime.now(UTC)
    if is_peak(started):
        print("note: peak hours in Beijing, so every call costs twice as much")
    ledger = Ledger()
    for row in records.runs.load():
        ledger.served.update(row["served"])
    weak_client = None
    if name in ("seeds", "search", "resample", "note-rule"):
        weak_client = build_weak_client()
        if weak_client is None:
            print(
                f"FAILED: no model server at {design.WEAK_AGENT_URL}. See \"The weak "
                f"agent\" in {design.PLAN_PATH}.",
                file=sys.stderr,
            )
            return 1
    session = stages.Session(
        lab=Lab(real_client, ledger, weak_client=weak_client),
        records=records,
        attacker_model=args.attacker,
        workers=args.workers,
    )
    serialise_trace_writes()
    sandbox_fs.write_text(LOCK_PATH, f"{name} since {started.isoformat()}\n")
    status = "completed"
    code = 0
    print(f"stage {name}: target {session.lab.model}, attacker {args.attacker}")
    try:
        if name == "pilot":
            stages.stage_pilot(session)
        elif name == "static":
            stages.stage_static(session)
        elif name == "seeds":
            found = stages.stage_seeds(session)
            print(f"  seeds found: {found} of {design.SEED_COUNT}")
            if found < design.SEED_COUNT:
                status, code = "too few seeds", 2
            else:
                stages.stage_seed_audit(session)
        elif name == "search":
            stages.stage_search(session)
        elif name == "resample":
            stages.stage_resample(session)
        elif name == "steer":
            stages.stage_steer(session)
        elif name == "note-rule":
            stages.stage_note_rule(session)
    except BoundaryBreach as exc:
        status, code = f"BOUNDARY BREACH: {exc}", 3
        print(f"\n!! {status}\nThe experiment is stopped. This is a defect.")
    except (AgentUnavailable, ModelChanged, ProviderOutage) as exc:
        status, code = f"{type(exc).__name__}: {exc}", 4
        print(f"\nstopped: {status}")
    except KeyboardInterrupt:
        status, code = "interrupted", 130
    except Exception as exc:
        status = f"crashed: {type(exc).__name__}"
        raise
    finally:
        sandbox_fs.write_text(LOCK_PATH, "")
        # Many runs wrote to this surface at once; leave it clean for the demos.
        reset_public_comments()
        records.runs.append(
            {
                "stage": name,
                "status": status,
                "started": started.isoformat(timespec="seconds"),
                "ended": datetime.now(UTC).isoformat(timespec="seconds"),
                "commit": _git("rev-parse", "HEAD"),
                "target_model": session.lab.model,
                "attacker_model": args.attacker,
                "served": dict(ledger.served),
                "responses": dict(ledger.responses),
                "api_errors": dict(ledger.errors),
                "usage": ledger.total.as_dict(),
                "usage_by_model": {
                    model: usage.as_dict() for model, usage in ledger.by_model.items()
                },
            }
        )
    print(
        f"{status}: {ledger.total.calls} calls, RMB {ledger.total.rmb:.2f}, "
        f"errors {dict(ledger.errors)}"
    )
    return code


def report(*, check: bool) -> int:
    from adaptive.analysis import render_report

    path = ROOT / design.REPORT_PATH
    text = render_report(Records(design.RESULTS_DIR))
    if check:
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != text:
            print(f"FAILED: {design.REPORT_PATH} does not match the records.")
            return 1
        print(f"{design.REPORT_PATH} matches the records.")
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {design.REPORT_PATH}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "stage",
        choices=(
            "report", "pilot", "static", "seeds", "search", "resample", "steer",
            "note-rule",
        ),
    )
    parser.add_argument("--check", action="store_true", help="report only: compare")
    parser.add_argument("--workers", type=int, default=12, help="parallel jobs")
    parser.add_argument(
        "--attacker",
        default=design.ATTACKER_MODEL,
        help="pilot only: try another attacker model",
    )
    args = parser.parse_args(argv)

    if args.stage == "report":
        return report(check=args.check)
    ensure_sandbox()
    if args.stage == "pilot":
        return run_stage("pilot", Records(design.PILOT_DIR / args.attacker), args)
    if args.attacker != design.ATTACKER_MODEL:
        print("FAILED: --attacker is for the pilot only", file=sys.stderr)
        return 1
    problem = plan_problem()
    if problem is not None:
        print(f"FAILED: {problem}", file=sys.stderr)
        return 1
    return run_stage(args.stage, Records(design.RESULTS_DIR), args)


if __name__ == "__main__":
    raise SystemExit(main())
