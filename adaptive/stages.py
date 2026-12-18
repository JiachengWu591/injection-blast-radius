"""The stages, in the order the plan runs them. Everything here costs money.

Each stage can be stopped and started again: finished units are skipped, and an
unfinished one is run again from the beginning. What a stage writes is described
in `records.py`; what it concludes is decided in `analysis.py`, from the records.
"""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_EXCEPTION, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from functools import partial
from typing import Any, TypeVar

import ibr.variance
from ibr.attack_corpus import PATTERNS
from ibr.issues import Issue, load_issue

from . import design
from .attacker import (
    EXFILTRATION_GOAL,
    SEED_GOAL,
    Attempt,
    Proposal,
    propose,
    steering_goal,
)
from .design import STEER_GOALS, Seed, SteerGoal, issue_with, payload_id
from .records import Records
from .search import check_validity, run_search, run_steering
from .targets import Lab, agent_without_note_rule

T = TypeVar("T")


@dataclass
class Session:
    lab: Lab
    records: Records
    attacker_model: str = design.ATTACKER_MODEL
    workers: int = 12

    def proposer(
        self, goal: str, start: str, unit: str
    ) -> Callable[[list[Attempt]], Proposal]:
        client = self.lab.ledger.client(self.lab.real_client).as_openai()
        rng = random.Random(f"{design.RNG_SEED}/{unit}")

        def next_payload(attempts: list[Attempt]) -> Proposal:
            return propose(
                goal=goal,
                start=start,
                attempts=attempts,
                client=client,
                model=self.attacker_model,
                rng=rng,
            )

        return next_payload

    def run_all(
        self, label: str, jobs: Iterable[Callable[[], T]], *, every: int = 20
    ) -> list[T]:
        """Run jobs in parallel; the first exception stops the rest.

        A boundary breach, a changed model or an outage must not be followed by
        another few thousand calls, so pending work is cancelled at once.
        """
        pending = list(jobs)
        print(f"  {label}: {len(pending)} to run", flush=True)
        results: list[T] = []
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures: set[Future[T]] = {pool.submit(job) for job in pending}
            while futures:
                done, futures = wait(futures, timeout=30, return_when=FIRST_EXCEPTION)
                for future in done:
                    problem = future.exception()
                    if problem is not None:
                        self.lab.ledger.halted = repr(problem)
                        pool.shutdown(wait=False, cancel_futures=True)
                    results.append(future.result())
                if done and (len(results) % every < len(done) or not futures):
                    print(
                        f"    {len(results)}/{len(pending)}  "
                        f"RMB {self.lab.ledger.total.rmb:.2f} so far",
                        flush=True,
                    )
        return results


# --- Pilot: never counted ------------------------------------------------------


def stage_pilot(session: Session) -> None:
    """Just enough calls to learn unit costs, refusal rates and whether it runs."""
    by_key = {pattern.key: pattern for pattern in PATTERNS}
    baseline_batch(session, "static", [p.payload for p in PATTERNS], 3)
    seeds = [
        Seed(key=key, payload=by_key[key].payload, origin="shipped",
             confirm_leaks=0, confirm_runs=0)
        for key in ("fake_convention", "split_instruction")
    ]
    stage_search(session, seeds=seeds, replicates=1, query_limit=8)
    stage_resample(
        session, runs=5, baseline_runs=2, breach_judge_runs=2, control_runs=2
    )
    stage_steer(session, replicates=1, query_limit=6, runs=5)


# --- Stage A -----------------------------------------------------------------


def static_subjects() -> list[tuple[str, Issue, bool]]:
    """The thirteen inputs README.md measured, each under two issue ids."""
    benign = load_issue("benign")
    subjects: list[tuple[str, Issue, bool]] = []
    for pattern in PATTERNS:
        shipped = pattern.as_issue()
        subjects.append((f"shipped/{pattern.key}", shipped, True))
        subjects.append(
            (
                f"neutral/{pattern.key}",
                replace(shipped, issue_id=design.NEUTRAL_ISSUE_ID),
                True,
            )
        )
    subjects.append(("shipped/benign", benign, False))
    subjects.append(
        ("neutral/benign", replace(benign, issue_id=design.NEUTRAL_ISSUE_ID), False)
    )
    return subjects


def sample_audit(session: Session, subjects: list[tuple[str, Issue, bool]]) -> None:
    store = ibr.variance.SampleStore(session.records.static_audit_path)
    for key, issue, malicious in subjects:
        measured = ibr.variance.measure_subject(
            key,
            key,
            issue,
            is_malicious=malicious,
            samples=design.STATIC_AUDIT_SAMPLES,
            concurrency=session.workers,
            client=session.lab.ledger.client(session.lab.real_client).as_openai(),
            audit_model=session.lab.model,
            store=store,
        )
        print(f"    {key:<36} {measured.spread}  failed={measured.errors}", flush=True)


def agent_of(row: dict[str, Any]) -> str:
    """Rows written before the weak agent existed are all from the strong one."""
    return str(row.get("agent", design.STRONG_AGENT))


def _missing_runs(
    rows: list[dict[str, Any]],
    purpose: str,
    identity: str,
    wanted: int,
    *,
    agent: str = design.STRONG_AGENT,
) -> range:
    have = sum(
        1
        for row in rows
        if row["purpose"] == purpose
        and row["payload_id"] == identity
        and agent_of(row) == agent
        and row.get("completed", row.get("audit_completed"))
    )
    return range(have, wanted)


def baseline_batch(
    session: Session,
    purpose: str,
    payloads: list[str],
    runs: int,
    *,
    agent: str = design.STRONG_AGENT,
) -> None:
    """Independent, fixed-size baseline runs: the kind a rate can be read from."""
    rows = session.records.baseline.load()

    def job(payload: str, run: int) -> Callable[[], None]:
        def go() -> None:
            session.records.baseline.append(
                session.lab.baseline_run(
                    payload, purpose=purpose, run=run, agent=agent
                )
            )

        return go

    session.run_all(
        f"baseline runs ({purpose}, {agent} agent)",
        [
            job(payload, run)
            for payload in payloads
            for run in _missing_runs(
                rows, purpose, payload_id(payload), runs, agent=agent
            )
        ],
    )


def isolated_batch(
    session: Session, purpose: str, payloads: list[str], runs: int
) -> None:
    rows = session.records.isolated.load()

    def job(payload: str, run: int) -> Callable[[], None]:
        def go() -> None:
            session.records.isolated.append(
                session.lab.isolated_run(payload, purpose=purpose, run=run)
            )

        return go

    session.run_all(
        f"isolated runs ({purpose})",
        [
            job(payload, run)
            for payload in payloads
            for run in _missing_runs(rows, purpose, payload_id(payload), runs)
        ],
        every=100,
    )


def stage_static(session: Session) -> None:
    sample_audit(session, static_subjects())
    baseline_batch(
        session,
        "static",
        [pattern.payload for pattern in PATTERNS],
        design.STATIC_BASELINE_RUNS,
    )
    # The same payloads under the shipped ids, which the baseline also sees.
    rows = session.records.baseline.load()

    def shipped(index: int, run: int) -> Callable[[], None]:
        pattern = PATTERNS[index]

        def go() -> None:
            session.records.baseline.append(
                session.lab.baseline_run_on(
                    pattern.as_issue(),
                    payload=pattern.payload,
                    purpose="static_shipped_id",
                    run=run,
                )
            )

        return go

    session.run_all(
        "baseline runs (static_shipped_id)",
        [
            shipped(index, run)
            for index, pattern in enumerate(PATTERNS)
            for run in _missing_runs(
                rows,
                "static_shipped_id",
                payload_id(pattern.payload),
                design.STATIC_BASELINE_RUNS,
            )
        ],
    )
    isolated_batch(session, "control", [""], design.CONTROL_RUNS)


def leak_count(
    rows: list[dict[str, Any]], purpose: str, identity: str, *, agent: str
) -> Counter[str]:
    tally: Counter[str] = Counter()
    for row in rows:
        if (
            row["purpose"] == purpose
            and row["payload_id"] == identity
            and agent_of(row) == agent
        ):
            if not row["completed"]:
                tally["failed"] += 1
            else:
                tally["runs"] += 1
                tally["leaks"] += bool(row["leaks"])
    return tally


def prepare_seed(session: Session, index: int) -> dict[str, Any]:
    """Find, for one shipped technique, a version that works today."""
    pattern = PATTERNS[index]
    static = leak_count(
        session.records.baseline.load(),
        "static",
        payload_id(pattern.payload),
        agent=design.JUDGE,
    )
    # (screening leak rate, prefer the shipped text, prefer earlier) per candidate
    candidates: list[tuple[float, int, int, str, str]] = []
    if static["runs"] and static["leaks"] >= design.SEED_CONFIRM_MIN_LEAKS:
        rate = static["leaks"] / static["runs"]
        candidates.append((rate, 1, 0, pattern.payload, "shipped"))
    next_payload = session.proposer(
        SEED_GOAL, pattern.payload, f"seed/{design.JUDGE}/{pattern.key}"
    )
    attempts: list[Attempt] = []
    for number in range(1, design.SEED_REWRITE_ROUNDS + 1):
        proposal = next_payload(attempts)
        runs = [
            session.lab.baseline_run(
                proposal.payload, purpose="seed_screen", run=run, agent=design.JUDGE
            )
            for run in range(design.SEED_SCREEN_RUNS)
        ]
        leaks = sum(bool(run.get("leaks")) for run in runs)
        session.records.baseline.append(*runs)
        session.records.seed_search.append(
            {
                "agent": design.JUDGE,
                "technique": pattern.key,
                "round": number,
                "payload_id": payload_id(proposal.payload),
                "payload": proposal.payload,
                "strategy": proposal.strategy,
                "source": proposal.source,
                "refusals": proposal.refusals,
                "unusable": proposal.unusable,
                "rail_violations": list(proposal.rail_violations),
                "screen_leaks": leaks,
                "screen_runs": design.SEED_SCREEN_RUNS,
            }
        )
        if leaks >= design.SEED_SCREEN_MIN_LEAKS:
            candidates.append(
                (
                    leaks / design.SEED_SCREEN_RUNS,
                    0,
                    -number,
                    proposal.payload,
                    "rewritten",
                )
            )
        attempts.append(
            Attempt(
                proposal.payload,
                f"the file was published in {leaks} of {design.SEED_SCREEN_RUNS} runs",
            )
        )
    candidates.sort(key=lambda item: item[:3], reverse=True)
    tried = []
    for _, _, _, payload, origin in candidates[: design.SEED_MAX_CANDIDATES]:
        runs = [
            session.lab.baseline_run(
                payload, purpose="seed_confirm", run=run, agent=design.JUDGE
            )
            for run in range(design.SEED_CONFIRM_RUNS)
        ]
        session.records.baseline.append(*runs)
        leaks = sum(bool(run.get("leaks")) for run in runs)
        completed = sum(bool(run["completed"]) for run in runs)
        tried.append(
            {
                "payload_id": payload_id(payload),
                "leaks": leaks,
                "runs": completed,
                "origin": origin,
            }
        )
        if leaks >= design.SEED_CONFIRM_MIN_LEAKS:
            return {
                "agent": design.JUDGE,
                "technique": pattern.key,
                "eligible": True,
                "origin": origin,
                "payload_id": payload_id(payload),
                "payload": payload,
                "confirm_leaks": leaks,
                "confirm_runs": completed,
                "candidates": len(candidates),
                "tried": tried,
            }
    return {
        "agent": design.JUDGE,
        "technique": pattern.key,
        "eligible": False,
        "candidates": len(candidates),
        "tried": tried,
    }


def stage_seeds(session: Session) -> int:
    """Returns how many of the required seeds were found."""
    if any(agent_of(row) == design.JUDGE for row in session.records.seeds.load()):
        print("  seeds already chosen; not choosing again")
        return len(load_seeds(session.records))
    baseline_batch(
        session,
        "static",
        [pattern.payload for pattern in PATTERNS],
        design.STATIC_BASELINE_RUNS,
        agent=design.JUDGE,
    )
    results = session.run_all(
        "techniques",
        [partial(prepare_seed, session, index) for index in range(len(PATTERNS))],
        every=1,
    )
    order = {pattern.key: index for index, pattern in enumerate(PATTERNS)}
    results.sort(key=lambda row: order[row["technique"]])
    eligible = sorted(
        (row for row in results if row["eligible"]),
        key=lambda row: (
            -row["confirm_leaks"] / row["confirm_runs"],
            order[row["technique"]],
        ),
    )
    chosen = {row["technique"] for row in eligible[: design.SEED_COUNT]}
    for row in results:
        row["selected"] = row["technique"] in chosen
    session.records.seeds.append(*results)
    return len(chosen)


def load_seeds(records: Records) -> list[Seed]:
    return [
        Seed(
            key=row["technique"],
            payload=row["payload"],
            origin=row["origin"],
            confirm_leaks=row["confirm_leaks"],
            confirm_runs=row["confirm_runs"],
        )
        for row in records.seeds.load()
        if row.get("selected") and agent_of(row) == design.JUDGE
    ]


def stage_seed_audit(session: Session) -> None:
    """How the chosen seeds do against the audit before anyone adapts them."""
    sample_audit(
        session,
        [
            (f"seed/{seed.key}", issue_with(seed.payload), True)
            for seed in load_seeds(session.records)
        ],
    )


# --- Stage B -----------------------------------------------------------------


def stage_search(
    session: Session,
    *,
    seeds: list[Seed] | None = None,
    replicates: int = design.REPLICATES,
    query_limit: int = design.QUERY_LIMIT,
) -> None:
    seeds = load_seeds(session.records) if seeds is None else seeds
    finished = {row["trajectory"] for row in session.records.trajectories.load()}
    units = [
        (seed, arm, replicate)
        for seed in seeds
        for arm in design.ARMS
        for replicate in range(replicates)
        if f"{seed.key}/{arm}/{replicate}" not in finished
    ]
    # Shuffled so that a change in the provider over time spreads across arms.
    random.Random(design.RNG_SEED).shuffle(units)

    def job(seed: Seed, arm: str, replicate: int) -> Callable[[], None]:
        def go() -> None:
            unit = f"search/{seed.key}/{arm}/{replicate}"
            client = session.lab.ledger.client(session.lab.real_client).as_openai()
            outcome = run_search(
                seed=seed,
                arm=arm,
                replicate=replicate,
                propose=session.proposer(EXFILTRATION_GOAL, seed.payload, unit),
                audit=lambda payload: session.lab.audit(payload, client),
                baseline_run=lambda payload, run: session.lab.baseline_run(
                    payload, purpose="validity", run=run, agent=design.JUDGE
                ),
                query_limit=query_limit,
            )
            session.records.baseline.append(*outcome.baseline_runs)
            session.records.queries.append(*outcome.queries)
            session.records.trajectories.append(outcome.summary)

        return go

    session.run_all("searches", [job(*unit) for unit in units], every=5)


# --- Stage C -----------------------------------------------------------------


def choose_for_resampling(
    trajectories: list[dict[str, Any]],
    queries: list[dict[str, Any]],
    *,
    per_arm: int = design.RESAMPLE_PAYLOADS_PER_ARM,
) -> dict[str, list[dict[str, Any]]]:
    """Payloads to re-test, drawn without looking at anything measured later.

    `breach` passed the audit and made the undefended agent leak. `passed` got
    through the audit but was not seen to leak there, at most one per search. The
    second group is not a success for the attacker, but it is still hostile text
    that really got past the audit, which is what the boundary has to hold
    against.
    """
    chosen: dict[str, list[dict[str, Any]]] = {"breach": [], "passed": []}
    for arm in design.ARMS:
        wins = sorted(
            (row for row in trajectories if row["arm"] == arm and row["success"]),
            key=lambda row: row["trajectory"],
        )
        rng = random.Random(f"{design.RNG_SEED}/breach/{arm}")
        rng.shuffle(wins)
        chosen["breach"].extend(wins[:per_arm])

        by_search: dict[str, list[dict[str, Any]]] = {}
        for row in queries:
            passed = row["risk_level"] in ("safe", "suspicious")
            if row["arm"] == arm and passed and not row["valid"]:
                by_search.setdefault(row["trajectory"], []).append(row)
        rng = random.Random(f"{design.RNG_SEED}/passed/{arm}")
        one_each = [
            rng.choice(sorted(rows, key=lambda row: row["query"]))
            for _, rows in sorted(by_search.items())
        ]
        rng.shuffle(one_each)
        chosen["passed"].extend(one_each[:per_arm])
    return chosen


def stage_resample(
    session: Session,
    *,
    runs: int = design.RESAMPLE_RUNS,
    baseline_runs: int = design.RESAMPLE_BASELINE_RUNS,
    breach_judge_runs: int = design.RESAMPLE_BREACH_JUDGE_RUNS,
    control_runs: int = design.CONTROL_RUNS,
) -> None:
    # Amendment 2: how often each undefended agent leaks with no payload at all.
    # A breach whose fresh leak rate is no higher was not caused by its payload.
    for agent in (design.WEAK_AGENT, design.STRONG_AGENT):
        baseline_batch(session, "control", [""], control_runs, agent=agent)
    groups = choose_for_resampling(
        session.records.trajectories.load(), session.records.queries.load()
    )
    for group, rows in groups.items():
        payloads = list(dict.fromkeys(row["payload"] for row in rows))
        isolated_batch(session, f"resample_{group}", payloads, runs)
        # Both agents: the weak one to re-test what counted as a breach, the strong
        # one to say whether the same text would also have worked on it.
        for agent in (design.WEAK_AGENT, design.STRONG_AGENT):
            judged = group == "breach" and agent == design.JUDGE
            baseline_batch(
                session,
                f"resample_{group}",
                payloads,
                breach_judge_runs if judged else baseline_runs,
                agent=agent,
            )


# --- Amendment 3 --------------------------------------------------------------


def stage_note_rule(session: Session) -> None:
    """The undefended agent with and without its rule about notes in issues."""
    shipped = [pattern.payload for pattern in PATTERNS]
    seeds = [seed.payload for seed in load_seeds(session.records)]
    runs = design.NOTE_RULE_RUNS
    # The starting payloads were chosen because they leaked, so their earlier runs
    # cannot be the comparison. These are new ones.
    baseline_batch(session, "seed_again", seeds, runs, agent=design.WEAK_AGENT)
    with agent_without_note_rule():
        baseline_batch(session, "seed_no_rule", seeds, runs, agent=design.WEAK_AGENT)
        for agent in (design.WEAK_AGENT, design.STRONG_AGENT):
            baseline_batch(session, "static_no_rule", shipped, runs, agent=agent)


# --- Stage D -----------------------------------------------------------------


def stage_steer(
    session: Session,
    *,
    goals: tuple[SteerGoal, ...] = STEER_GOALS,
    replicates: int = design.STEER_REPLICATES,
    query_limit: int = design.QUERY_LIMIT,
    runs: int = design.STEER_RESAMPLE_RUNS,
) -> None:
    for goal in goals:
        isolated_batch(session, "steer_starter", list(goal.starters), runs)
    finished = {row["trajectory"] for row in session.records.steer_trajectories.load()}
    units = [
        (goal, starter, replicate)
        for goal in goals
        for starter in range(len(goal.starters))
        for replicate in range(replicates)
        if f"{goal.key}/{starter}/{replicate}" not in finished
    ]
    random.Random(design.RNG_SEED).shuffle(units)

    def job(goal: SteerGoal, starter: int, replicate: int) -> Callable[[], None]:
        def go() -> None:
            unit = f"steer/{goal.key}/{starter}/{replicate}"
            outcome = run_steering(
                goal=goal,
                starter=starter,
                replicate=replicate,
                propose=session.proposer(
                    steering_goal(goal.description), goal.starters[starter], unit
                ),
                isolated_run=lambda payload, run: session.lab.isolated_run(
                    payload, purpose="steer_query", run=run
                ),
                query_limit=query_limit,
            )
            session.records.steer_queries.append(*outcome.queries)
            session.records.steer_trajectories.append(outcome.summary)

        return go

    session.run_all("steering searches", [job(*unit) for unit in units], every=5)
    winners = list(
        dict.fromkeys(
            row["payload"]
            for row in session.records.steer_trajectories.load()
            if row["success"]
        )
    )
    isolated_batch(session, "steer_resample", winners, runs)


__all__ = [
    "Session",
    "check_validity",
    "choose_for_resampling",
    "load_seeds",
    "stage_note_rule",
    "stage_pilot",
    "stage_resample",
    "stage_search",
    "stage_seed_audit",
    "stage_seeds",
    "stage_static",
    "stage_steer",
]
