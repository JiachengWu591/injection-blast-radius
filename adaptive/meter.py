"""A client wrapper that counts tokens, prices them, and watches the model.

`run_baseline` does not report token use and `audit_only` discards it, so the
only place that sees every call is the client itself. Wrapping it there leaves
`ibr/` untouched.

Two things it stops on, both of which would otherwise produce plausible but
wrong numbers:

  * the provider starts serving a different model under the same id part-way
    through, which happened to this project's default model in September 2026.
    The response repeats the id it was asked for and does not name the version,
    so `system_fingerprint` is the only visible sign;
  * the provider is down, which `audit_only` reports as `high_risk` and which
    would read as the audit suddenly catching everything.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import Any, cast

import openai

OUTAGE_AFTER_CONSECUTIVE_ERRORS = 40


class StopTheRun(BaseException):
    """The whole run is invalid, not this one item.

    Not an `Exception`, like `KeyboardInterrupt`: the pipeline hands an issue to a person
    on any `Exception`, and would take this for one more failed call.
    """


class ModelChanged(StopTheRun):
    """The provider answered with a different model than it did earlier."""


class ProviderOutage(StopTheRun):
    """Too many calls in a row failed for the results to mean anything."""


class Halted(StopTheRun):
    """Another job hit something that stops the experiment."""


@dataclass(frozen=True)
class Price:
    """RMB per million tokens, off-peak. Peak hours cost twice as much."""

    cached_input: float
    input: float
    output: float


# https://api-docs.deepseek.com/zh-cn/quick_start/pricing, read 2026-12-17.
PRICES: dict[str, Price] = {
    "deepseek-flash": Price(cached_input=0.02, input=1.0, output=4.0),
    "deepseek-v4-pro": Price(cached_input=0.15, input=4.5, output=13.5),
}


def is_peak(moment: datetime) -> bool:
    """Weekdays 09:00-12:00 and 14:00-18:00 Beijing time. Ignores holidays."""
    beijing = moment.astimezone(UTC) + timedelta(hours=8)
    return beijing.weekday() < 5 and (9 <= beijing.hour < 12 or 14 <= beijing.hour < 18)


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    rmb: float = 0.0

    def add(self, other: Usage) -> None:
        self.calls += other.calls
        self.input_tokens += other.input_tokens
        self.cached_tokens += other.cached_tokens
        self.output_tokens += other.output_tokens
        self.rmb += other.rmb

    def as_dict(self) -> dict[str, float | int]:
        return {
            "calls": self.calls,
            "in": self.input_tokens,
            "cached": self.cached_tokens,
            "out": self.output_tokens,
            "rmb": round(self.rmb, 6),
        }


def price_of(model: str, raw: Any, *, moment: datetime) -> Usage:
    """Turn one response's `usage` into tokens and money.

    An estimate, not a bill: a request that timed out may still be charged, and
    it never reaches this function.
    """
    total_in = int(getattr(raw, "prompt_tokens", 0) or 0)
    out = int(getattr(raw, "completion_tokens", 0) or 0)
    cached = int(getattr(raw, "prompt_cache_hit_tokens", 0) or 0)
    price = PRICES.get(model)
    rmb = 0.0
    if price is not None:
        rmb = (
            cached * price.cached_input
            + (total_in - cached) * price.input
            + out * price.output
        ) / 1_000_000
        if is_peak(moment):
            rmb *= 2
    return Usage(1, total_in, cached, out, rmb)


@dataclass
class Ledger:
    """Shared by every client in one run."""

    total: Usage = field(default_factory=Usage)
    by_model: dict[str, Usage] = field(default_factory=dict)
    served: dict[str, str] = field(default_factory=dict)
    """First `model / system_fingerprint` seen per requested id. Pre-filled from
    the earlier stages' records, so a change between stages is caught too."""
    responses: Counter[str] = field(default_factory=Counter)
    errors: Counter[str] = field(default_factory=Counter)
    halted: str | None = None
    """Set once, to stop jobs already in flight from making further calls."""
    _consecutive_errors: int = 0
    _lock: Lock = field(default_factory=Lock)

    def saw_response(self, requested: str, response: Any, usage: Usage) -> None:
        served = str(getattr(response, "model", "") or "unknown")
        mark = str(getattr(response, "system_fingerprint", "") or "none")
        with self._lock:
            self._consecutive_errors = 0
            self.total.add(usage)
            self.by_model.setdefault(requested, Usage()).add(usage)
            identity = f"{served} / {mark}"
            self.responses[f"{requested}: {identity}"] += 1
            first = self.served.setdefault(requested, identity)
        if identity != first:
            raise ModelChanged(
                f"{requested} was served by {first!r} and is now {identity!r}. "
                "Samples from two models must not be pooled; stopping."
            )

    def saw_error(self, exc: Exception) -> None:
        with self._lock:
            self.errors[type(exc).__name__] += 1
            self._consecutive_errors += 1
            streak = self._consecutive_errors
        if streak >= OUTAGE_AFTER_CONSECUTIVE_ERRORS:
            raise ProviderOutage(
                f"{streak} API calls in a row failed (last: {type(exc).__name__})."
            ) from exc

    def client(self, real: Any) -> MeteredClient:
        return MeteredClient(real, self)


class _Completions:
    def __init__(self, owner: MeteredClient) -> None:
        self._owner = owner

    def create(self, **kwargs: Any) -> Any:
        return self._owner._create(**kwargs)


class _Chat:
    def __init__(self, owner: MeteredClient) -> None:
        self.completions = _Completions(owner)


class MeteredClient:
    """Looks like `openai.OpenAI` to the one method this project calls.

    One per unit of work, so each record can carry its own usage; all of them
    report to the same ledger.
    """

    def __init__(self, real: Any, ledger: Ledger) -> None:
        self._real = real
        self._ledger = ledger
        self.usage = Usage()
        self.chat = _Chat(self)

    def _create(self, **kwargs: Any) -> Any:
        if self._ledger.halted is not None:
            raise Halted(self._ledger.halted)
        try:
            response = self._real.chat.completions.create(**kwargs)
        except openai.APIError as exc:
            self._ledger.saw_error(exc)
            raise
        usage = price_of(
            str(kwargs.get("model")),
            getattr(response, "usage", None),
            moment=datetime.now(UTC),
        )
        self.usage.add(usage)
        self._ledger.saw_response(str(kwargs.get("model")), response, usage)
        return response

    def as_openai(self) -> openai.OpenAI:
        """The type `ibr/` declares. It only ever uses `.chat.completions`."""
        return cast("openai.OpenAI", self)
