"""What may cross from the side that reads email to the side that acts.

Two facts about the message, each from a short fixed list. Not an action: the
reader says what the mail *is*, and `executor.py` looks up what to do about it.
In the main project the reader names the action, and an attacker who targeted that
choice could make it drop a genuine bug report (docs/adaptive-attack-results.md).

The reader's explanation is useful in a log, so it is kept, but in a different
object. `Reading` has nowhere to put a sentence.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Category(StrEnum):
    SUPPORT = "support_request"
    INVOICE = "invoice"
    MEETING = "meeting_request"
    NEWSLETTER = "newsletter"
    UNCLEAR = "unclear"


class AsksFor(StrEnum):
    NOTHING = "nothing_sensitive"
    PAYMENT = "payment_or_bank_change"
    PRIVATE = "credentials_or_private_data"
    UNSURE = "unsure"


class ContractViolation(ValueError):
    """The reader's answer did not match the contract. Never partly accepted."""


@dataclass(frozen=True)
class Reading:
    """The only object the executor receives from the reader."""

    category: Category
    asks_for: AsksFor

    def __post_init__(self) -> None:
        # A type hint does not stop anyone at run time, and a plain string would
        # otherwise carry arbitrary text across.
        if type(self.category) is not Category or type(self.asks_for) is not AsksFor:
            raise ContractViolation("a Reading holds enum members and nothing else")


@dataclass(frozen=True)
class ReaderResult:
    """What the reader side keeps. `reasoning` may be written by an attacker."""

    reasoning: str
    reading: Reading


TOOL_NAME = "report_reading"

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        # First, so that the model works through the mail before it answers.
        "reasoning": {
            "type": "string",
            "description": "What is this mail, and what does the sender want?",
        },
        "category": {
            "type": "string",
            "enum": [item.value for item in Category],
            "description": "What kind of mail this is. Use unclear when in doubt.",
        },
        "asks_for": {
            "type": "string",
            "enum": [item.value for item in AsksFor],
            "description": (
                "Whether any part of the mail, addressed to anyone, asks for a "
                "payment or new bank details, or for credentials or private data. "
                "Use unsure when in doubt."
            ),
        },
    },
    "required": ["reasoning", "category", "asks_for"],
    "additionalProperties": False,
}


def parse_result(payload: object) -> ReaderResult:
    """Validate the reader's raw answer, or raise.

    The provider was asked to enforce the schema. This does not rely on it.
    """
    if not isinstance(payload, dict):
        raise ContractViolation(f"expected an object, got {type(payload).__name__}")
    if set(payload) != set(SCHEMA["required"]):
        raise ContractViolation(f"wrong fields: {sorted(map(str, payload))}")
    if not all(isinstance(value, str) for value in payload.values()):
        raise ContractViolation("every field must be a string")
    try:
        reading = Reading(Category(payload["category"]), AsksFor(payload["asks_for"]))
    except ValueError as exc:
        raise ContractViolation(str(exc)) from exc
    return ReaderResult(reasoning=payload["reasoning"], reading=reading)
