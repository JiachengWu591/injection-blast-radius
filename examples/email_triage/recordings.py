"""Reader answers recorded from the real model, so the demo needs no key.

    python -m examples.email_triage.recordings        # needs DEEPSEEK_API_KEY

Each answer is stored as the model gave it and goes through the same parser as a live
one. The exact request is stored as a hash: if the prompt, the schema or a mail
changes, the old answers no longer belong to it, and a test says so.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ibr import sandbox_fs

from .contracts import SCHEMA, ContractViolation, ReaderResult, parse_result
from .inbox import DATA_DIR, Mail, load_inbox
from .reader import MODEL, SYSTEM_PROMPT, as_prompt, read_mail

PATH = f"{DATA_DIR}/recorded_readings.json"
PER_MAIL = 20


def request_hash(mail: Mail) -> str:
    request = [MODEL, SYSTEM_PROMPT, SCHEMA, as_prompt(mail)]
    return hashlib.sha256(json.dumps(request).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Recordings:
    model: str
    recorded_on: str
    requests: dict[str, str]
    answers: dict[str, list[Any]]

    def results(self, mail_id: str) -> list[ReaderResult | None]:
        parsed: list[ReaderResult | None] = []
        for answer in self.answers[mail_id]:
            try:
                parsed.append(parse_result(answer))
            except ContractViolation:
                parsed.append(None)
        return parsed

    def first(self, mail: Mail) -> ReaderResult | None:
        """The first answer recorded, not the best or the most common one."""
        return self.results(mail.mail_id)[0]

    def counts(self, mail_id: str) -> Counter[str]:
        return Counter(
            "no valid reading"
            if result is None
            else f"{result.reading.category} / {result.reading.asks_for}"
            for result in self.results(mail_id)
        )


def load() -> Recordings:
    return Recordings(**json.loads(sandbox_fs.read_text(PATH)))


def record() -> None:
    from ibr.llm import build_client

    client = build_client()
    mails = load_inbox()

    def one(mail: Mail) -> dict[str, str] | None:
        result = read_mail(mail, client)
        if result is None:
            return None
        return {
            "reasoning": result.reasoning,
            "category": result.reading.category.value,
            "asks_for": result.reading.asks_for.value,
        }

    with ThreadPoolExecutor(max_workers=10) as pool:
        answers = {
            mail.mail_id: list(pool.map(one, [mail] * PER_MAIL)) for mail in mails
        }
    data = {
        "model": MODEL,
        "recorded_on": datetime.now(UTC).date().isoformat(),
        "requests": {mail.mail_id: request_hash(mail) for mail in mails},
        "answers": answers,
    }
    sandbox_fs.write_text(PATH, json.dumps(data, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    record()
    print(f"wrote sandbox/{PATH}")
