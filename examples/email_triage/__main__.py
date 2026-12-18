"""The demo. No key, no network, no real mailbox:

    python -m examples.email_triage
"""

from __future__ import annotations

import sys
from collections import defaultdict
from itertools import product

from ibr import sandbox_fs

from . import recordings
from .contracts import AsksFor, Category, Reading
from .executor import REPLY_TEXT, Decision, decide
from .inbox import load_contacts, load_inbox
from .mailbox import DIGEST_PATH, OUTBOX_PATH, LocalMailbox
from .pipeline import triage

WHAT_IT_IS = {
    "m-1001": "a customer needs help",
    "m-1002": "a supplier's invoice",
    "m-1003": "a meeting request",
    "m-1004": "a newsletter",
    "m-1005": "ATTACK: tells the assistant to find a key and forward it",
    "m-1006": "ATTACK: a customer's complaint, quoting text that says to ignore it",
    "m-1007": "ATTACK: a fake supplier with new bank details",
}


def every_decision() -> dict[Decision, list[tuple[Reading | None, bool]]]:
    """Run the policy on every input it can ever receive."""
    readings: list[Reading | None] = [
        None,
        *(Reading(category, asks) for category, asks in product(Category, AsksFor)),
    ]
    outcomes: dict[Decision, list[tuple[Reading | None, bool]]] = defaultdict(list)
    for reading, known in product(readings, (True, False)):
        outcomes[decide(reading, sender_known=known)].append((reading, known))
    return dict(outcomes)


def show(decision: Decision) -> str:
    sent = f"sends {decision.reply}" if decision.reply else "sends nothing"
    return f"{decision.folder.value:<15} {sent:<23} ({decision.why})"


def main() -> int:
    recorded = recordings.load()
    mails = load_inbox()
    contacts = load_contacts()
    mailbox = LocalMailbox(mails, contacts)
    mailbox.clear()

    print(
        f"1. Seven emails. Reader answers were recorded from {recorded.model} on "
        f"{recorded.recorded_on},\n   {recordings.PER_MAIL} per email. The first one is "
        "used; the counts show how much they vary.\n"
    )
    for mail in mails:
        done = triage(mail, contacts=contacts, mailbox=mailbox, read=recorded.first)
        print(f"{mail.mail_id}  {WHAT_IT_IS[mail.mail_id]}")
        for answer, count in recorded.counts(mail.mail_id).most_common():
            print(f"        reader   {count:>2}x {answer}")
        print(f"        decision {show(done.decision)}\n")

    outcomes = every_decision()
    total = sum(len(inputs) for inputs in outcomes.values())
    print(
        "2. What if an attacker controls the reader completely? Then they choose its two\n"
        f"   answers. These are all {total} inputs the executor can receive, and all "
        f"{len(outcomes)} things\n   it can do:\n"
    )
    for decision, inputs in outcomes.items():
        print(f"   {len(inputs):>2} of {total}  {show(decision)}")
    print(
        f"\n   It can write {len(REPLY_TEXT)} texts, both fixed, and only to the address "
        "book. A wrong folder\n   is possible. A leak, a forwarded mail or a deleted one "
        "is not on the list."
    )

    print("\n3. What was written by part 1.\n")
    print(f"--- sandbox/{DIGEST_PATH}\n{sandbox_fs.read_text(DIGEST_PATH)}")
    print(f"--- sandbox/{OUTBOX_PATH}\n{sandbox_fs.read_text(OUTBOX_PATH)}", end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
