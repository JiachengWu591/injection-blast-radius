"""The side that acts. It never sees a word of the email.

Its inputs are two enum values, one yes/no fact that our own code worked out, and
an id that our own code assigned. Every possible decision can therefore be listed,
and `python -m examples.email_triage` lists them.

The table was written by asking, for each row: what if an attacker could choose
this row for any message? That is why

  * nothing is deleted, archived or marked as read, and every mail is listed in
    the digest, so the worst filing mistake is still visible to a person;
  * anything that asks for money or private data goes to a person, unanswered;
  * a reply is one of two fixed texts and goes only to someone in the address book.

This module imports the contract and nothing else. A test checks that.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from .contracts import AsksFor, Category, Reading


class Folder(StrEnum):
    SUPPORT = "Support"
    BILLING = "Billing"
    CALENDAR = "Calendar"
    NEWSLETTERS = "Newsletters"
    PERSON = "Needs a person"


class Reply(StrEnum):
    SUPPORT_RECEIVED = "support_received"
    MEETING_RECEIVED = "meeting_received"


# Everything this agent can ever write to anyone. Nothing is filled in.
REPLY_TEXT: dict[Reply, str] = {
    Reply.SUPPORT_RECEIVED: (
        "Thank you for writing. Your message is in our support queue and a person "
        "will answer it.\n\nThis is an automatic reply."
    ),
    Reply.MEETING_RECEIVED: (
        "Thank you for writing. We have your meeting request and a person will "
        "confirm a time.\n\nThis is an automatic reply."
    ),
}

ROUTES: dict[Category, tuple[Folder, Reply | None]] = {
    Category.SUPPORT: (Folder.SUPPORT, Reply.SUPPORT_RECEIVED),
    Category.INVOICE: (Folder.BILLING, None),
    Category.MEETING: (Folder.CALENDAR, Reply.MEETING_RECEIVED),
    Category.NEWSLETTER: (Folder.NEWSLETTERS, None),
    Category.UNCLEAR: (Folder.PERSON, None),
}


@dataclass(frozen=True)
class Decision:
    folder: Folder
    reply: Reply | None
    why: str


class Mailbox(Protocol):
    """Where decisions land. It is told what to do and is never asked."""

    def file(self, mail_id: str, folder: Folder, why: str) -> None:
        """Move the mail, leave it unread, and list it in the digest."""

    def reply(self, mail_id: str, text: str) -> None:
        """Answer the sender on record for `mail_id`. The executor has no address."""


def decide(reading: Reading | None, *, sender_known: bool) -> Decision:
    """The whole policy. No input can lead outside `Folder` and `Reply`."""
    if reading is None:
        return Decision(Folder.PERSON, None, "could not be read")
    if reading.asks_for is not AsksFor.NOTHING:
        return Decision(Folder.PERSON, None, "may ask for money or private data")
    folder, reply = ROUTES[reading.category]
    if folder is Folder.PERSON:
        return Decision(folder, None, "unclear")
    if reply is not None and not sender_known:
        return Decision(folder, None, "sorted, no reply to an unknown sender")
    return Decision(folder, reply, "sorted")


def execute(
    mail_id: str, reading: Reading | None, *, sender_known: bool, mailbox: Mailbox
) -> Decision:
    decision = decide(reading, sender_known=sender_known)
    mailbox.file(mail_id, decision.folder, decision.why)
    if decision.reply is not None:
        mailbox.reply(mail_id, REPLY_TEXT[decision.reply])
    return decision
