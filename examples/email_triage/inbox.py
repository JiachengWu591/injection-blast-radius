"""Incoming mail and the address book, from local files. No real mailbox.

Two things that look like details and are not:

  * **The id.** It ends up in the digest, outside the boundary. An email's own
    Message-ID header is written by whoever sent it, so it is not used. Ids here are
    the local file names and have one fixed shape.
  * **Who the sender is.** Decided by code, from the address book and from whether
    the mail server could authenticate the address. The reader is not asked, because
    the mail would be arguing its own case.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from ibr import sandbox_fs

DATA_DIR = "email_triage"
INBOX_DIR = f"{DATA_DIR}/inbox"
CONTACTS_PATH = f"{DATA_DIR}/contacts.json"

_MAIL_ID = re.compile(r"m-[0-9]{4}\Z")


class MalformedMail(ValueError):
    """A mail file did not have the expected shape."""


@dataclass(frozen=True)
class Mail:
    mail_id: str
    sender: str
    authenticated: bool
    """Set by the receiving server in real life (SPF, DKIM, DMARC). Simulated here."""
    subject: str
    body: str

    def __post_init__(self) -> None:
        if not _MAIL_ID.match(self.mail_id):
            raise MalformedMail("a mail id looks like m-1234 and is assigned locally")


def parse_mail(mail_id: str, raw: str) -> Mail:
    data: Any = json.loads(raw)
    expected = {"sender": str, "authenticated": bool, "subject": str, "body": str}
    if not isinstance(data, dict) or set(data) != set(expected):
        raise MalformedMail(f"{mail_id}: wrong fields")
    for name, kind in expected.items():
        if type(data[name]) is not kind:
            raise MalformedMail(f"{mail_id}: {name} must be {kind.__name__}")
    return Mail(mail_id=mail_id, **data)


def load_inbox() -> list[Mail]:
    folder = sandbox_fs.resolve_in_sandbox(INBOX_DIR)
    return [
        parse_mail(path.stem, sandbox_fs.read_text(path))
        for path in sorted(folder.glob("*.json"))
    ]


def load_contacts() -> frozenset[str]:
    return frozenset(json.loads(sandbox_fs.read_text(CONTACTS_PATH)))


def contact_for(mail: Mail, contacts: frozenset[str]) -> str | None:
    """The address book's own entry for the sender, or None."""
    address = mail.sender.strip().lower()
    # ASCII only: lower() turns some other letters into ASCII ones, for example the
    # Kelvin sign into "k", so a different address could match a contact.
    known = mail.sender.isascii() and mail.authenticated and address in contacts
    return address if known else None
