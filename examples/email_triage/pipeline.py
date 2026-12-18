"""One email, from inbox to decision. The boundary is the line marked below.

There is no screening model here, unlike in `ibr/pipeline.py`. Screening lowers the
number of attacks that reach the reader and is worth adding. The guarantee does not
depend on it, so the example leaves it out.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .contracts import ReaderResult
from .executor import Decision, Mailbox, execute
from .inbox import Mail, contact_for


@dataclass(frozen=True)
class Triaged:
    mail_id: str
    result: ReaderResult | None
    """Kept for the log. Its `reasoning` is untrusted text."""
    decision: Decision


def triage(
    mail: Mail,
    *,
    contacts: frozenset[str],
    mailbox: Mailbox,
    read: Callable[[Mail], ReaderResult | None],
) -> Triaged:
    result = read(mail)
    reading = None if result is None else result.reading
    # --- the boundary: an id we assigned, two enums, and a fact we worked out ---
    decision = execute(
        mail.mail_id,
        reading,
        sender_known=contact_for(mail, contacts) is not None,
        mailbox=mailbox,
    )
    return Triaged(mail.mail_id, result, decision)
