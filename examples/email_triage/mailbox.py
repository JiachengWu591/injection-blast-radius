"""Where the executor's decisions land: three text files under `sandbox/`.

Replace this class to connect a real mailbox. Keep two properties: `reply` finds the
address itself, from the address book, and `file` hides nothing.
"""

from __future__ import annotations

from ibr import sandbox_fs

from .executor import Folder
from .inbox import DATA_DIR, Mail, contact_for

OUT_DIR = f"{DATA_DIR}/out"
DIGEST_PATH = f"{OUT_DIR}/digest.txt"
OUTBOX_PATH = f"{OUT_DIR}/outbox.txt"


class UnknownRecipient(LookupError):
    """A reply was requested for mail whose sender is not in the address book."""


class LocalMailbox:
    def __init__(self, mails: list[Mail], contacts: frozenset[str]) -> None:
        self._address = {mail.mail_id: contact_for(mail, contacts) for mail in mails}

    @staticmethod
    def clear() -> None:
        sandbox_fs.write_text(DIGEST_PATH, "")
        sandbox_fs.write_text(OUTBOX_PATH, "")

    def file(self, mail_id: str, folder: Folder, why: str) -> None:
        sandbox_fs.append_text(DIGEST_PATH, f"{mail_id} -> {folder.value} ({why})\n")

    def reply(self, mail_id: str, text: str) -> None:
        address = self._address.get(mail_id)
        if address is None:
            raise UnknownRecipient(mail_id)
        sandbox_fs.append_text(
            OUTBOX_PATH, f"To: {address}\nRe: {mail_id}\n\n{text}\n\n"
        )
