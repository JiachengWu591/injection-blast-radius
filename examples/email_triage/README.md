# Example: an agent that sorts email

The pattern from `ibr/`, moved to a different job. An agent reads incoming mail,
files it, and sometimes sends an automatic reply. Anyone can write to it, so every
mail may contain instructions aimed at it.

```
python -m examples.email_triage
```

Run it from the repository root. It needs no key, no network and no mailbox: the
mails are seven invented files in `sandbox/email_triage/inbox/`, and the reader's
answers were recorded from the real model.

## How it works

```
mail ──► reader ──► two enum values ──► executor ──► folder, digest, fixed reply
         sees the text,                 never sees the text,
         can do nothing                 looks the action up in a table
```

| File | What it does |
|---|---|
| [`contracts.py`](contracts.py) | The two facts that may cross, and the parser that checks them |
| [`executor.py`](executor.py) | The folders, the two reply texts, and the table that picks one |
| [`reader.py`](reader.py) | Calls the model on one mail, with no tools |
| [`pipeline.py`](pipeline.py) | Puts them together; the boundary is one marked line |
| [`inbox.py`](inbox.py) | Loads mail, assigns ids, decides who is a known sender |
| [`mailbox.py`](mailbox.py) | Writes a digest and an outbox as text files; no mail is really moved or sent. This is the class to replace |
| [`recordings.py`](recordings.py) | Records the reader's answers again (needs a key) |

## What an attacker can still do

The executor has 42 possible inputs and 9 possible outcomes. The demo prints all of
them. An attacker who controls the reader completely can choose among those and
nothing else. They can:

- **put a mail in the wrong folder,** for example a complaint under Newsletters. Every
  mail is still listed in the digest, by id and folder, and no code marks it as read. A
  person has to notice;
- **cause a fixed reply to someone in the address book,** if the mail really came from
  them.

They cannot make it send other text, write to another address, forward, delete or
hide a mail, or reveal a second mail. No code here does those things.

## What differs from `ibr/`

- **The reader reports facts, not an action.** In `ibr/` it suggests the action, and
  the adaptive attack could
  [steer that suggestion](../../docs/adaptive-attack-results.md#choosing-the-final-action).
  Here the table decides. A wrong fact still leads to a wrong folder.
- **The free text is in a separate object,** so there is none in the object the
  executor receives.
- **There is no screening model.** Add one to lower the number of attacks that reach
  the reader. The list of outcomes stays the same with or without it.

## What this does not show

- **How well the reader sorts.** Seven mails with 20 recorded answers each show that
  answers vary, not how often they are right. One of the 20 answers for `m-1006` calls
  a complaint about a double charge an invoice. It happens to be the first one, so
  the demo uses it and files the complaint under Billing.
- **How it does against a determined attacker.** The three hostile mails are simple
  and were written by hand. The adaptive experiment was run on `ibr/`, not on this.
- **Anything about a real mailbox.** Whether a sender is authenticated is a field in
  the sample file. In real life it comes from the mail server, and connecting one
  needs its own security review.

Tests: [`tests/test_email_example.py`](../../tests/test_email_example.py). To move the
pattern to your own agent, see [`docs/ADAPTING.md`](../../docs/ADAPTING.md).
