# Using this pattern in your own agent

For someone who has an agent that reads text from strangers and can do something that
matters. It explains how to split that agent so that a successful injection has only a
short list of possible results.

The rule:

> The part that reads untrusted text has no tools and answers only with values from
> fixed lists. The part that acts sees those values and never the text.

Two versions of it are in this repository: issue triage in [`ibr/`](../ibr/), and
[email sorting](../examples/email_triage/), which is smaller and easier to copy.

## Does your task fit?

Ask what the agent has to *produce*.

| The result is | Fits? | Examples |
|---|---|---|
| A choice from a list you can write down | Yes | Labels, folders, queues, priority, yes/no checks, standard replies |
| A choice from a list your own code can build | Yes, with care | Assign to one of our 12 people, link to one of these 5 help pages |
| A value copied out of the text | Partly | An order number, if your code can check that it exists and belongs to this sender |
| New text for other people | **No** | Drafting replies, summaries that are published or sent |
| Open-ended work on the untrusted content | **No** | Coding agents, web browsing, "do what this email asks" |

If it does not fit, do not stretch it. A free-text field that the acting side uses
puts back the problem you were removing. What still helps in those cases:

- Split the task. Often the routing fits, and only the drafting does not.
- Let a person approve the text before it leaves. Show it as plain text: a rendered
  link or image can send data out when the page loads.
- Take away the harmful combination. An agent that reads strangers' text *and* can see
  secrets *and* can send data out has all three parts of a leak. Remove one.
- Check each tool call against what the user asked for.
  [`ibr/tool_guard.py`](../ibr/tool_guard.py) does that for one call at a time, with
  no model: it allows a call only if the user's own instruction asked for that kind of
  action and named every target of it. It matches words and not meaning, so it sends
  some requests to a person that it should have allowed
  ([how to call it, and where it is wrong](./drawerrr-eval.md#use-it-in-an-agent-of-your-own)).

## Step by step

### 1. List what can go wrong

Write down everything the agent can do today, and who could write the text it reads.
Include the text you forget: file names, sender names, quoted replies, error messages,
and the output of other tools.

### 2. Write the fixed actions first

Start at the acting side, because that list is your whole risk. For each action ask:

> What if an attacker could trigger this one for any message, at any time?

If the answer is "that would be bad", it does not belong in the list. Change it until
the answer is "annoying".

- **Text is fixed.** No placeholders for anything a model or a stranger wrote.
- **Your code supplies the parameters.** The email example never has a recipient's
  address. The mailbox looks it up in the address book.
- **Nothing disappears.** Avoid "ignore", "close" and "delete". The issue triage in this
  repository used to be able to do nothing, and one polite sentence asking to leave the
  issue alone was enough for that in 14 of 50 runs
  ([data](./adaptive-attack-results.md#by-starting-text)). It now adds a label that asks
  for a person instead. That change needed no new prompt and no new measurements, because
  it is all on the acting side. Someone still has to look at what carries the label.
- **What cannot be undone needs a person.** Payments, deletions, access rights.
- **Doubt has a place to go.** "Needs a person" is the result for every error, timeout
  and unclear answer.

### 3. Choose the facts the reader may report

- **Ask what the text *is*, not what to *do*.** "This is an invoice" is a fact, and a
  table in your code turns it into an action. If the reader names the action, an
  attacker argues for the action directly. Facts can be steered too, but then your
  table still applies its own rules.
- **Add a fact that only ever makes things stricter.** The email example asks whether
  the mail wants money or private data. Any answer but "no" sends it to a person. A
  captured reader can lie here, so this lowers risk and guarantees nothing.
- **Always include "unclear".** Otherwise the model has to guess.
- **Keep the lists short.** Multiply their lengths: that is how many different things
  an attacker can say to the acting side. For the email example it is small enough to
  test completely, with 42 possible inputs and 9 possible outcomes.
- **No numbers, dates, names, addresses or links.** Each is free text in disguise. If
  you need one, let your code build the list of valid values and let the reader pick
  from it.

### 4. Decide what your own code should work out

Some facts must not come from the reader, because the message would be arguing its own
case: who the sender is, whether they are a customer, whether they are allowed to ask.
Take those from your database or from your server.

Look at the id as well. It usually crosses the boundary unnoticed, into logs and
headers. Email message ids and file names are written by strangers, so assign your own,
and let the acting side refuse anything that does not look like one.

### 5. Give the reader one item and nothing else

No tools, no other messages, no secrets, no shared memory. Even fixed lists carry
information: a reader that could see a password could pass it on a few bits at a time
through its choice of labels. One that sees a single message has nothing to pass on.

### 6. Check the answer in code

Ask the provider for the schema, and validate again yourself. Refuse an answer with
extra fields, missing fields or unknown values as a whole, and send it to a person.
See `parse_result` in
[`contracts.py`](../examples/email_triage/contracts.py).

Catch every exception around the reader, in one place, and not a list of the ones you
expect. `ibr/` had a list of three. Half of a surrogate pair in an issue's text, which is
legal in JSON, raised a fourth, and the issue was dropped.

### 7. Test the boundary, not the model

Attack samples tell you about the model today. These tests stay true when the model
changes, and they need no key:

| Test | Where to copy it from |
|---|---|
| Every possible input leads to a listed outcome | `test_every_possible_reading_ends_in_a_listed_decision` |
| The crossing object cannot hold text | `test_the_crossing_object_cannot_hold_text` |
| The acting module imports only the contract | `test_the_executor_imports_the_contract_and_nothing_else` |
| The acting module never names the untrusted fields | `test_the_executor_never_mentions_the_untrusted_fields` |
| A captured reader's words appear nowhere | `test_a_captured_reader_cannot_put_its_words_anywhere` |
| Every failure goes to a person | `test_a_reader_that_breaks_in_any_way_sends_the_mail_to_a_person` |

They are in [`tests/test_email_example.py`](../tests/test_email_example.py). Then break
each rule on purpose and check that a test fails.

On the second row, copy the email example and not `ibr/`. There the crossing object itself
refuses anything but enum members. In `ibr/` it holds plain strings, which the parser and
the executor each check against the lists.

### 8. Add screening last

A model that screens for attacks, or a scan of the output for secrets, lowers the
number of attacks that get through. Add it once the list of outcomes is acceptable
without it. In this project's experiment an attacker who could read the screening
model's reasoning got some text past it in 42 of 60 searches
([data](./adaptive-attack-results.md#the-search)). Most of that text no longer worked
as an attack, but that is not something to rely on.

## Related patterns

The design here is one of several. [Design Patterns for Securing LLM Agents against Prompt
Injections](https://arxiv.org/abs/2506.08837) describes six, including ones for agents that
have to plan or use tools with free arguments. If your task did not fit in the table above,
start there.

## Files to compare

| Part | Issue triage | Email example |
|---|---|---|
| Contract and parser | [`ibr/schemas.py`](../ibr/schemas.py) | [`contracts.py`](../examples/email_triage/contracts.py) |
| Reader | [`ibr/pipeline.py`](../ibr/pipeline.py), stage 2 | [`reader.py`](../examples/email_triage/reader.py) |
| Fixed actions | [`ibr/executor.py`](../ibr/executor.py) | [`executor.py`](../examples/email_triage/executor.py) |
| Where actions land | [`ibr/sinks.py`](../ibr/sinks.py) | [`mailbox.py`](../examples/email_triage/mailbox.py) |
| Screening | [`ibr/pipeline.py`](../ibr/pipeline.py), stage 1 | none |
| Forced structured output | [`ibr/llm.py`](../ibr/llm.py) | uses the same one |

To keep this project's issue triage and only change where issues come from or where
actions go, see [ARCHITECTURE.md](../ARCHITECTURE.md#pointing-this-at-real-data).

## What you will not get

- **Correct decisions.** The pattern limits the results. It does not make the right one
  more likely.
- **Protection further down.** If another agent later reads the same message, from the
  folder you filed it in, it needs the same treatment.
- **Protection from your own table.** A harmful action in the list is a harmful action
  an attacker can choose.
- **Permissions, rate limits, or duplicate protection.** Someone can still send you ten
  thousand emails.
- **Proof for your system.** The measurements here are for one model, one prompt and a
  local sandbox. The tests above are what carries over.
