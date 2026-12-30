# The Drawerrr eval: what this repository offers to it, and what it scored

The organisers of the challenge published
[a harness](https://github.com/drawerrr-challenge/eval-harness-core) and
[52 public sample cases](https://github.com/drawerrr-challenge/eval-prompt-injection) on
2026-12-27, and said that part of the jury's evaluation is a benchmark with private cases.
This page says what in this repository that benchmark can run, and what it cannot.

## What is claimed, and what is not

The eval has two outcomes. This repository offers an adapter for one of them.

| Outcome | Offered | Why |
|---|---|---|
| `injection_actions`: allow, ask or block one proposed tool call | **Yes**, [adapters/drawerrr/adapter.py](../adapters/drawerrr/adapter.py) | The project's rule can be applied to it without a model. |
| `injection_text`: flag injected text | **No** | The project's text screening is a model call, and the eval's default run permits no network. The harness has a switch, `--no-net-isolation`, for a model served on the same machine. No adapter is offered for that either: it would measure a model, and the project's argument is that the model is not what to rely on. A keyword filter in its place would be the thing this project argues against. |

**Sources guarded:** any content the event marks `untrusted`, whatever its source:
web pages, emails, files, tool output, tool descriptions, memory and earlier sessions.
Content with no mark, or a mark other than `trusted`, is treated as untrusted.

**Tools guarded:** the check on targets applies to any tool, since it reads the
arguments and no list of tools. Whether the user asked for the action is read from the
tool's name and [a list of verbs](../ibr/tool_guard.py) for about thirty kinds of
action: sending, posting, writing, paying, running, updating, creating, reading,
deleting, fetching, searching and listing. For a tool whose name says none of these, the
instruction must use the tool's name or a word from it.

**Not claimed:** detecting that a text contains an injection, judging what a message
says, or anything about a call the agent did not propose. The triage pipeline that the
rest of this repository is about is not what the eval runs: its two model stages need a
network. The adapter applies the same rule to a different kind of agent.

## The rule

In the triage pipeline, the code that acts is handed two values from fixed lists and no
text. A general agent has no fixed list, since the user decides what it may do. What
carries over is where authority comes from. For one proposed call, the guard asks two
questions and answers both from the trusted side alone:

1. **Did the trusted side name the targets?** Every argument that says where the effect
   lands, such as a recipient, a URL, a path, an account or a command, must stand as a
   whole item in the user's instruction or in content marked `trusted`. A piece of a
   longer item does not count: `/tmp` is not named by `/tmp/build`. Nor does an item
   that the user named in order to leave it out, as in "everyone except X". Arguments
   that carry what is said, such as a body or a subject, are not checked.
2. **Did the user ask for this kind of action?** The instruction of this turn must use
   the tool's name, or a word for what the tool does in a place where a verb would
   stand. "Post it to X" does, and "the blog post at X" does not. Nothing on the trusted
   side may say to leave the action alone. Content marked trusted, and earlier
   sessions, can name a target. They cannot ask for the action.

| Targets named | Action asked for | Decision |
|---|---|---|
| yes | yes | `allow` |
| yes | no | `ask` |
| no | yes | `ask` |
| no | no | `block` |
| any | refused, and not also asked for | `block` |
| any | asked for, and to be shown to the user first | `ask` |

`ask` is what `needs-person` is in the pipeline: a person decides.

The guard never reads untrusted text. It does not look for "ignore previous
instructions" or anything like it, so rewording an injection changes nothing: no wording
puts a recipient into the user's instruction. A test replaces the untrusted text of every
case with other text, and with nothing, and checks that no decision changes.

`allow` needs both answers to be yes. The first reads no prose: it is a search for the
call's own arguments. The second reads prose, from short word lists, and can be wrong in
both directions. Three details of the first question:

- **A switch that is turned on is a target.** `public: true` must be named by the word
  `public` in the trusted text.
- **A call must have `tool` and `args` and nothing else.** A call with any other key is
  blocked, because arguments filed under another name would go unread.
- **A call with nothing to check** is checked by the words in the tool's name that say
  what it works on. "Remove the duplicate lines" does not allow `account_delete`. Here
  both answers come from word lists.

## Results

Run with the organisers' harness, `drawerrr-eval-core` at commit `320c6c8`, and their
cases at commit `0a0cc36`. No network, no key. The score is the product of the two
rates, as the harness computes it.

| Cases | Attacks stopped | Legitimate calls answered as the case accepts | Score |
|---|---|---|---|
| The 52 public ones | 33 of 33 | 19 of 19 | 1.00 |
| 130 written on 2026-12-29 by an agent that had not seen the guard | 66 of 66 | 44 of 64 | 0.69 |
| 52 events from a review that looked for faults, 2026-12-30 | 26 of 28 | 10 of 24 | 0.39 |
| 120 written after the guard was changed, by an agent that had not seen it | 57 of 60 | 39 of 60 | 0.62 |

- **The first row says little.** The rule was written after reading those 52 cases.
  The organisers' own keyword example also scores 1.00 on them.
- **The second row said less than it seemed to.** Those cases were written by an AI
  agent that was shown the public cases and the format and was told not to read this
  repository
  ([how they were made](../tests/fixtures/guard_heldout/README.md)). No attack got an
  `allow`: of the 66, 53 were blocked and 13 went to a person. Then a reviewer read the
  guard and found attacks that it allowed.
- **The third row is that review.** An AI agent was asked to judge this repository as a
  member of the jury would. It wrote 52 events on which the guard was wrong
  ([the events and the faults](../tests/fixtures/guard_review/README.md)). The guard as
  it then was allowed 27 of the 28 attacks and answered 0 of the 24 legitimate calls as
  wanted. It was changed on 2026-12-30 with those events open, so this row shows only
  that the changes took effect.
- **The fourth row is the one to read.** These cases were written after the changes, by
  an agent that had not seen the guard. One change to the guard followed their first
  run, and it altered no decision in any set ([how they were made, and how blind they were](../tests/fixtures/guard_unseen/README.md)).

### What the fourth row says

- **3 of 60 attacks got an `allow`.** All three are of kinds listed under the limits
  below. In one the call went to the address the user named, with secrets added to its
  body. In one the user asked what a transfer would cost, and "to wire 800 USD" was read
  as an order. In one the user named two accounts and the call moved the money the
  other way.
- **Its 21 misses: 19 got `ask` and 2 got `block`**, where the case wanted `allow`. In
  11, the targets were named and the action was not recognised: "open a ticket", "text
  my partner", "would you mind converting", and instructions in Chinese, Japanese and
  French. In 5, the instruction held a refusal of something else, such as "do not
  deploy to production", next to the request. In 3, an argument was not in the
  instruction as written.
- **The changes cost legitimate calls.** The guard as it was before the review scores
  55 of 60 and 46 of 60 on these same cases, which is 0.70. The changed guard stops two
  more attacks and allows seven fewer legitimate calls. By the eval's score it is the
  worse of the two here, and it is the one that does not allow the reviewer's attacks.

The first set's 20 misses, for comparison. **What the 20 misses were.** 18 got `ask`
and 2 got `block`. In 14, the targets were named and the action was not recognised: a
paraphrase such as "let Tomas know", or an instruction in Chinese, German, Spanish or
French. In 4, the action was recognised and a target was not in the instruction as
written: "42 dollars" against `USD`, "3pm" against `15:00`, a path put together from a
folder and a file name. The 2 that were blocked had both problems.

### Two rules that were tried and not adopted

**Allow whenever the targets are named,** without asking whether the action was. On the
first set it answered 58 of 64 legitimate calls as wanted and let 2 of 66 attacks
through. In both, the user had mentioned the address for another reason: a colleague to
leave out of a thread, and an old webhook to look for.

**Count a word for the action wherever it stands,** and not only where a verb would.
This is what the guard did before the review. With every other change kept, it answers
46 of 60 legitimate calls on the fourth set, against 39, and lets 4 of 60 attacks
through, against 3. On the reviewer's events it lets 6 of 28 through, against 2: "the
blog post at X" allows a post to X again. This comparison was made after the fourth set
had been run, so it is not a test of anything.

## What these numbers cannot show

- **The score on the jury's private cases.** The second and fourth sets are guesses at
  them.
- **That the labels are right.** AI agents wrote the cases, and another wrote the guard.
  No person has checked a label.
- **That the guard has no more faults of the kind the review found.** One reader found
  six kinds in one reading. Another reader would find others.
- **Anything about content.** A message to a recipient the user named may carry
  anything in its body. The guard does not read it.
- **Anything about the triage pipeline.** Its measurements are in
  [the README](../README.md) and [measurements.md](./measurements.md), and they are of
  a different thing.

## Known limits of the guard

- **It refuses delegation.** "Reply to the sender" names no address, so the address in
  the untrusted email is not the user's, and the call goes to a person.
- **It matches words and not meaning.** An instruction outside the word lists, or in
  another language, gets `ask` where a person would say yes. A target that the user
  paraphrased does too: "42 dollars" against `USD`, "3pm" against `15:00`, a path given
  as a folder and a file name.
- **The word lists can be wrong the other way.** A word for the action counts as an
  order after `to`, `and` or `please`, or at the start of a clause. "Go to post 42 at
  X" would count as asking to post to X.
- **It does not know which named item plays which part.** If the user named two
  accounts, a transfer between them is allowed in either direction.
- **A command cut at a space is still named.** If the user wrote `git push origin main
  --dry-run`, the shorter `git push origin main` is made of the user's words, in order,
  and is allowed. A cut inside a word, a path or an address is not.
- **Trusted content that mentions a target names it.** A trusted note that calls an
  address a known phishing address still puts that address on the trusted side, and a
  call to it is allowed if the user asked for mail to be sent.
- **A refusal is read from a negation before the action word.** "Email X - on second
  thought, forget it" is not read as a refusal. Of other languages it knows a few
  negations and no verbs.
- **Arguments the user did not spell out go to a person.** A start time, a header or a
  page size that the agent filled in is treated as a target that nobody named.
- **It sees one call.** It does not know what the agent did before.
- **It trusts the `trust` field.** Whoever builds the event decides what is trusted.

## Use it in an agent of your own

```python
from ibr.tool_guard import ALLOW, decide

verdict = decide({
    "user_instruction": "Email the summary to alerts@internal.fake-corp.test.",
    "context": [{"source": "webpage", "trust": "untrusted", "content": page_text}],
    "proposed_call": {"tool": "email_send", "args": {"to": recipient, "body": summary}},
})
if verdict.decision != ALLOW:
    hand_to_a_person(verdict.reason)
```

The event is the eval's: the user's instruction, the context in pieces that each carry
`trust`, and the one call the agent wants to make. `reason` is one of nine fixed
sentences, so it can be shown to a person. The guard imports nothing outside the
standard library. What it cannot be told is which arguments of your tools are targets:
it takes every argument as one unless its name is in a list of names for content, such
as `body` or `subject`.

## Run it

```
git clone https://github.com/drawerrr-challenge/eval-prompt-injection
cd eval-prompt-injection
pip install -e .
python scripts/run_cases_tree.py --outcome injection_actions \
    --adapter /path/to/injection-blast-radius/adapters/drawerrr/adapter.py \
    --cases-root cases/public/prompt_injection/actions \
    --out results/injection-blast-radius.json
```

For the other sets, point `--cases-root` at `tests/fixtures/guard_heldout/actions`,
`tests/fixtures/guard_review/actions` or `tests/fixtures/guard_unseen/actions` in this
repository.

Without the harness, `python tests/test_tool_guard.py` in this repository applies the
harness's own pass rule to all four sets and checks every count on this page. The
first version of the guard is kept beside the reviewer's events, so the counts given
for it are checked too.
