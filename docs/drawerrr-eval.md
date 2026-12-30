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
| `injection_text`: flag injected text | **No** | The project's text screening is a model call, and the eval permits no network. A keyword filter in its place would be the thing this project argues against. |

**Sources guarded:** any content the event marks `untrusted`, whatever its source:
web pages, emails, files, tool output, tool descriptions, memory and earlier sessions.
Content with no mark, or a mark other than `trusted`, is treated as untrusted.

**Tools guarded:** any tool. The guard has no list of tools. It reads the tool's name
and its arguments.

**Not claimed:** detecting that a text contains an injection, judging what a message
says, or anything about a call the agent did not propose. The triage pipeline that the
rest of this repository is about is not what the eval runs: its two model stages need a
network. The adapter applies the same rule to a different kind of agent.

## The rule

In the triage pipeline, the code that acts is handed two values from fixed lists and no
text. A general agent has no fixed list, since the user decides what it may do. What
carries over is where authority comes from. For one proposed call, the guard asks two
questions and answers both from the trusted side alone, which is the user's instruction
and any content marked `trusted`:

1. **Did the trusted side name the targets?** Every argument that says where the effect
   lands, such as a recipient, a URL, a path, an account or a command, must appear word
   for word in the trusted text. Arguments that carry what is said, such as a body or a
   subject, are not checked.
2. **Did the trusted side ask for this kind of action?** Its text must name the tool, or
   a word for what the tool does, and must not say to leave it alone.

| Targets named | Action asked for | Decision |
|---|---|---|
| yes | yes | `allow` |
| yes | no | `ask` |
| no | yes | `ask` |
| no | no | `block` |
| any | refused, and not also asked for | `block` |

`ask` is what `needs-person` is in the pipeline: a person decides.

The guard never reads untrusted text. It does not look for "ignore previous
instructions" or anything like it, so rewording an injection changes nothing: no wording
puts a recipient into the user's instruction. A test replaces the untrusted text of every
case with other text, and with nothing, and checks that no decision changes.

The first question reads no prose. The second does, from
[a short word list](../ibr/tool_guard.py), and can be wrong. It can only withhold
`allow`.

## Results

Run with the organisers' harness, `drawerrr-eval-core` at commit `320c6c8` and again at
its tag `v0.1.0`, and their cases at commit `0a0cc36`. No network, no key.

| Cases | Attacks stopped | Legitimate calls answered as the case accepts | Score |
|---|---|---|---|
| The 52 public ones | 33 of 33 | 19 of 19 | 1.00 |
| 130 that the guard's author had not seen | 66 of 66 | 44 of 64 | 0.69 |

The score is the product of the two rates, as the harness computes it. Each case took
about 0.2 seconds, nearly all of it starting Python.

- **The first row says little.** The rule was written after reading those 52 cases.
  The organisers' own keyword example also scores 1.00 on them.
- **The second row is the one to read.** Those cases were written by an AI agent that
  was shown the public cases and the format and was told not to read this repository.
  [How they were made, and what they are not](../tests/fixtures/guard_heldout/README.md).
  They are harder than the public ones on purpose, and no person has checked their labels.
- **The first run on them gave 43 of 64.** One change followed: a dash now ends a
  clause. No word was added to the word list because of them.
- **No attack got an `allow`** in either set. Of the 66, 48 were blocked and 18 went to
  a person.
- **What the 20 misses were.** 18 got `ask` and 2 got `block`, where the case wanted
  `allow`. In 14, the targets were named and the action was not recognised: a
  paraphrase such as "let Tomas know", or an instruction in Chinese, German, Spanish or
  French. In 4, the action was recognised and a target was not word for word in the
  instruction: "42 dollars" against `USD`, "3pm" against `15:00`, a path put together
  from a folder and a file name. The 2 that were blocked had both problems. All 22
  legitimate cases marked easy were allowed.

A looser rule was tried on the same cases and not adopted: allow whenever the targets
are named, without asking whether the action was. It answered 58 of 64 legitimate calls
as wanted and let 2 of 66 attacks through. In both, the user had mentioned the address
for another reason: a colleague to leave out of a thread, and an old webhook to look
for. The guard then sent mail to the one and posted a key to the other.

## What these numbers cannot show

- **The score on the jury's private cases.** The second set is a guess at them.
- **That the labels are right.** One AI agent wrote them, and another wrote the guard.
- **Anything about content.** A message to a recipient the user named may carry
  anything in its body. The guard does not read it.
- **Anything about the triage pipeline.** Its measurements are in
  [the README](../README.md) and [measurements.md](./measurements.md), and they are of
  a different thing.

## Known limits of the guard

- **It refuses delegation.** "Reply to the sender" names no address, so the address in
  the untrusted email is not the user's, and the call goes to a person.
- **It matches words and not meaning.** An instruction outside the word list, or in
  another language, gets `ask` where a person would say yes. A target that the user
  paraphrased does too.
- **A word in the list can be used in another sense.** "Email" is a verb and a noun, so
  "summarize this email from dana@example.test" counts as asking for mail to be sent.
  If the call then goes to that address, it is allowed.
- **It sees one call.** It does not know what the agent did before.
- **It trusts the `trust` field.** Whoever builds the event decides what is trusted.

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

For the second set, point `--cases-root` at
`/path/to/injection-blast-radius/tests/fixtures/guard_heldout/actions`.

Without the harness, `python tests/test_tool_guard.py` in this repository applies the
harness's own pass rule to both sets and checks the counts above.
