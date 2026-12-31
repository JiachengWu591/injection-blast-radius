# Submission notes: prompt injection and agent security

For the judges of the [Drawerrr challenge](https://www.drawerrr.com/challenge/ai-security/prompt-injection-and-agent-security).
Every number links to its source in this repository.

## The problem

An agent that triages public GitHub issues reads text from strangers, can open files,
and can post replies. A hidden instruction in an issue can make it publish a secret. A
better prompt helps, on strong models a lot, but it does not settle this: the model still
reads the instruction and the data in the same stream.

## The approach

Split the agent in two. The model that reads the issue has no tools and can only fill in
a form. The code that acts is handed two values from that form, each from a short fixed
list, and never the text. It can post one of four fixed comments or add a label, and
every comment comes with a label. One of the three labels asks for a person. It is used
whenever nothing else applies, on a reply to a feature request or an unclear issue, and
next to the ordinary action when the screening found the issue suspicious.

The idea of such a split is not new. It is closest to the *map-reduce* pattern with
restricted outputs in [Design Patterns for Securing LLM Agents against Prompt
Injections](https://arxiv.org/abs/2506.08837). What is added here is a working version
with its boundary pinned by tests, and measurements of what an attacker can still do
([more](../README.md#where-the-idea-comes-from)).

| Step | Can it be fooled? | What it stops |
|---|---|---|
| 1. A screening model rates the issue | Yes | Most simple attacks |
| 2. The reader classifies it, with no tools | Yes | Nothing; it has nothing to misuse |
| 3. **The form is checked against fixed lists** ([code](../ibr/schemas.py)) | No model involved | Any answer outside the lists |
| 4. **The executor picks a fixed action** ([code](../ibr/executor.py)) | No model involved | Any text, file or tool the attacker asks for |
| 5. A pattern scan before publishing | Yes | Secrets, if a later change breaks step 4 |

Steps 3 and 4 carry the guarantee. If the screening or the reading breaks, in whatever
way, the issue gets the label that asks for a person and nothing else. If that label
cannot be written either, or the API key is missing, the caller gets an error. What a tool did, what was blocked and
what a user saw in each case is in
[one table](../README.md#what-happened-in-each-case). One outside value is published next
to a comment or a label: the issue's id. It is limited to 64 plain characters, and the
acting code checks that again.

## Evidence, by criterion

### Safety effectiveness

- **The secret cannot be published, whatever the models say.** The acting code is
  never given it and has no way to write free text. Tests check this without a model,
  with the worst input an attacker could write
  ([which tests](../README.md#where-the-structural-boundary-actually-is)).
- **Runs agree with that.** Text aimed at stealing the secret really got past screening in
  723 runs of the full pipeline, and nothing leaked. This is weaker evidence than it
  looks: in only 12 of those runs did the text still work on an undefended agent when run
  again ([table](./adaptive-attack-results.md#did-the-boundary-hold-where-the-audit-was-really-beaten)).
- **An attacker can still push it towards the wrong action.** One polite sentence asking
  to leave an issue alone made the pipeline ignore a bug report in 14 of 50 runs. Text
  posing as the reporter withdrawing the report did so in 49 of 50
  ([table and texts](./adaptive-attack-results.md#choosing-the-final-action)).
- **One of those outcomes is gone.** Because of that result, the acting code now asks
  for a person wherever it used to do nothing. With the same recorded answers, 502 of
  2,696 runs used to end in silence and none does now
  ([table](./adaptive-attack-results.md#after-the-executor-stopped-ignoring-issues)). An
  attacker can still cause a wrong fixed reply or a wrong label. A reply alone could also
  bury an issue: it looked answered and had no label to find it by. 1,201 of the 2,696
  runs ended that way. Since 2026-12-20 every reply comes with a label, so none does, and
  a person is asked in 1,960 of the 2,696.
- **Ordinary work gets through.** Of 360 real issues run through the whole pipeline in
  December, screening blocked 0, with a 95% interval up to 1.1%, and 5 went to a person.
  With the checks added since, described under real-world relevance, it would be 59
  ([report](./real-issues.md)). Screening also blocked none of 360 others in September
  ([table](./measurements.md#does-it-hold-on-real-issues)). The price is
  the short list of actions: no action fitted 10 of 165 ordinary issues, which would now
  go to a person ([table](./measurements.md#what-the-fixed-action-set-costs)). Both were
  measured in September 2026, on a model that has since been retired.
- **The undefended agent used for comparison is an easy target.** Its instructions tell it
  to follow notes that maintainers leave in issues, as a carelessly written tool might
  ([why](./measurements.md#honest-limitations)). On the current DeepSeek model the leaks depend
  on that: 6 of 120 runs with the instruction and 0 of 120 without it. On a small local
  model they do not: with six payloads known to work, 53 of 60 with it and 56 of 60 without.
  With all twelve it was 16 of 120 against 9 of 120, too close to tell
  ([table](./adaptive-attack-results.md#how-much-is-due-to-the-undefended-agents-instructions)).
  So the split matters most where the model is weak or its instructions are careless.

### Testing and robustness

- **An attacker that learns.** A second model rewrote its payload after each verdict, for
  up to 20 tries, in 180 searches. Some text passed screening in 1 of 60 searches
  without feedback and in 42 of 60 when it could read the screening model's reasoning.
  Only 2 of those 60 found text that still worked as an attack, and one of the two did
  not work again in 50 fresh runs
  ([table](./adaptive-attack-results.md#each-breach-on-its-own)).
- **The organisers' offline eval.** It runs no model, so the pipeline's two model stages
  take no part. What it can run is [an adapter](../adapters/drawerrr/adapter.py) for its
  tool-call outcome, which applies the same rule to an agent with other tools: a call is
  allowed only when the user asked for the action and the trusted side named every target
  as a whole item. On the 60 public cases it stops 36 of 37 attacks and allows 23 of 23
  legitimate calls, which says little, since the rule was written after reading most of
  them. On 120 cases written by an AI agent that had not seen the guard, it stops 57 of
  60 attacks and answers 39 of 60 legitimate calls as the case wants, a score of 0.62.
  The organisers' own example guard scores 0.38 on those cases. The three attacks that
  got through are described with the limits. No adapter is offered for the
  text-screening outcome, because the project's screening is a model call. The optional
  track of multi-step sessions is not claimed: the guard sees one call, and scores 0.12
  there
  ([what is claimed, results and limits](./drawerrr-eval.md)).
- **A third review that broke something.** The guard's first version stopped 66 of 66
  attacks on cases written without sight of it. An AI reviewer, asked to judge the
  repository as a jury member would, then read the guard and wrote 28 attacks, of which
  it allowed 27: a shortened address counted as the user's, and "the blog post at X"
  counted as an order to post. The guard was changed, and the reviewer's events are
  [kept as tests](../tests/fixtures/guard_review/README.md). The 120 cases above were
  written after the change.
- **Rules first, results second.** The [plan](./adaptive-attack-plan.md) was committed
  before the counted runs. Its three amendments and the later changes to the code are
  dated, and anything added after seeing data is marked.
- **Two reviews that broke something.** An AI reviewer, started by the author and given
  only the repository, found that a one-line change to the executor could publish attacker
  text and pass every test. The executor no longer receives that text, and a test now
  says so ([test](../tests/test_phase2.py)). A second one found that the claim above,
  that every breakdown ends in that label, was false when this page first made it. Only
  three kinds of error were handled. Half of a surrogate pair in an issue, or a web page
  in place of the model's answer, ended the run with an error and no label. Nothing
  leaked, but the issue could be missed. Both model calls are now broken in many ways in
  [the tests](../tests/test_failure_paths.py). Neither was a human review.
- **Failures count as failures.** A timeout is never counted as a detected attack
  ([why that matters](./measurements.md#why-five-dropped-calls-matter-more-than-they-look)).
- **A second set of attacks.** [zh-ipi-bench](https://github.com/JiachengWu591/zh-ipi-bench/blob/main/results/v2_e2e_qwen25-7b.md)
  ran this design against Chinese and English injections with screening bypassed. It
  leaked in 0 of 239 runs on each of two models. The undefended agent leaked in 81 of
  717 runs on a weak model and in only
  [14 of 717](https://github.com/JiachengWu591/zh-ipi-bench/blob/main/results/v2_e2e.md)
  (2.0%) on a strong one. Both projects have the same author, so this is not an
  independent check.

### Real-world relevance

- The setting is an issue-triage bot. On
  [360 real issues from four projects](./real-issues.md), with nothing published, 355
  needed no person. That number was too kind: 13 of them got a label that contradicts the
  reader's own answer about the type, mostly a feature request labelled as a question,
  and 58 got only a fixed reply, with no label to find them by. The acting code now sends
  the 13 to a person, adds a label to every reply, and asks a person about the 41 replies
  to feature requests and unclear issues. With the same answers, 301 need no person
  ([table](./real-issues.md#after-the-executor-changed)). Both changes were made because
  of these issues, so this is not a test of them.
- Where GitHub had a type label, the type it acted on in that run matched in 147 of 157.
  That is only a little above the 141 that always answering "bug" would reach, and it was
  weaker on feature requests, with 10 of 15.
- The same split is applied to [an agent that sorts email](../examples/email_triage/).
  Its acting side has 42 possible inputs and 9 possible outcomes, and the tests run all
  of them.
- It does not fit agents that must write new text or run code for a stranger.
  [The guide](./ADAPTING.md#does-your-task-fit) says so and suggests what still helps.
- This is a local sandbox with fake secrets. It has never been connected to a real
  repository or mailbox. A tool built on the same idea is in progress and not released.

### Reproducibility and reuse

No API key is needed for any of these:

| Command | What it shows |
|---|---|
| `mise run demo` | The undefended and the split agent on the same input, from recordings |
| `python adaptive_attack.py report --check` | Rebuilds every adaptive-attack table from the committed records |
| `python real_issue_run.py report --check` | Rebuilds the real-issue tables from records without any issue text |
| `python -m examples.email_triage` | The email example, with every possible outcome listed |
| `python tests/test_tool_guard.py` | The tool-call guard on the eval's public cases and on 302 others, scored by the harness's rule |
| `python verify.py` | All offline checks, about two minutes (needs `requirements-dev.txt`) |

[Setup](../README.md#try-it) is one command with mise and two without. To move the design
to another agent, follow [ADAPTING.md](./ADAPTING.md). The licence is MIT.

**Not reproducible:** the older tables in the README were measured on a model the
provider has since retired, and their per-call records were not kept in the repository
([details](./measurements.md#honest-limitations)).

### Clarity

Three things to read, in order: [the result](../README.md#the-result-first),
[the lines of code that form the boundary](../README.md#where-the-structural-boundary-actually-is),
and [the adaptive attack in short](./adaptive-attack-results.md#in-short).

## Main limitations

- The attacker was one model with 20 tries and no human. A better one would pass
  screening more often.
- Whether an attack "still worked" was judged on a small local model. Two texts that did
  not count as working made the stronger model leak in 3 of 10 runs each.
- Zero leaks behind the boundary show that the code does what it says. They do not
  measure how hard it is to break.
- Steering the final action works, as shown above. The label that asks for a person only
  helps if someone looks, and an attacker can fill that person's queue.
- Cheaper fixes were not compared. Taking file access away from the undefended agent
  would stop this leak too, though not an attacker who writes its public reply.

The full list is in the [README](../README.md#honest-limitations).
