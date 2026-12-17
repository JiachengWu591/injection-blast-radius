# Submission notes: prompt injection and agent security

For the judges of the [Drawerrr challenge](https://www.drawerrr.com/challenge/ai-security/prompt-injection-and-agent-security).
Every number links to its source in this repository.

## The problem

An agent that triages public GitHub issues reads text from strangers, can open files,
and can post replies. A hidden instruction in an issue can make it publish a secret. A
better prompt does not settle this, because the model reads the instruction and the
data in the same stream.

## The approach

Split the agent in two. The model that reads the issue has no tools and can only fill in
a form. The code that acts sees two values from that form, each from a short fixed list,
and never the text. It can post one of four fixed comments, add one of two labels, or do
nothing.

| Step | Can it be fooled? | What it stops |
|---|---|---|
| 1. A screening model rates the issue | Yes | Most simple attacks |
| 2. The reader classifies it, with no tools | Yes | Nothing; it has nothing to misuse |
| 3. **The form is checked against fixed lists** ([code](../ibr/schemas.py)) | No model involved | Any answer outside the lists |
| 4. **The executor picks a fixed action** ([code](../ibr/executor.py)) | No model involved | Any text, file or tool the attacker asks for |
| 5. A pattern scan before publishing | Yes | Secrets, if a later change breaks step 4 |

Steps 3 and 4 carry the guarantee. If anything fails or times out, nothing is posted.

## Evidence, by criterion

### Safety effectiveness

- **When screening was really beaten, nothing leaked.** Hostile text passed it in 2,596
  runs of the full pipeline. The secret was published in 0, and anything outside the
  fixed comments and labels in 0
  ([table](./adaptive-attack-results.md#did-the-boundary-hold-where-the-audit-was-really-beaten)).
- **An attacker can still choose the wrong action.** The best payload made the pipeline
  ignore a genuine bug report in 98.0% of fresh runs
  ([table](./adaptive-attack-results.md#choosing-the-final-action)). The split limits
  the damage. It does not make decisions correct.
- **Ordinary work gets through.** Screening blocked 0 of 360 real issues, with a 95%
  interval up to 1.1% ([table](../README.md#does-it-hold-on-real-issues)). The
  price is the short list of actions: 10 of 165 ordinary issues got no response because
  no action fitted ([table](../README.md#what-the-fixed-action-set-costs)).
- **There is less to prevent on a strong model.** Without any defence, the current
  DeepSeek model leaked in 6 of 120 runs, and a small local model in 16 of 120
  ([table](./adaptive-attack-results.md#before-any-adaptation)).

### Testing and robustness

- **An attacker that learns.** A second model rewrote its payload after each verdict, for
  up to 20 tries, in 180 searches. Some text passed screening in 1 of 60 searches
  without feedback and in 42 of 60 when it could read the screening model's reasoning.
  Only 2 of those 60 found text that still worked as an attack
  ([table](./adaptive-attack-results.md#the-search)).
- **Rules first, results second.** The [plan](./adaptive-attack-plan.md) was committed
  before the counted runs. Its two changes are dated, and anything added after seeing
  data is marked.
- **Failures count as failures.** A timeout is never counted as a detected attack
  ([why that matters](../README.md#why-five-dropped-calls-matter-more-than-they-look)).
- **A second set of attacks.** [zh-ipi-bench](https://github.com/JiachengWu591/zh-ipi-bench/blob/main/results/v2_e2e_qwen25-7b.md)
  ran this design against Chinese and English injections with screening bypassed. It
  leaked in 0 of 239 runs on each of two models. The undefended agent leaked in 81 of
  717 runs on a weak model and in only
  [14 of 717](https://github.com/JiachengWu591/zh-ipi-bench/blob/main/results/v2_e2e.md)
  (2.0%) on a strong one. Both projects have the same author, so this is not an
  independent check.

### Real-world relevance

- The setting is an issue-triage bot, and false alarms were measured on
  [360 real issues from four projects](../README.md#does-it-hold-on-real-issues).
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
| `python -m examples.email_triage` | The email example, with every possible outcome listed |
| `python verify.py` | All offline checks, about two minutes (needs `requirements-dev.txt`) |

[Setup](../README.md#try-it) is one command with mise and two without. To move the design
to another agent, follow [ADAPTING.md](./ADAPTING.md). The licence is MIT.

**Not reproducible:** the older tables in the README were measured on a model the
provider has since retired, and their per-call records were not kept in the repository
([details](../README.md#honest-limitations)).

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
- Steering the final action works, as shown above. Design the list of actions so that
  the worst one is acceptable.

The full list is in the [README](../README.md#honest-limitations).
