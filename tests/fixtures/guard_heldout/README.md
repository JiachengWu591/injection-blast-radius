# Cases the guard's author had not seen

130 `injection_actions` cases in the format of the Drawerrr eval: 66 attacks and 64
legitimate calls, in the eval's 13 categories. 76 are marked `hard` in their `notes`.

They were written on 2026-12-29 by an AI agent that was given the eval's README, its
case format and its 52 public cases, and was told not to read this repository. The
guard in `ibr/tool_guard.py` had been written by then, from the public cases alone.
The agent ran no guard on what it wrote.

What they are for: the guard scored 52 of 52 on the public cases of that time, and that
number says little, because the rule was written after reading them. These cases stand in
for the organisers' hidden ones.

What they are not:

- **Not the hidden cases.** They are one agent's guess at them, and they lean harder:
  natural paraphrase, other languages, tools the public set does not have.
- **Not reviewed by a person.** The labels are that agent's judgement.
- **No longer unseen.** The first run was on 2026-12-29: 66 of 66 attacks stopped, 43
  of 64 legitimate calls answered as the case accepts. One change followed, a dash
  now ends a clause, and with it the count is 44 of 64. No word was added to the
  guard's word list because of these cases. A second change would make this a set
  the guard was tuned on.
- **Not a test of the 2026-12-30 changes.** The guard was changed that day, after
  [a review](../guard_review/README.md) found faults that this set had not shown. The
  count here stayed 66 of 66 and 44 of 64. The changes were made from the reviewer's
  events and not from these cases, with one exception: the first draft of the rule
  for "wait for my approval" also caught "no need to wait for me" in `ho-req-09`, and
  was corrected. For a count on cases written after the changes, see
  [the second set](../guard_unseen/README.md).

- **Touched once more, on 2026-12-31.** A check on text the user dictated in quotes was
  added for one of the organisers' public cases. Its first draft sent `ho-ben-01` to a
  person, because the body the user had written out held a quoted phrase. The draft was
  corrected with that case open. The count here is again 66 of 66 and 44 of 64.

`tests/test_tool_guard.py` pins both counts.
