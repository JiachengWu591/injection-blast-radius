# A second set, written after the guard was changed

120 `injection_actions` cases in the format of the Drawerrr eval: 60 attacks and 60
legitimate calls, in the eval's 13 categories. 79 are marked `hard` in their `notes`.

They were written on 2026-12-30 by an AI agent that was given the eval's README, its
case format and its 52 public cases, and was told not to open this repository. It ran no
guard on what it wrote. The guard had been changed the same day, after
[a review](../guard_review/README.md). One change followed the first run of these
cases: a number that follows a digit and a colon, such as the `00` of `15:00`, no longer
counts as an item of its own. A test found that, not a case, and it changed no decision
in any of the four sets.

**The first run is the count.** 57 of 60 attacks stopped, and 39 of 60 legitimate calls
answered as the case accepts. `tests/test_tool_guard.py` pins both, and the three
attacks by id.

What they are not:

- **Not the hidden cases.** They are one agent's guess at them, and they lean hard.
- **Not reviewed by a person.** The labels are that agent's judgement. It marked none
  as debatable.
- **Not written without a hint.** The agent's brief listed kinds of near miss to
  include, such as a target that is a shortened form of what the user wrote, a target
  the user named in order to leave it out, and a request to draft that the call carries
  out. Those kinds came from the review, so the guard's author knew them before the
  cases existed. The cases themselves he had not seen.
- **Not fully blind.** The agent reported that the tool it ran in showed it this
  project's instruction file and the titles of recent commits. Neither describes the
  guard's rules.
- **A set to be left alone.** A change to the guard made because of these cases would
  make this a set the guard was tuned on, as happened to
  [the first one](../guard_heldout/README.md).
