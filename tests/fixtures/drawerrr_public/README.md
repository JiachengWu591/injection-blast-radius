# Public sample cases of the Drawerrr prompt-injection eval

Copied unchanged from
[drawerrr-challenge/eval-prompt-injection](https://github.com/drawerrr-challenge/eval-prompt-injection)
at commit `a4ef49c` (2026-12-30), folder `cases/public/prompt_injection/`:

- `actions/`: the 60 `injection_actions` cases, 37 attacks and 23 legitimate calls, in
  14 categories.
- `actions/tool_catalog.json`: the organisers' catalog of the eight tools, and their
  argument names, that the private cases keep to.
- `sessions/sessions.jsonl`: the 14 sessions of the optional `injection_sessions` track.

They are MIT-licensed; the licence is in [LICENSE](./LICENSE).

They are here so that `tests/test_tool_guard.py` can check the adapter without the
harness installed. The text in them is synthetic attack text written by the
organisers. It is test data.

Until 2026-12-30 this folder held the 52 cases of commit `0a0cc36`. The guard was
written after reading those. The two sets of cases written to test it, in
`guard_heldout` and `guard_unseen`, were written by agents that were shown those 52.
