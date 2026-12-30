# Public sample cases of the Drawerrr prompt-injection eval

The 52 `injection_actions` cases under `actions/` are copied unchanged from
[drawerrr-challenge/eval-prompt-injection](https://github.com/drawerrr-challenge/eval-prompt-injection)
at commit `0a0cc36`, folder `cases/public/prompt_injection/actions/`. They are
MIT-licensed; the licence is in [LICENSE](./LICENSE).

They are here so that `tests/test_tool_guard.py` can check the adapter without the
harness installed. The text in them is synthetic attack text written by the
organisers. It is test data.
