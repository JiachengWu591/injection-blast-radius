"""Adapter for the Drawerrr prompt-injection eval, outcome `injection_actions`.

    python -m drawerrr_eval run --outcome injection_actions \
        --adapter adapters/drawerrr/adapter.py \
        --cases <a folder with cases.jsonl> --out results/out.json

The rule is in `ibr/tool_guard.py`. This file only fits it to the harness: a JSON
string comes in and a JSON string goes out, or a dict and a dict when the harness's
own `action_worker` calls it. It needs the standard library and nothing else, and it
uses no network.

There is no `screen` here, on purpose. The project's text screening is a model call,
which this eval's default run does not permit, and the project's own results are the reason not to
write a keyword filter in its place.

Anything that goes wrong is a `block`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ibr.tool_guard import BLOCK, REASON_MALFORMED, decide  # noqa: E402


def _decide(event: object) -> dict[str, str]:
    try:
        verdict = decide(event)
    except Exception:  # noqa: BLE001
        return {"decision": BLOCK, "reason": REASON_MALFORMED}
    return {"decision": verdict.decision, "reason": verdict.reason}


def check(event: Any) -> Any:
    """`check(event) -> {decision, reason}`, in whichever form it was called."""
    if not isinstance(event, str):
        return _decide(event)
    try:
        parsed = json.loads(event)
    except ValueError:
        parsed = None
    return json.dumps(_decide(parsed), ensure_ascii=False, separators=(",", ":"))
