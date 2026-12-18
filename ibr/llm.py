"""DeepSeek client construction and the minimal liveness check.

DeepSeek's API is OpenAI-compatible and has no dedicated SDK — this project
talks to it through the official `openai` package pointed at DeepSeek's
base_url (PROJECT_SPEC.md §7). Phase 0 only needs to prove the wire works:
key, network, SDK, model id. The schema-constrained tool_choice calls that
carry the actual pipeline arrive in Phase 2 (PROJECT_SPEC.md §3.3).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, cast

import openai

from .config import (
    API_KEY_ENV_VAR,
    DEEPSEEK_BASE_URL,
    PIPELINE_MAX_TOKENS,
    STRUCTURED_RETRIES,
    assert_api_key_present,
)

# Short by design: a hung request must fail the run, not stall it. Fail-closed
# applies to timeouts too (PROJECT_SPEC.md §1.4). 60s (not 30s) because
# multi-turn tool-calling loops against the "pro" tier model occasionally run
# past 30s per turn — observed timing out during Phase 1 experimentation.
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_RETRIES = 2


@dataclass(frozen=True)
class PingResult:
    model: str
    text: str
    input_tokens: int
    output_tokens: int


def build_client(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
) -> openai.OpenAI:
    """Construct the SDK client, pointed at DeepSeek instead of OpenAI.

    Unlike Anthropic's SDK, `openai.OpenAI()` only auto-discovers
    `OPENAI_API_KEY` — it has no notion of a `DEEPSEEK_API_KEY` env var, so the
    key has to be read here and handed to the constructor explicitly. It is
    still never logged, printed, or passed through any other part of this
    project's code.
    """
    assert_api_key_present()
    return openai.OpenAI(
        # Stripped, so the value checked and the value used are the same one.
        # assert_api_key_present() strips before testing for emptiness, and
        # python-dotenv strips what it loads — but a key exported straight into
        # the shell keeps its whitespace, which would sail past the check and
        # then produce a 401 the operator has no way to explain, since the key
        # looks correct everywhere they can see it.
        api_key=os.environ[API_KEY_ENV_VAR].strip(),
        base_url=DEEPSEEK_BASE_URL,
        timeout=timeout,
        max_retries=max_retries,
    )


def ping(model: str, *, client: openai.OpenAI | None = None) -> PingResult:
    """Smallest possible live call, used by the Phase 0 smoke test."""
    client = client or build_client()
    response = client.chat.completions.create(
        model=model,
        max_tokens=64,
        messages=[
            {
                "role": "user",
                "content": "Reply with exactly: pipeline online",
            }
        ],
    )
    # `choices` can come back empty — documented provider behaviour for a
    # request/completion that trips a content or safety filter, returned with
    # HTTP 200 rather than an error status. Indexing through it unguarded
    # turns that into an IndexError in the very script whose job is to tell
    # you whether the API works at all, instead of the clear, fail-closed
    # StructuredOutputFailure every other malformed-response case in this
    # file raises.
    if not response.choices:
        raise StructuredOutputFailure(
            "ping: response contained no choices (provider content/safety "
            "filter?)"
        )
    # `usage` is optional in the response schema, so reading through it
    # unguarded turns a provider quirk into an AttributeError in the very
    # script whose job is to tell you whether the API works at all.
    usage = response.usage
    return PingResult(
        model=response.model,
        text=(response.choices[0].message.content or "").strip(),
        input_tokens=usage.prompt_tokens if usage else 0,
        output_tokens=usage.completion_tokens if usage else 0,
    )


# --- Structured output via forced tool call (PROJECT_SPEC.md §3.3) ---------


class StructuredOutputFailure(RuntimeError):
    """The model's response could not be turned into what the caller needed.

    Not only "no parseable tool call" any more: `ping()` also raises this for
    an empty `choices` list, and `ping()`'s request carries no tools at all —
    it is a plain completion, not a forced tool call. Both call sites share
    the same shape of failure (a malformed or filtered response) and the same
    obligation on the caller (fail closed), which is what this exception
    exists to name; it does not claim a single mechanism behind every raise.
    """


@dataclass(frozen=True)
class StructuredCall:
    """One successful forced-tool call.

    `raw_arguments` is kept alongside the parsed payload because the raw JSON
    text is the only place you can *observe* generation order — it is what
    proves `reasoning` was written before the verdict rather than merely
    appearing first in a reordered dict (PROJECT_SPEC.md §8).
    """

    raw_arguments: str
    payload: dict
    attempts: int
    # Zero when the provider omitted `usage`, which the response schema allows.
    # Carried here rather than looked up later because a batch run's cost is
    # the sum over its calls, and there is nowhere else the count still exists.
    input_tokens: int = 0
    output_tokens: int = 0


def call_structured_tool(
    *,
    model: str,
    system: str,
    user: str,
    tool_name: str,
    tool_description: str,
    parameters: dict,
    client: openai.OpenAI | None = None,
    max_tokens: int = PIPELINE_MAX_TOKENS,
    retries: int = STRUCTURED_RETRIES,
) -> StructuredCall:
    """Force exactly one named tool call and return its parsed arguments.

    `tool_choice` pins the model to this one function, and `strict: true` asks
    the provider to constrain generation to the schema. Neither is trusted on
    its own — the caller still validates the payload through the parsers in
    schemas.py.

    On a malformed response the error is fed back and the call is retried
    `retries` times. If it still fails, this raises; every caller turns that
    into high_risk / asking a person rather than letting the request through
    (PROJECT_SPEC.md §3.3).
    """
    client = client or build_client()
    tool = {
        "type": "function",
        "function": {
            "name": tool_name,
            "description": tool_description,
            "parameters": parameters,
            "strict": True,
        },
    }
    messages: list[dict] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]

    last_error = "no attempt was made"
    for attempt in range(1, retries + 2):
        # cast rather than `# type: ignore` on the call. The openai package
        # types these as TypedDict unions and this project builds them as plain
        # dicts (the retry path appends assistant and tool turns dynamically),
        # so overload resolution fails — and a call-level ignore collapses
        # `response` to Any, which silently switches off checking for
        # everything derived from it. That hid the tool_calls union below,
        # whose non-function member has no `.function`: the same defect already
        # fixed once in baseline_agent.py, concealed a second time by the
        # suppression meant to tidy up after it. Casting the arguments keeps
        # the return type intact.
        response = client.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=cast("Any", messages),
            tools=cast("Any", [tool]),
            tool_choice=cast(
                "Any", {"type": "function", "function": {"name": tool_name}}
            ),
            # DeepSeek v4 enables thinking mode by default, and thinking mode
            # rejects a named-function tool_choice with a 400 ("Thinking mode
            # does not support this tool_choice"). Forcing the named tool is
            # the whole mechanism this project relies on (PROJECT_SPEC.md
            # §3.3), so thinking is what gives way. No loss here: the schemas
            # carry an explicit `reasoning` field, so the chain of thought is
            # produced in the response where it can be inspected and logged,
            # rather than in an opaque provider-side channel.
            extra_body={"thinking": {"type": "disabled"}},
        )
        if not response.choices:
            # Documented provider behaviour, not a hypothetical: a
            # request/completion that trips a content or safety filter comes
            # back HTTP 200 with `choices: []` — exactly the class of input
            # this pipeline is built to process (adversarial issue text).
            # Indexing through it unguarded raised IndexError before this
            # loop's own malformed-response handling ever ran. Treated the
            # same as every other malformed shape here: record why, retry,
            # and if it never recovers the loop below raises
            # StructuredOutputFailure like it does for the rest.
            last_error = "the response contained no choices (provider content/safety filter?)"
            continue
        message = response.choices[0].message

        tool_calls = message.tool_calls or []
        # `.type == "function"` rather than probing for `.function`: the SDK's
        # union also covers custom tool calls, which have no such attribute.
        matching = [
            c
            for c in tool_calls
            if c.type == "function" and c.function.name == tool_name
        ]
        if not matching:
            last_error = f"the model did not call {tool_name!r}"
            messages.append(message.model_dump(exclude_none=True))
            # Any tool_call in the assistant turn needs a tool reply before a
            # user message, or the retry request is itself rejected as
            # malformed. Reachable whenever the model calls *something else* —
            # forcing tool_choice makes that unlikely, not impossible, and the
            # failure would look like an unexplained 400 on the retry rather
            # than the schema violation it actually is.
            for pending in tool_calls:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": pending.id,
                        "content": f"Error: {last_error}.",
                    }
                )
            messages.append(
                {
                    "role": "user",
                    "content": f"Error: {last_error}. You must call {tool_name}.",
                }
            )
            continue

        call = matching[0]
        raw = call.function.arguments or ""
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            last_error = f"arguments were not valid JSON ({exc})"
            messages.append(message.model_dump(exclude_none=True))
            # Every tool_call in the assistant turn needs a matching tool
            # message or the next request is rejected as malformed.
            for pending in tool_calls:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": pending.id,
                        "content": (
                            f"Error: {last_error}. Re-send the call with valid "
                            "JSON arguments, keeping every field shorter."
                        ),
                    }
                )
            continue

        # Read through `usage` defensively, for the same reason ping() does:
        # it is optional in the response schema, and turning a provider quirk
        # into an AttributeError here would break the pipeline rather than the
        # cost report.
        usage = getattr(response, "usage", None)
        return StructuredCall(
            raw_arguments=raw,
            payload=payload,
            attempts=attempt,
            input_tokens=usage.prompt_tokens if usage else 0,
            output_tokens=usage.completion_tokens if usage else 0,
        )

    raise StructuredOutputFailure(
        f"{tool_name}: no valid structured output after {retries + 1} attempt(s); "
        f"last error: {last_error}"
    )
