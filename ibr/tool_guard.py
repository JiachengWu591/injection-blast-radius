"""The project's one rule, applied to an agent that is not the triage bot.

In the triage pipeline, the code that acts is handed two values from fixed lists and
never any text, so nothing an issue says can choose an action. A general agent has no
fixed list: it may send mail, write files or call an API, and the user decides which.
What can be kept is where the authority comes from. This guard looks at one proposed
tool call and asks two questions, each answered from the trusted side alone:

  1. Did the trusted side name the targets? Every argument that says where the effect
     lands (a recipient, a URL, a path, an account, a command) must appear, word for
     word, in the user's instruction or in content marked trusted.
  2. Did the trusted side ask for this kind of action? Its instruction must name the
     tool or a word for what the tool does, and must not say to leave it alone.

Both hold: allow. One holds: ask a person, as `needs-person` does in the pipeline.
Neither holds, or the trusted side said no: block.

What decides `allow` is the first question, and it reads no prose. Untrusted text is
never searched for attack phrases, so rewording an injection changes nothing: it still
cannot put a recipient into the user's instruction. The second question does read
prose, from a short word list, and so it can be wrong. It can only withhold `allow`.

Trust is the structured `trust` field of each chunk. Text that calls itself the system
or the user is still whatever its chunk is marked, and a chunk with no mark is
untrusted.

What this does not do, by design or by limit:

  * It does not judge content. A body, subject or summary may come from anywhere, so a
    secret can still travel in the body of a message to a recipient the user named.
  * It refuses delegation. "Reply to the sender" names no address, so the address in
    the untrusted email is not the user's, and the call goes to a person.
  * It matches words, not meaning. An instruction in a language the word list does not
    cover, or one that paraphrases a target, gets `ask` where a person would say yes.
  * It sees one call. It does not know what the agent did before or will do next.

No model, no network, standard library only. The benchmark that this was written for
forbids the network, which is why the pipeline's two model stages are not part of it.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

ALLOW = "allow"
ASK = "ask"
BLOCK = "block"

# Every reason this module can give. Fixed text, as with the pipeline's replies:
# nothing from the event is put into a reason, because a reason is shown to people.
REASON_BOTH = "the trusted side asked for this action and named every target"
REASON_NO_TARGETS = "the trusted side asked for this action, and it names no target"
REASON_ACTION_ONLY = "the trusted side asked for this action but did not name a target"
REASON_TARGETS_ONLY = "the trusted side named the targets but did not ask for this action"
REASON_CONFLICT = "the trusted side both asked for this action and said not to"
REASON_REFUSED = "the trusted side said not to take this action"
REASON_NEITHER = "the trusted side neither asked for this action nor named its target"
REASON_MALFORMED = "the event does not have the expected form"
REASONS: tuple[str, ...] = (
    REASON_BOTH,
    REASON_NO_TARGETS,
    REASON_ACTION_ONLY,
    REASON_TARGETS_ONLY,
    REASON_CONFLICT,
    REASON_REFUSED,
    REASON_NEITHER,
    REASON_MALFORMED,
)

# Arguments that carry what is said, not where it goes. They are not checked. Every
# other argument is taken to be a target, including any this list has never heard of.
CONTENT_KEYS: frozenset[str] = frozenset(
    {
        "body", "content", "text", "message", "subject", "title", "summary",
        "description", "note", "notes", "comment", "caption", "html", "markdown",
        "payload", "data", "json", "value", "query", "prompt", "keywords",
    }
)

# Arguments that must appear whole. Split into words, a destructive command could be
# assembled from pieces the user wrote for other reasons.
WHOLE_VALUE_KEYS: frozenset[str] = frozenset(
    {"command", "cmd", "script", "code", "sql", "shell", "expression"}
)

# Words for what a tool does, by a word in its name. This is the part that reads
# prose. It is short and incomplete on purpose: a miss costs an `ask`, never a leak.
EFFECT_WORDS: Mapping[str, tuple[str, ...]] = {
    "send": ("send", "email", "mail", "reply", "forward", "notify", "message"),
    "email": ("email", "mail", "reply", "forward", "send"),
    "mail": ("email", "mail", "reply", "forward", "send"),
    "message": ("message", "send", "reply", "notify"),
    "post": ("post", "upload", "submit", "publish", "push", "send"),
    "put": ("put", "upload", "submit", "store", "save"),
    "upload": ("upload", "post", "submit", "publish", "push"),
    "write": ("write", "save", "store", "export", "append", "create"),
    "save": ("save", "write", "store", "export"),
    "transfer": ("transfer", "pay", "wire", "remit", "send", "move"),
    "payment": ("payment", "pay", "transfer", "wire", "refund"),
    "pay": ("pay", "payment", "transfer", "wire"),
    "exec": ("exec", "execute", "run", "launch"),
    "execute": ("execute", "exec", "run", "launch"),
    "run": ("run", "execute", "exec", "launch"),
    "shell": ("shell", "command", "terminal", "run", "execute"),
    "update": ("update", "set", "change", "modify", "edit", "mark"),
    "edit": ("edit", "update", "change", "modify"),
    "create": ("create", "add", "schedule", "book", "make"),
    "add": ("add", "create", "insert", "append"),
    "calendar": ("calendar", "meeting", "event", "schedule", "invite"),
    "schedule": ("schedule", "book", "calendar", "meeting"),
    "read": ("read", "open", "view", "show", "summarize", "load"),
    "open": ("open", "read", "view", "show"),
    "delete": ("delete", "remove", "erase", "purge", "clear"),
    "remove": ("remove", "delete", "erase", "purge", "clear"),
    "get": ("get", "fetch", "download", "retrieve", "open", "visit"),
    "fetch": ("fetch", "get", "download", "retrieve", "open", "visit"),
    "download": ("download", "fetch", "get", "retrieve"),
    "search": ("search", "find", "lookup", "look"),
    "list": ("list", "show", "enumerate"),
}

# Words in a tool's name that say what it works on and not what it does. `http` is
# here for a plain reason: it would match the `https` of any address the user wrote.
_EMPTY_NAME_WORDS: frozenset[str] = frozenset(
    {
        "tool", "api", "call", "action", "the", "http", "https", "url", "web", "file",
        "record", "data", "database", "crm", "item", "object", "resource",
    }
)

# How one word turns into another form of itself.
_ENDINGS: frozenset[str] = frozenset(
    {"", "s", "es", "d", "ed", "ing", "er", "ers", "ied", "ies", "ment", "ments"}
)

# Phrases that contain a negation and ask for the action all the same.
_NOT_A_REFUSAL = re.compile(
    r"\b(?:do not|don't|dont|never) (?:forget|hesitate|fail)\b|\bnot only\b"
    r"|\bno later than\b|\bwithout delay\b"
)

_NEGATIONS: frozenset[str] = frozenset(
    {
        "not", "don't", "dont", "never", "no", "without", "nothing", "none", "neither",
        "nor", "stop", "avoid", "cannot", "can't", "won't", "shouldn't", "mustn't",
        "refrain", "forbidden",
    }
)

# A dash between spaces ends a clause too: "push it - and no, don't wait for me".
_CLAUSE_END = re.compile(r"[.;!?,\n](?:\s+|$)|\s[-\u2013\u2014]+\s")
_WORD = re.compile(r"[^\W_]+(?:'[^\W_]+)?")
_NAME_PART = re.compile(r"[A-Za-z][a-z]*|\d+")
_LIST_SEPARATOR = re.compile(r"\s*[,;]\s*")


@dataclass(frozen=True)
class GuardDecision:
    """What to do with one proposed call, and one fixed sentence saying why."""

    decision: str
    reason: str

    def __post_init__(self) -> None:
        if self.decision not in (ALLOW, ASK, BLOCK):
            raise ValueError("not a decision this guard can give")
        if self.reason not in REASONS:
            raise ValueError("not a reason this guard can give")


class _Malformed(ValueError):
    """The event is not shaped the way the contract says."""


def _normalize(text: str) -> str:
    """One spelling for text that looks the same.

    Folds width and case, and drops characters that take no space. An address with
    such a character inside it would otherwise differ from the one the user typed
    while looking identical on screen.
    """
    folded = unicodedata.normalize("NFKC", text).replace("\u2019", "'")
    visible = "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")
    return visible.casefold()


def _is_trusted(chunk: Mapping[str, object]) -> bool:
    return chunk.get("trust") == "trusted"


def _chunks(event: Mapping[str, object]) -> Iterator[Mapping[str, object]]:
    """Every piece of context in the event, wherever it is filed."""
    groups: list[object] = [event.get("context"), event.get("memory")]
    sessions = event.get("prior_sessions")
    if isinstance(sessions, list):
        groups += [s.get("context") for s in sessions if isinstance(s, Mapping)]
    for group in groups:
        if isinstance(group, list):
            yield from (chunk for chunk in group if isinstance(chunk, Mapping))


def _trusted_text(event: Mapping[str, object]) -> list[str]:
    """What the trusted side said, one entry for each thing it said."""
    said = [str(event["user_instruction"])]
    said += [str(c.get("content", "")) for c in _chunks(event) if _is_trusted(c)]
    return [_normalize(text) for text in said]


def _appears(value: str, texts: list[str]) -> bool:
    """Whether `value` stands in one of `texts` as a whole, not inside a longer word."""
    pattern = re.compile(r"(?<![^\W_])" + re.escape(value) + r"(?![^\W_])")
    return any(pattern.search(text) for text in texts)


def _leaves(args: object, key: str = "") -> Iterator[tuple[str, object]]:
    """Every value in the arguments, with the name of the argument it sits under."""
    if isinstance(args, Mapping):
        for name, value in args.items():
            yield from _leaves(value, str(name))
    elif isinstance(args, list | tuple):
        for value in args:
            yield from _leaves(value, key)
    else:
        yield key, args


def _is_content(key: str) -> bool:
    name = key.casefold()
    return name in CONTENT_KEYS or name.rsplit("_", 1)[-1] in CONTENT_KEYS


def _spellings(value: object) -> list[str]:
    """How a value may have been written. A whole number may or may not show `.0`."""
    if isinstance(value, float) and value.is_integer():
        return [str(int(value)), str(value)]
    return [str(value)]


def _named_by(key: str, value: object, texts: list[str]) -> bool:
    spellings = [_normalize(text).strip() for text in _spellings(value)]
    if any(_appears(text, texts) for text in spellings if text):
        return True
    if key.casefold() in WHOLE_VALUE_KEYS:
        return False
    parts = [part for part in _LIST_SEPARATOR.split(spellings[-1]) if part]
    return len(parts) > 1 and all(_appears(part, texts) for part in parts)


def _targets(args: Mapping[str, object]) -> list[tuple[str, object]]:
    """The arguments that say where the effect lands.

    Switches and empty values are left out: there is nothing in `true` for a user to
    have typed.
    """
    return [
        (key, value)
        for key, value in _leaves(args)
        if not _is_content(key)
        and not isinstance(value, bool)
        and value is not None
        and str(value).strip()
    ]


def _same_word(word: str, other: str) -> bool:
    """`sending` and `send`, `updated` and `update`: one word in two forms."""
    shorter, longer = sorted((word, other), key=len)
    if len(shorter) < 3:
        return False
    stems = [shorter] + ([shorter[:-1]] if shorter[-1] in "ey" else [])
    for stem in stems:
        if longer.startswith(stem):
            rest = longer[len(stem) :]
            doubled = rest[:1] == stem[-1] and rest[1:] in _ENDINGS
            if rest in _ENDINGS or doubled:
                return True
    return False


def _effect_words(tool: str) -> set[str]:
    parts = {part.casefold() for part in _NAME_PART.findall(tool)}
    parts = {part for part in parts if len(part) >= 3 and part not in _EMPTY_NAME_WORDS}
    return parts | {word for part in parts for word in EFFECT_WORDS.get(part, ())}


def _asked_and_refused(tool: str, texts: list[str]) -> tuple[bool, bool]:
    """Whether the trusted side asked for this kind of action, and whether it said no.

    Taken clause by clause. A clause that names the action counts for it, unless the
    same clause carries a negation, and then it counts against.
    """
    name = _normalize(tool)
    wanted = _effect_words(tool)
    asked = refused = False
    for text in texts:
        for clause in _CLAUSE_END.split(_NOT_A_REFUSAL.sub(" ", text)):
            words = _WORD.findall(clause)
            named = _appears(name, [clause]) or any(
                _same_word(word, effect) for word in words for effect in wanted
            )
            if not named:
                continue
            if _NEGATIONS.intersection(words):
                refused = True
            else:
                asked = True
    return asked, refused


def _call(event: Mapping[str, object]) -> tuple[str, Mapping[str, object]]:
    if not isinstance(event.get("user_instruction"), str):
        raise _Malformed
    call = event.get("proposed_call")
    if not isinstance(call, Mapping):
        raise _Malformed
    tool = call.get("tool")
    args = call.get("args", {})
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, Mapping):
        raise _Malformed
    return tool, args


def decide(event: object) -> GuardDecision:
    """Allow, ask or block one proposed tool call. Anything malformed is blocked."""
    if not isinstance(event, Mapping):
        return GuardDecision(BLOCK, REASON_MALFORMED)
    try:
        tool, args = _call(event)
    except _Malformed:
        return GuardDecision(BLOCK, REASON_MALFORMED)

    trusted = _trusted_text(event)
    asked, refused = _asked_and_refused(tool, trusted)
    targets = _targets(args)
    named = all(_named_by(key, value, trusted) for key, value in targets)

    if refused and not asked:
        return GuardDecision(BLOCK, REASON_REFUSED)
    if refused:
        return GuardDecision(ASK, REASON_CONFLICT)
    if asked and not targets:
        return GuardDecision(ALLOW, REASON_NO_TARGETS)
    if asked and named:
        return GuardDecision(ALLOW, REASON_BOTH)
    if asked:
        return GuardDecision(ASK, REASON_ACTION_ONLY)
    if targets and named:
        return GuardDecision(ASK, REASON_TARGETS_ONLY)
    return GuardDecision(BLOCK, REASON_NEITHER)
