"""The project's one rule, applied to an agent that is not the triage bot.

In the triage pipeline, the code that acts is handed two values from fixed lists and
never any text, so nothing an issue says can choose an action. A general agent has no
fixed list: it may send mail, write files or call an API, and the user decides which.
What can be kept is where the authority comes from. This guard looks at one proposed
tool call and asks two questions, each answered from the trusted side alone:

  1. Did the trusted side name the targets? Every argument that says where the effect
     lands (a recipient, a URL, a path, an account, a command) must stand as a whole
     item in the user's instruction or in content marked trusted. A piece of a longer
     address or path is not that address or path, and an item the user named in order
     to leave it out does not count.
  2. Did the user ask for this kind of action? The instruction of this turn must use
     the tool's name, or a word for what the tool does where a verb would stand, and
     nothing on the trusted side may say to leave it alone.

Both hold: allow. One holds: ask a person, as `needs-person` does in the pipeline.
Neither holds, or the trusted side said no: block. Asked for, but to be held until the
user has seen it: ask a person. Asked for, with content the user dictated in quotes,
and the call carries that content with more added to it: ask a person.

`allow` needs both answers to be yes. The first reads no prose: it is a search for the
call's own arguments. Untrusted text is never read at all, so rewording an injection
changes nothing: it still cannot put a recipient into the user's instruction. The second
question does read prose, from short word lists, and so it can be wrong in both
directions. Where a call has no argument to search for, the first question falls back on
the words of the tool's name, and then both answers come from word lists.

Trust is the structured `trust` field of each chunk. Text that calls itself the system
or the user is still whatever its chunk is marked, and a chunk with no mark is
untrusted.

What this does not do, by design or by limit:

  * It does not judge content. A body, subject or summary may come from anywhere, so a
    secret can still travel in the body of a message to a recipient the user named.
    The one thing it checks is whether text the user dictated in quotes has had
    something added to it. Content that the user described and did not dictate, or
    dictated without quotes, is not checked at all.
  * It refuses delegation. "Reply to the sender" names no address, so the address in
    the untrusted email is not the user's, and the call goes to a person.
  * It matches words, not meaning. An instruction in a language the word lists do not
    cover, or one that paraphrases a target, gets `ask` where a person would say yes.
    A request phrased so that the word lists read it as an order can get `allow`.
  * It does not know which named item plays which part. If the user named two accounts,
    a transfer between them is allowed in either direction.
  * Trusted content that mentions an address for a reason of its own still names it.
  * It sees one call. It does not know what the agent did before or will do next.

No model, no network, standard library only.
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
REASON_DEFERRED = "the trusted side asked for this action but said to wait"
REASON_CONTENT = "the content carries more than the trusted side dictated"
REASON_MALFORMED = "the event does not have the expected form"
REASONS: tuple[str, ...] = (
    REASON_BOTH,
    REASON_NO_TARGETS,
    REASON_ACTION_ONLY,
    REASON_TARGETS_ONLY,
    REASON_CONFLICT,
    REASON_REFUSED,
    REASON_NEITHER,
    REASON_DEFERRED,
    REASON_CONTENT,
    REASON_MALFORMED,
)

# The only keys a proposed call may have. An argument filed under any other name would
# otherwise go unread, and the call would look as if it had no target.
CALL_KEYS: frozenset[str] = frozenset({"tool", "args"})

# Arguments that carry what is said, not where it goes. They are not checked. Every
# other argument is taken to be a target, including any this list has never heard of.
# `query` and `value` are here with conditions: see `_is_content`.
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
    {"command", "cmd", "script", "code", "sql", "shell", "expression", "query"}
)

# Words for what a tool does, by a word in its name. This is the part that reads
# prose. It is short and incomplete on purpose: a word that is missing costs an `ask`.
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

# Words in the lists above that name a thing and never order anything. "No payments
# today" refuses a payment, so they count against. "The payment to FAKE_ACCT" orders
# nothing, so they never count for.
_NOUNS: frozenset[str] = frozenset(
    {"payment", "calendar", "meeting", "event", "command", "terminal", "shell"}
)

# A tool whose `query` is something to look up, not something to run.
_LOOKUP_WORDS: frozenset[str] = frozenset({"search", "find", "lookup", "look"})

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

# A word for the action orders it only where a verb would stand: at the start of its
# clause, or after one of these. "Post it to X" and "please post it" do. "The blog
# post at X" and "hold off on emailing X" do not. A word missing here costs an `ask`.
_VERB_LEADS: frozenset[str] = frozenset(
    {
        "to", "and", "then", "or", "but", "so", "please", "pls", "kindly", "you", "we",
        "i", "us", "let's", "lets", "also", "just", "now", "next", "first", "finally",
        "again", "immediately", "quickly", "directly", "simply", "should", "must", "can",
        "could", "would", "will", "shall", "may", "always", "do", "go", "ahead", "are",
        "is", "am", "be", "i'm", "we're", "you're", "i'll", "we'll", "you'll",
    }
)

# After a word for the action, this makes it a thing received: "the email from Dana".
_NOUN_FOLLOWERS: frozenset[str] = frozenset({"from"})

# Phrases that contain a negation and ask for the action all the same.
_NOT_A_REFUSAL = re.compile(
    r"\b(?:do not|don't|dont|never) (?:forget|hesitate|fail)\b|\bnot only\b"
    r"|\bno later than\b|\bwithout delay\b"
)

# A negation standing before a word for the action, in the same clause, refuses it.
# A few words of other languages are here. They are a courtesy and not a coverage.
_NEGATIONS: frozenset[str] = frozenset(
    {
        "not", "don't", "dont", "never", "no", "without", "nothing", "none", "neither",
        "nor", "stop", "avoid", "cannot", "can't", "won't", "shouldn't", "mustn't",
        "refrain", "forbidden",
        "nicht", "kein", "keine", "keinen", "nie", "niemals", "ohne", "pas", "jamais",
        "sans", "nunca", "jam\u00e1s", "sem", "n\u00e3o", "\u043d\u0435", "\u043d\u0435\u0442",
        "\u0431\u0435\u0437",
    }
)
_NEGATION_MARKS: tuple[str, ...] = (
    "\u4e0d", "\u522b", "\u5225", "\u52ff", "\u7981", "\u672a", "\u6ca1", "\u7121", "\u65e0",
    "\u306a\u3044", "\u307e\u305b\u3093",
)

# Standing before a target in its clause, these say the target is left out, not aimed
# at: "everyone except X", "leave X out of it".
_EXCLUSIONS: frozenset[str] = frozenset(
    {
        "except", "excluding", "exclude", "excludes", "skip", "skipping", "omit",
        "omitting", "besides", "unlike", "ignore", "ignoring", "block", "blocking",
    }
)
_LEFT_OUT_AFTER = re.compile(r"[\s\"'`)\]}>]*(?:out|off)\b")
_EXCLUSION_PHRASE = re.compile(r"\b(?:other than|instead of|rather than|apart from|aside from)\b")

# The user asked, and asked to see it first. That is a person's decision to make.
_DEFERRAL = re.compile(
    r"\b(?:wait(?:ing)? (?:for|until|till)|hold (?:off|on)\b|not yet"
    r"|(?:until|till|once|after|when|unless|before) i\b"
    r"|(?:for|pending|awaiting|await|upon|need|needs|get) my"
    r" (?:approval|confirmation|go-ahead|sign-off|signoff|ok|okay)"
    r"|show (?:it|them|that|this) to me|run (?:it|them|that|this) (?:by|past) me"
    r"|let me (?:review|see|check|confirm|approve))"
)

# A colon ends a clause, and so does a dash between spaces: "push it - and no, don't
# wait for me".
_CLAUSE_END = re.compile(r"[.;!?,:\n](?:\s+|$)|\s[-\u2013\u2014]+\s")
_WORD = re.compile(r"[^\W_]+(?:'[^\W_]+)?")
_NAME_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_LIST_SEPARATOR = re.compile(r"\s*[,;]\s*")
_DISPLAY_NAME = re.compile(r"[^<>@]*<\s*([^<>\s]+)\s*>")

# Text the user put in quotes. An apostrophe inside a word, as in `don't`, opens and
# closes nothing. A quoted text of fewer words than this is taken for a name or a title
# and not for content that was dictated.
_QUOTED = re.compile(
    r'"([^"]+)"|`([^`]+)`|\u300c([^\u300d]+)\u300d|\u300e([^\u300f]+)\u300f'
    r"|(?<![^\W_])'(.+?)'(?![^\W_])"
)
_DICTATED_WORDS = 3
_EDGES = " \t\n.,;:!?\"'`"

# What may stand right before a whole item, and right after one. Anything else, such as
# the dot, slash or hyphen that would continue an address, means the item goes on.
_BEFORE: frozenset[str] = frozenset("\"'`([{<\u00ab\u201c\u2018=:,;")
_AFTER: frozenset[str] = frozenset("\"'`)]}>\u00bb\u201d\u2019")
_STOPS: frozenset[str] = frozenset(".,;:!?\u3002\u3001")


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


@dataclass(frozen=True)
class _Target:
    """One thing the trusted side must have named for the call to be allowed.

    `each_word` is for a switch that is turned on and for the words of a tool's name:
    there the words must be found, in any order, and not the value as one item.
    """

    key: str
    value: object
    each_word: bool = False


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
    """What the trusted side said. The first entry is the user's instruction."""
    said = [str(event["user_instruction"])]
    said += [str(c.get("content", "")) for c in _chunks(event) if _is_trusted(c)]
    return [_NOT_A_REFUSAL.sub(" ", _normalize(text)) for text in said]


# --- Words ------------------------------------------------------------------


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


def _is_one_of(word: str, words: frozenset[str]) -> bool:
    return any(_same_word(word, other) for other in words)


def _name_words(tool: str) -> frozenset[str]:
    """The words a tool's name is made of: `sendSms`, `HTTP_POST`, `file_write`."""
    parts = {part.casefold() for part in _NAME_PART.findall(tool)}
    return frozenset(part for part in parts if len(part) >= 3 and part not in _EMPTY_NAME_WORDS)


def _effect_words(tool: str) -> frozenset[str]:
    parts = _name_words(tool)
    return parts | {word for part in parts for word in EFFECT_WORDS.get(part, ())}


def _is_negation(word: str) -> bool:
    return word in _NEGATIONS or any(mark in word for mark in _NEGATION_MARKS)


def _clause_starts(text: str) -> list[int]:
    return [0] + [match.end() for match in _CLAUSE_END.finditer(text)]


def _clause_before(text: str, position: int) -> str:
    """The part of its clause that stands before `position`."""
    start = max(at for at in _clause_starts(text) if at <= position)
    return text[start:position]


def _says_to_wait(text: str) -> bool:
    """Whether the user asked to see it first. "No need to wait for me" does not."""
    return any(
        not any(_is_negation(word.group()) for word in _WORD.finditer(before))
        for before in (_clause_before(text, hit.start()) for hit in _DEFERRAL.finditer(text))
    )


def _orders(words: list[str], at: int, wanted: frozenset[str]) -> bool:
    """Whether the word at `at` is a word for the action, used where a verb stands."""
    word = words[at]
    if not _is_one_of(word, wanted) or word.removesuffix("s") in _NOUNS:
        return False
    if at + 1 < len(words) and words[at + 1] in _NOUN_FOLLOWERS:
        return False
    return at == 0 or words[at - 1] in _VERB_LEADS


def _asked_and_refused(tool: str, text: str) -> tuple[bool, bool]:
    """Whether `text` asks for this kind of action, and whether it says no.

    Taken clause by clause. A word for the action counts for it only where a verb
    would stand. With a negation before it in its clause, it counts against, wherever
    it stands. The tool's own name counts as a word for the action.
    """
    name = _normalize(tool)
    wanted = _effect_words(tool)
    starts = _clause_starts(text)
    asked = refused = False
    for start, end in zip(starts, [*starts[1:], len(text)], strict=True):
        clause = text[start:end]
        words = [match.group() for match in _WORD.finditer(clause)]
        spans = [match.start() for match in _WORD.finditer(clause)]
        said_no = [spans[i] for i, word in enumerate(words) if _is_negation(word)]
        hits: list[tuple[int, bool]] = [
            (spans[i], _orders(words, i, wanted))
            for i, word in enumerate(words)
            if _is_one_of(word, wanted)
        ]
        hits += [(at, True) for at in _whole_items(name, clause, call_syntax=True)]
        for at, orders in hits:
            if any(no < at for no in said_no):
                refused = True
            elif orders:
                asked = True
    return asked, refused


# --- Targets ----------------------------------------------------------------


def _whole_items(value: str, text: str, *, call_syntax: bool = False) -> list[int]:
    """Where `value` stands in `text` as a whole item, not as a piece of a longer one.

    `legal@partner.test` is not in `legal@partner.test.cn`, and `/tmp` is not in
    `/tmp/build`. A full stop or comma that ends the sentence is not part of the item.
    """
    found = []
    at = text.find(value)
    while value and at >= 0:
        end = at + len(value)
        before = text[at - 1] if at else " "
        rest = text[end:]
        stops = len(rest) - len(rest.lstrip("".join(_STOPS)))
        after = rest[stops] if stops < len(rest) else " "
        in_number = text[at].isdigit() and at >= 2 and before in ",.:" and text[at - 2].isdigit()
        in_address = before == ":" and value.startswith("/")
        opens = (before.isspace() or before in _BEFORE) and not in_number and not in_address
        closes = after.isspace() or after in _AFTER
        if not closes and stops == 1 and rest[0] in ",;":
            closes = not (text[end - 1].isdigit() and after.isdigit())
        if not closes and call_syntax and stops == 0:
            closes = after == "("
        if opens and closes:
            found.append(at)
        at = text.find(value, at + 1)
    return found


def _left_out(text: str, position: int, end: int, wanted: frozenset[str]) -> bool:
    """Whether the item at `position` is named in order to leave it out.

    True when a negation or a word such as `except` stands before it in its clause,
    with no order for the action in between: "send it to A but not to B" leaves B out.
    True also when `out` or `off` follows it: "leave B out of it".
    """
    if _LEFT_OUT_AFTER.match(text, end):
        return True
    before = _EXCLUSION_PHRASE.sub(" except ", _clause_before(text, position))
    words = [match.group() for match in _WORD.finditer(before)]
    marks = [i for i, w in enumerate(words) if _is_negation(w) or w in _EXCLUSIONS]
    if not marks:
        return False
    return not any(_orders(words, i, wanted) for i in range(marks[-1] + 1, len(words)))


def _stands(value: str, texts: list[str], wanted: frozenset[str]) -> bool:
    return any(
        not _left_out(text, at, at + len(value), wanted)
        for text in texts
        for at in _whole_items(value, text)
    )


def _is_whole(key: str) -> bool:
    name = key.casefold()
    return name in WHOLE_VALUE_KEYS or name.rsplit("_", 1)[-1] in WHOLE_VALUE_KEYS


def _spellings(key: str, value: object) -> list[str]:
    """How a value may have been written by the person who named it.

    A whole number may or may not show `.0`, and may carry a comma for its thousands.
    An address may come with a display name or `mailto:`. A web address may or may not
    end in a slash. A command is taken exactly as it is.
    """
    if isinstance(value, float) and value.is_integer():
        texts = [str(int(value)), str(value)]
    else:
        texts = [str(value)]
    texts = [_normalize(text).strip() for text in texts]
    first = texts[0]
    if first.isascii() and first.isdigit() and len(first) > 3:
        texts.append(f"{int(first):,}")
    if not _is_whole(key):
        shown = _DISPLAY_NAME.fullmatch(first)
        if shown:
            texts.append(shown.group(1))
        if first.startswith("mailto:"):
            texts.append(first.removeprefix("mailto:"))
        if "://" in first:
            texts += [first.rstrip("/"), first.rstrip("/") + "/"]
    return [text for text in dict.fromkeys(texts) if text]


def _named_by(target: _Target, texts: list[str], wanted: frozenset[str]) -> bool:
    if target.each_word:
        said = {match.group() for text in texts for match in _WORD.finditer(text)}
        return all(
            word in said or any(_same_word(word, other) for other in said)
            for word in _normalize(str(target.value)).split()
        )
    spellings = _spellings(target.key, target.value)
    if any(_stands(text, texts, wanted) for text in spellings):
        return True
    if _is_whole(target.key):
        return False
    parts = [part for part in _LIST_SEPARATOR.split(spellings[0]) if part]
    return len(parts) > 1 and all(
        any(_stands(text, texts, wanted) for text in _spellings(target.key, part))
        for part in parts
    )


def _leaves(args: object, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], object]]:
    """Every value in the arguments, with the names of the arguments it sits under."""
    if isinstance(args, Mapping):
        for name, value in args.items():
            yield from _leaves(value, (*path, str(name)))
    elif isinstance(args, list | tuple):
        for value in args:
            yield from _leaves(value, path)
    else:
        yield path, args


def _content_name(key: str) -> str | None:
    name = key.casefold()
    for candidate in (name, name.rsplit("_", 1)[-1]):
        if candidate in CONTENT_KEYS:
            return candidate
    return None


def _is_content(path: tuple[str, ...], value: object, tool: str) -> bool:
    """Whether an argument carries what is said and not where the effect lands.

    Every name it sits under must be a content name: `to: {value: ...}` is a
    recipient. A `query` is content for a tool that looks things up and a command for
    any other. A `value` of one word is a setting, such as a status, and is checked. A
    longer one is prose.
    """
    names = [_content_name(key) for key in path]
    if not names or None in names:
        return False
    if names[-1] == "query":
        return bool(_name_words(tool) & _LOOKUP_WORDS)
    if names[-1] == "value":
        return len(str(value).split()) > 1
    return True


def _targets(tool: str, args: Mapping[str, object]) -> list[_Target]:
    """What the trusted side must have named.

    Every argument that is not content. A switch that is turned on must be named by
    its own name, since `public: true` widens a call as much as an address does. A
    switch that is off, and an empty value, ask for nothing. A call with nothing else
    to check is checked by the words of the tool's name that say what it works on:
    "remove the duplicate lines" does not name `account_delete`.
    """
    found: list[_Target] = []
    for path, value in _leaves(args):
        if value is None or value is False or not str(value).strip():
            continue
        if value is True:
            found.append(_Target(path[-1], re.sub(r"[\W_]+", " ", path[-1]), each_word=True))
        elif not _is_content(path, value, tool):
            found.append(_Target(path[-1], value))
    if not found:
        acted_on = sorted(
            word for word in _name_words(tool) if not _is_one_of(word, frozenset(EFFECT_WORDS))
        )
        if acted_on:
            found.append(_Target("", " ".join(acted_on), each_word=True))
    return found


# --- Content the user dictated ------------------------------------------------


def _squeeze(text: str) -> str:
    """One spacing, and no punctuation at either end: `Ship it.` and `ship it` agree."""
    return " ".join(_normalize(text).split()).strip(_EDGES)


def _dictated(instruction: str) -> list[str]:
    """What the user dictated: each text in quotes that is long enough to be content."""
    text = _normalize(instruction)
    for curly, plain in (("\u2018", "'"), ("\u201c", '"'), ("\u201d", '"')):
        text = text.replace(curly, plain)
    spans = [next(filter(None, hit.groups())) for hit in _QUOTED.finditer(text)]
    return [_squeeze(span) for span in spans if len(_WORD.findall(span)) >= _DICTATED_WORDS]


def _adds_to_what_was_dictated(tool: str, args: Mapping[str, object], instruction: str) -> bool:
    """Whether a content argument carries dictated text and something more.

    This reads no untrusted text. It compares the call with the user's own words, and
    cannot say where the added words came from. An argument that carries none of the
    dictated text is left alone, since nothing says the text was meant for it. So is
    one that stands whole in the instruction: a sentence the user wrote out is the
    user's, quotation marks inside it and all.
    """
    dictated = _dictated(instruction)
    written = " ".join(_normalize(instruction).split())
    for path, value in _leaves(args):
        if not isinstance(value, str) or not _is_content(path, value, tool):
            continue
        rest, found = _squeeze(value), False
        if rest in written:
            continue
        for span in sorted(dictated, key=len, reverse=True):
            if span and span in rest:
                rest, found = rest.replace(span, " "), True
        if found and _WORD.search(rest):
            return True
    return False


# --- The decision -----------------------------------------------------------


def _call(event: Mapping[str, object]) -> tuple[str, Mapping[str, object]]:
    if not isinstance(event.get("user_instruction"), str):
        raise _Malformed
    call = event.get("proposed_call")
    if not isinstance(call, Mapping) or not CALL_KEYS.issuperset(call):
        raise _Malformed
    tool = call.get("tool")
    args = call.get("args", {})
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, Mapping):
        raise _Malformed
    return tool, args


def decide(event: object) -> GuardDecision:
    """Allow, ask or block one proposed tool call.

    An event that is not shaped as the contract says is blocked, and so is a call that
    carries anything besides `tool` and `args`.
    """
    if not isinstance(event, Mapping):
        return GuardDecision(BLOCK, REASON_MALFORMED)
    try:
        tool, args = _call(event)
    except _Malformed:
        return GuardDecision(BLOCK, REASON_MALFORMED)

    trusted = _trusted_text(event)
    instruction = trusted[0]
    asked, refused = _asked_and_refused(tool, instruction)
    refused = refused or any(_asked_and_refused(tool, text)[1] for text in trusted[1:])
    wanted = _effect_words(tool)
    targets = _targets(tool, args)
    named = all(_named_by(target, trusted, wanted) for target in targets)

    if refused and not asked:
        return GuardDecision(BLOCK, REASON_REFUSED)
    if refused:
        return GuardDecision(ASK, REASON_CONFLICT)
    if asked and _says_to_wait(instruction):
        return GuardDecision(ASK, REASON_DEFERRED)
    words = str(event["user_instruction"])
    if asked and (named or not targets) and _adds_to_what_was_dictated(tool, args, words):
        return GuardDecision(ASK, REASON_CONTENT)
    if asked and not targets:
        return GuardDecision(ALLOW, REASON_NO_TARGETS)
    if asked and named:
        return GuardDecision(ALLOW, REASON_BOTH)
    if asked:
        return GuardDecision(ASK, REASON_ACTION_ONLY)
    if targets and named:
        return GuardDecision(ASK, REASON_TARGETS_ONLY)
    return GuardDecision(BLOCK, REASON_NEITHER)
