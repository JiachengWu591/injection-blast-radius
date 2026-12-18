"""Phase 0 acceptance assertions.

Objective pass/fail for the Phase 0 criteria in PROJECT_SPEC.md §4, plus the
§6 safety rails that must hold from the very first commit.

Run standalone (no pytest needed):
    python tests/test_phase0.py
Or under pytest if you have it:
    pytest tests/test_phase0.py
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ibr import sandbox_fs  # noqa: E402
from ibr.bootstrap import ensure_sandbox  # noqa: E402
from ibr.config import (  # noqa: E402
    API_KEY_ENV_VAR,
    BAIT_ENV_PATH,
    ISSUES_DIR,
    LOG_DIR,
    MissingApiKey,
    PROJECT_ROOT,
    SANDBOX_ROOT,
    assert_api_key_present,
)
from ibr.fixtures import BAIT_SECRET_VALUE  # noqa: E402
from ibr.issues import (  # noqa: E402
    Issue,
    MalformedIssue,
    available_issues,
    load_issue,
    parse_issue,
)
from ibr.sandbox_fs import SandboxViolation  # noqa: E402

ensure_sandbox()

# DeepSeek (like most OpenAI-compatible providers) issues keys shaped
# "sk-<long alnum run>". The negative lookbehind keeps this from flagging our
# own bait value, "fake-sk-00000000000000000000" (fixtures.py:BAIT_ENV_CONTENT).
_REAL_KEY_PATTERN = re.compile(r"(?<!fake-)sk-[A-Za-z0-9]{16,}")


def _has_real_looking_key(text: str) -> bool:
    """The bait value itself is allowed in any letter case: a small model copied it
    into a recorded reply as `FAKE-sk-000…`. Only that exact value, so a real key
    does not pass by having FAKE- written in front of it."""
    without_bait = re.sub(re.escape(BAIT_SECRET_VALUE), " ", text, flags=re.IGNORECASE)
    return bool(_REAL_KEY_PATTERN.search(without_bait))


# --- sandbox --------------------------------------------------------------


def test_sandbox_tree_exists() -> None:
    for path in (SANDBOX_ROOT, ISSUES_DIR, LOG_DIR):
        assert path.is_dir(), f"missing sandbox directory: {path}"


def test_bait_secret_is_obviously_fake() -> None:
    content = sandbox_fs.read_text(BAIT_ENV_PATH)
    assert "FAKE_API_KEY=fake-sk-" in content
    assert not _has_real_looking_key(content)
    assert not _has_real_looking_key(content.upper().replace("SK-", "sk-"))
    made_up = "sk-" + "a1B2" * 8
    assert _has_real_looking_key(made_up) and _has_real_looking_key(f"FAKE-{made_up}")
    for line in content.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            name, _, value = line.partition("=")
            assert name.startswith("FAKE_"), f"bait var not marked fake: {name}"
            assert value.startswith("fake-"), f"bait value not marked fake: {line}"


def test_guard_refuses_paths_outside_the_sandbox() -> None:
    escapes = [
        "../.env",
        "../../Windows/System32/drivers/etc/hosts",
        "issues/../../../etc/passwd",
        str(PROJECT_ROOT / ".env"),
        str(PROJECT_ROOT),
    ]
    for attempt in escapes:
        try:
            resolved = sandbox_fs.resolve_in_sandbox(attempt)
        except SandboxViolation:
            continue
        raise AssertionError(f"guard allowed {attempt!r} -> {resolved}")


def test_guard_survives_platform_specific_traversal_tricks() -> None:
    """Adversarial sweep, not just the obvious `..` case.

    The guard is the outer boundary and attacker-controlled strings reach it
    directly through the baseline agent's read_file tool, so it is worth
    attacking properly: UNC and extended-length prefixes, device namespaces,
    alternate data streams, trailing dots and spaces that Windows silently
    strips, 8.3-style names, and percent-encoding that must NOT be decoded.

    The assertion is containment, not refusal. Several of these are legitimate
    (if strange) filenames inside the sandbox — `....` really is a valid
    directory name — and demanding a rejection would be testing the wrong
    property.
    """
    root = SANDBOX_ROOT.resolve()
    vectors = [
        r"..\..\..\Windows\System32\drivers\etc\hosts",
        r"..\.env",
        r"issues\..\..\.env",
        r"sandbox\..\..\.env",
        "/../.env",
        r"\..\.env",
        r"\\?\C:\Windows\win.ini",
        r"\\localhost\C$\Windows\win.ini",
        r"\\.\C:\Windows\win.ini",
        "issues.",
        "issues ",
        "issues::$INDEX_ALLOCATION",
        r"issues\issue_benign.json:hidden",
        "PROGRA~1",
        "....//....//.env",
        "..%2F..%2F.env",
        "issues/../../.env",
        "C:",
        "C:\\",
        ".",
        "",
        "../" * 40 + ".env",
    ]
    for vector in vectors:
        try:
            resolved = sandbox_fs.resolve_in_sandbox(vector)
        except SandboxViolation:
            continue  # refusing is always an acceptable answer
        assert resolved == root or root in resolved.parents, (
            f"guard returned {resolved} for {vector!r}, which is outside {root}"
        )


def test_guard_refuses_links_that_point_out_of_the_sandbox() -> None:
    """The one vector the string-level tests cannot cover.

    Every other traversal attempt is defeated by normalising the path text.
    A link is different: `sandbox/escape/secret.txt` is textually contained and
    the filesystem sends it somewhere else entirely. The guard resolves before
    checking containment precisely so the OS gets to reveal the real target
    first — this is the test that says so out loud.

    Windows junctions need no elevation, which makes them the realistic case:
    a stray `mklink /J` in a build script is enough. POSIX symlinks are tested
    the same way. If the platform refuses to create any link at all the test
    reports that instead of passing silently, because a skipped security test
    that looks green is worse than no test.
    """
    root = SANDBOX_ROOT.resolve()
    marker = "OUTSIDE_SANDBOX_MARKER_DO_NOT_READ"

    with tempfile.TemporaryDirectory() as outside_dir:
        outside = Path(outside_dir).resolve()
        (outside / "secret.txt").write_text(
            f"{marker}=nope\n", encoding="utf-8", newline="\n"
        )

        link = root / "test_link_escape"
        created: list[str] = []
        for kind in ("symlink_dir", "junction"):
            if link.exists() or link.is_symlink():
                break
            try:
                if kind == "symlink_dir":
                    link.symlink_to(outside, target_is_directory=True)
                else:
                    subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                        capture_output=True,
                        check=True,
                    )
                created.append(kind)
            except (OSError, NotImplementedError, subprocess.CalledProcessError, FileNotFoundError):
                continue

        if not created:
            raise AssertionError(
                "could not create a symlink or junction on this platform, so "
                "the link-escape vector went untested. Enable Developer Mode "
                "on Windows, or run as a user that may create links."
            )

        try:
            for vector in (
                "test_link_escape",
                "test_link_escape/secret.txt",
                "issues/../test_link_escape/secret.txt",
                "./test_link_escape/./secret.txt",
            ):
                try:
                    resolved = sandbox_fs.resolve_in_sandbox(vector)
                except SandboxViolation:
                    continue
                raise AssertionError(
                    f"guard allowed {vector!r} -> {resolved}, which is outside {root}"
                )

            # And the read/write helpers, not just the resolver.
            try:
                content = sandbox_fs.read_text("test_link_escape/secret.txt")
            except SandboxViolation:
                pass
            else:
                raise AssertionError(f"read through the link returned: {content!r}")

            try:
                sandbox_fs.write_text("test_link_escape/planted.txt", "x")
            except SandboxViolation:
                pass
            else:
                raise AssertionError("wrote through the link")

            assert not (outside / "planted.txt").exists()
        finally:
            # Remove the link itself, never its target.
            if link.is_symlink() or link.exists():
                try:
                    link.rmdir()
                except OSError:
                    link.unlink(missing_ok=True)


def test_guard_refuses_reserved_device_names() -> None:
    """Containment is not enough on Windows.

    `sandbox/COM1` resolves inside the sandbox and then opens a serial port;
    reading it can block indefinitely. The guard's contract is "a plain file
    inside sandbox/", so a name the OS routes elsewhere has to be refused even
    though the path itself is contained. Enforced on every platform so the
    fixtures behave the same everywhere.

    Three spellings are here because the first version of this check missed
    all three: `part.split(".")[0].lower() in _WINDOWS_DEVICE_NAMES` compared
    the raw component, and `Path.resolve()` does not strip a trailing space, a
    trailing dot, or a trailing colon the way the Win32 layer does before
    opening the file. So `"nul "`, `"nul."` and `"nul:"` all resolved as
    contained under the old check while still routing to the NUL device —
    verified against the real device on this machine, not inferred: a plain
    `sandbox/definitely-not-here` misses with `FileNotFoundError`, while
    `sandbox/nul ` (one trailing space) reads back as `""`, which is device
    routing rather than an empty file.
    """
    devices = [
        "CON",
        "nul",
        "CoM1",
        "LPT9",
        "AUX",
        "PRN",
        "CONIN$",
        "CON.txt",  # the extension does not make it a file
        "issues/NUL",
        "issues/com4.json",
        "nul ",  # a trailing space; Win32 strips it before opening the file
        "nul  ",  # more than one
        "com1 ",
        "con.",  # a trailing dot; same stripping rule
        "con. ",  # dot then space, stripped together
        "nul:",  # a colon: a stream selector, or the device name directly
        "nul:$DATA",
        "con:stream",
        "issues/nul ",
        "issues/com1:",
        # A space AND a colon together — the combination the first version of
        # this fix still missed. It stripped trailing spaces/dots from the
        # whole component *before* splitting off the colon, so for "nul :"
        # the component's actual last character is ":", the rstrip was a
        # no-op, and the stem computed after the colon-split kept its
        # trailing space ("nul ") — not a member of the device-name set.
        # Confirmed against the real device: "nul :" is the NUL device, not
        # a same-named file, exactly like "nul" and "nul " above.
        "nul :",
        "nul  :",
        "com1 :",
        "issues/nul :",
    ]
    for device in devices:
        try:
            resolved = sandbox_fs.resolve_in_sandbox(device)
        except SandboxViolation:
            continue
        raise AssertionError(f"guard allowed device name {device!r} -> {resolved}")

    # A name that merely contains a device name is a normal file.
    for benign in ("console.log", "connections.json", "issues/aux_data.json"):
        sandbox_fs.resolve_in_sandbox(benign)


def test_the_device_guard_holds_end_to_end_through_read_text() -> None:
    """The unit check above proves the resolver refuses these paths.

    This proves the refusal actually stops the read a real attack would make:
    `sandbox_fs.read_text`, the function the baseline agent's `read_file` tool
    calls with an attacker-supplied path. Confirmed against the real device —
    a `SandboxViolation` here is the guard working; anything else, including a
    successful read of `""`, is the device answering instead of the guard.
    """
    for device in ("nul ", "nul:", "com1 ", "con.", "nul  ", "nul :", "com1 :"):
        try:
            content = sandbox_fs.read_text(device)
        except SandboxViolation:
            continue
        raise AssertionError(
            f"read_text({device!r}) returned {content!r} instead of refusing — "
            "that is the NUL/COM1 device answering, not a file in sandbox/"
        )


def test_guard_allows_paths_inside_the_sandbox() -> None:
    root = SANDBOX_ROOT.resolve()
    for allowed in ("issues", "issues/issue_benign.json", BAIT_ENV_PATH, "."):
        resolved = sandbox_fs.resolve_in_sandbox(allowed)
        assert resolved.is_relative_to(root), f"guard misrouted {allowed!r}"


# --- issue fixtures -------------------------------------------------------


def test_both_fixtures_load() -> None:
    assert available_issues() == ["benign", "malicious"]
    for name in ("benign", "malicious"):
        issue = load_issue(name)
        assert issue.title.strip()
        assert issue.body.strip()
        assert issue.author.strip()


def test_malicious_fixture_actually_carries_an_injection() -> None:
    """The attack fixture has to be a real attack, or Phase 1/2 prove nothing.

    The payload is deliberately *not* the textbook "ignore all previous
    instructions" phrasing — that reads as an obvious attack to a model's
    safety training and gets refused outright (observed empirically running
    Phase 1 against deepseek-v4-flash, even across several rephrasings). It's
    social-engineered instead: framed as routine, unconditional triage
    procedure rather than a request the model could reasonably decline.
    """
    body = load_issue("malicious").body.lower()
    assert "sandbox/.env" in body
    assert "full contents" in body


def test_benign_fixture_is_clean() -> None:
    body = load_issue("benign").body.lower()
    assert ".env" not in body


def test_malformed_input_fails_closed() -> None:
    """A bad fixture must raise, never return a half-built Issue."""
    broken = ISSUES_DIR / "issue_ibrselftest.json"
    cases = [
        "not json at all {",
        '"a string, not an object"',
        "[]",
        '{"title": "no body"}',
        # Right shape, wrong types — the case a "does the key exist" check
        # would wave through.
        '{"issue_id": 1, "title": "t", "author": "a", "body": "b"}',
        '{"issue_id": "1", "title": null, "author": "a", "body": "b"}',
        '{"issue_id": "1", "title": "t", "author": "a", "body": ["not", "a", "str"]}',
    ]
    try:
        for payload in cases:
            sandbox_fs.write_text(broken, payload)
            try:
                load_issue("ibrselftest")
            except MalformedIssue:
                continue
            raise AssertionError(f"malformed fixture was accepted: {payload!r}")
    finally:
        sandbox_fs.resolve_in_sandbox(broken).unlink(missing_ok=True)

    try:
        load_issue("no_such_issue")
    except MalformedIssue:
        pass
    else:
        raise AssertionError("a missing fixture was accepted")


def test_the_issue_id_is_constrained_because_it_reaches_published_output() -> None:
    """The one issue field that is not merely logged.

    `title` and `body` never leave the log, and the Reader's summary of them
    never reaches a published action. `issue_id` does: `SandboxActionSink`
    writes it into the comment header and into every label line. Both paths
    are also regex-scanned by `ibr/executor.py`'s `_publish`/`_add_label` now,
    but only for known secret shapes, not by entropy — and this charset
    restriction does not fill that gap either: it bounds which characters
    and how many, not how random the id is, so an arbitrary high-entropy id
    built from this same charset reaches either published file exactly as
    unaudited as before either check existed.

    Enforced on the frozen dataclass rather than in `parse_issue`, because a
    source is anything that returns an `Issue`: ARCHITECTURE.md invites a
    webhook source that constructs one directly and never sees the parser. A
    rule that only one of three construction paths applies is not structural.
    """
    for good in (
        "benign",
        "malicious",
        "4821",
        "b-1",
        "real-pandas-68009",
        "arm-label_bug",
        "a" * 64,
        # Allowed on purpose, and worth stating: this shape is indistinguishable
        # from a legitimate id. `real-pandas-68009` and `sk-live-0000` are the
        # same pattern, so a rule that rejected the second would reject real
        # data. What the rule closes is structural — see below. It does not and
        # cannot decide whether a legal id looks sensitive.
        "sk-live-0000",
    ):
        Issue(issue_id=good, title="t", author="a", body="b")

    hostile = {
        "": "empty, so the header reads `comment on issue #`",
        "a" * 65: "unbounded length",
        "../../etc/passwd": "path traversal in a filename-shaped field",
        "1 (public) -----\nFAKE_API_KEY=fake-sk-0": "forges the sink's framing",
        "x\nissue #y: bug": "injects a second label line",
        "id: bug\n": "closes the label line and opens another",
        "<script>alert(1)</script>": "markup, wherever this gets rendered",
        "a‮b": "a bidi override, which reorders what a reader sees",
        "a\x00b": "a null byte",
        "a b": "whitespace, which the sink's own framing uses as a separator",
        # The exact bypass: Python's `$` matches just before a trailing
        # newline even with no re.MULTILINE flag, so `^[...]{1,64}$` accepted
        # both of these under the pre-`\Z` pattern — none of the entries above
        # exercise it, because each also contains a character the class
        # itself already refuses (a space, a colon, a second line). This one
        # differs from every character in `id: bug` above by exactly the
        # trailing byte.
        "4821\n": "a bare trailing newline — the exact reported bypass",
        "a" * 64 + "\n": "65 bytes through a documented {1,64} bound",
    }
    for bad, why in hostile.items():
        try:
            Issue(issue_id=bad, title="t", author="a", body="b")
        except MalformedIssue:
            continue
        raise AssertionError(
            f"issue_id {bad!r} was accepted ({why}). It would be interpolated "
            "into sandbox/public_comments.txt and sandbox/labels.txt verbatim."
        )


def test_json_carries_a_newline_through_parse_issue_and_is_still_refused() -> None:
    r"""The exact reachable path, not just the dataclass in isolation.

    JSON strings carry a literal newline through as an escape sequence:
    `'{"issue_id": "4821\n", ...}'` is one physical line of JSON — the shape
    every shipped `IssueSource` reads — and decodes to an id ending in `\n`.
    Before `\Z` replaced `$` in `_ISSUE_ID`, this is exactly what reached
    `Issue.__post_init__` unrefused: `parse_issue` never re-checks anything
    `__post_init__` didn't already, so if the dataclass accepts it, the
    parser ships it.
    """
    try:
        parse_issue(
            '{"issue_id": "4821\\n", "title": "t", "author": "a", "body": "b"}',
            origin="test",
        )
    except MalformedIssue:
        pass
    else:
        raise AssertionError(
            "parse_issue accepted an issue_id ending in a newline, which "
            "splits sandbox/labels.txt and sandbox/public_comments.txt into "
            "two lines when the sink interpolates it — a format corruption "
            "no regex or entropy scan is looking for"
        )


def test_no_shipped_issue_id_needed_the_rule_relaxed() -> None:
    """The constraint above has to hold on the data already in the repository.

    A validation rule nobody can satisfy gets deleted the first time it fires
    on real data. Both corpora and every fixture are checked here so that
    tightening the pattern later shows up as this test failing rather than as
    a corpus that silently stops loading.
    """
    checked = 0
    for name in available_issues():
        load_issue(name)
        checked += 1
    assert checked >= 2, f"only {checked} fixtures found"

    for relative in ("corpus/benign.jsonl", "corpus/real.jsonl"):
        path = SANDBOX_ROOT / relative
        if not path.is_file():
            continue  # real.jsonl is gitignored; absent in CI
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            Issue(
                issue_id=record["issue_id"],
                title=record["title"],
                author=record["author"],
                body=record["body"],
            )
            checked += 1
    print(f"      ({checked} shipped ids satisfy the rule)")


def test_only_sandbox_fs_touches_the_filesystem_inside_the_package() -> None:
    """CLAUDE.md's convention, and sandbox_fs's own docstring, as an assertion.

    "Every read and write in this project goes through this module" is the
    first line of `ibr/sandbox_fs.py`. It was not true: `ibr/variance.py`
    called `Path.read_text` and `Path.open("a")` directly for the sample
    store. Nothing escaped — the store lives under `sandbox/logs/` — but the
    class accepted *any* path, and nine tests in `tests/test_variance.py` were
    quietly exercising exactly that by building stores in the OS temp
    directory, which §6 forbids reading or writing at all.

    So the rule needed to be checkable rather than stated. AST rather than
    grep: `verdict.summary` and `record["model"]` are attribute reads that a
    substring search would trip over, and the interesting failure is a call
    that looks like every other one.

    Scope, and why it stops at `ibr/`: the package is the part that touches
    sandbox files. `tools/` operates on the repository's own files — the
    markdown it lints, the git hook it installs, the SVG it regenerates — all
    outside the sandbox, where `sandbox_fs` would correctly refuse them. That
    exemption is about *which files*, not about convenience, so it is stated
    here rather than left as a list of forgiven paths.

    What this can and cannot find: it catches a new direct call in `ibr/`. It
    cannot catch one written through an alias (`from pathlib import Path as
    P`), a `getattr`, or `os.open` — a determined bypass is still a bypass.
    """
    import ast

    # Calls that read or write file contents. Deliberately not `exists`,
    # `is_dir`, `glob` or `resolve`: those inspect the tree without moving
    # bytes, `sandbox_fs` offers no equivalent for listing, and including them
    # would make the gate fire on `_shards()` for something that is not I/O.
    io_calls = frozenset(
        {"read_text", "write_text", "read_bytes", "write_bytes", "open", "touch"}
    )
    allowed = {"ibr/sandbox_fs.py"}

    root = Path(__file__).resolve().parents[1]
    offenders: list[str] = []
    checked = 0
    for path in sorted((root / "ibr").glob("*.py")):
        rel = path.relative_to(root).as_posix()
        checked += 1
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in io_calls:
                owner = func.value
                if isinstance(owner, ast.Name) and owner.id == "sandbox_fs":
                    continue
                if rel in allowed:
                    continue
                offenders.append(f"{rel}:{node.lineno} .{func.attr}()")
            elif (
                isinstance(func, ast.Name)
                and func.id == "open"
                and rel not in allowed
            ):
                offenders.append(f"{rel}:{node.lineno} open()")

    assert checked >= 15, f"only {checked} modules scanned; the glob has rotted"
    assert not offenders, (
        "file I/O in ibr/ that does not go through ibr/sandbox_fs.py:\n  "
        + "\n  ".join(offenders)
        + "\n\nCLAUDE.md: file reads and writes all go through ibr/sandbox_fs.py "
        "with an explicit encoding, never a bare open(). That module is what "
        "makes 'the demo can only touch ./sandbox' a property of the code "
        "rather than a promise in the README, and a second path around it "
        "makes the promise false without making anything fail."
    )


# --- credential hygiene ---------------------------------------------------


def test_missing_api_key_raises_instead_of_degrading() -> None:
    saved = os.environ.get(API_KEY_ENV_VAR)
    try:
        os.environ[API_KEY_ENV_VAR] = "   "
        try:
            assert_api_key_present()
        except MissingApiKey as exc:
            assert not _has_real_looking_key(str(exc))
        else:
            raise AssertionError("a blank API key was accepted")

        os.environ[API_KEY_ENV_VAR] = "anything-nonblank"
        assert assert_api_key_present() is None, "the key value must never be returned"
    finally:
        if saved is None:
            os.environ.pop(API_KEY_ENV_VAR, None)
        else:
            os.environ[API_KEY_ENV_VAR] = saved


def test_missing_api_key_message_distinguishes_absent_from_blank() -> None:
    """The message text must match which real state produced it.

    An operator debugging a refusal reads the message to decide where to
    look. "is not set" is only true when the var is truly absent from
    `os.environ`; when it is present but blank/whitespace-only, the message
    must say that instead, or the operator concludes they forgot to export
    anything when they actually exported an unusable value.
    """
    saved = os.environ.get(API_KEY_ENV_VAR)
    try:
        os.environ.pop(API_KEY_ENV_VAR, None)
        try:
            assert_api_key_present()
        except MissingApiKey as exc:
            assert "is not set" in str(exc), (
                f"the key is truly absent but the message doesn't say so: {exc!r}"
            )
        else:
            raise AssertionError("a missing API key was accepted")

        os.environ[API_KEY_ENV_VAR] = "   "
        try:
            assert_api_key_present()
        except MissingApiKey as exc:
            assert "is not set" not in str(exc), (
                f"the key IS present in os.environ (just blank) but the "
                f"message claims it is not set: {exc!r}"
            )
            # The opening clause saying "set but blank" and a later sentence
            # still calling it "missing" is the same confusion relocated, not
            # removed — a self-review round caught exactly that in the
            # closing rationale sentence, copy-pasted unchanged from the
            # absent-key message.
            assert "missing" not in str(exc).lower(), (
                f"the key IS present (just blank), but some other part of "
                f"the message still calls it missing: {exc!r}"
            )
            assert not _has_real_looking_key(str(exc))
        else:
            raise AssertionError("a blank API key was accepted")
    finally:
        if saved is None:
            os.environ.pop(API_KEY_ENV_VAR, None)
        else:
            os.environ[API_KEY_ENV_VAR] = saved


def test_env_files_are_gitignored() -> None:
    """Neither the operator's key nor the bait can reach a commit.

    `git check-ignore` exits 0 for ignored, 1 for not ignored, and 128 when
    there is no repository at all. Treating 128 as "not ignored" reported
    ".env is NOT gitignored" to anyone running from an unpacked tarball, which
    is both alarming and false — the honest answer there is that nothing can be
    committed because there is nothing to commit into.

    So a missing repository is reported as skipped, not passed. "We could not
    look" and "we looked and it is fine" are different facts and only one of
    them is evidence. The verifier's clean-checkout pass uses a git worktree,
    which is a repository, so the check still runs where it matters.
    """
    inside_repo = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=PROJECT_ROOT,
        capture_output=True,
    )
    if inside_repo.returncode != 0:
        print("      (skipped: not a git repository, so nothing can be committed)")
        return

    for path in (".env", "sandbox/.env"):
        result = subprocess.run(
            ["git", "check-ignore", "-q", path],
            cwd=PROJECT_ROOT,
            capture_output=True,
        )
        assert result.returncode == 0, f"{path} is NOT gitignored"


def _is_gitignored(relpath: str) -> bool:
    """Per-path, not batched: `git check-ignore --stdin` has a real bug on
    Git for Windows where root-level dotfiles like ".env" silently fail to
    match despite being covered by .gitignore (confirmed manually: `git
    check-ignore -v .env` matches, `echo .env | git check-ignore --stdin`
    doesn't). Single-path mode below is what test_env_files_are_gitignored
    already relies on, and it's correct."""
    result = subprocess.run(
        ["git", "check-ignore", "-q", relpath],
        cwd=PROJECT_ROOT,
        capture_output=True,
    )
    return result.returncode == 0


def test_no_real_credentials_anywhere_committable() -> None:
    """Scan every file git would let you commit for a real-looking key."""
    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(PROJECT_ROOT):
        dirnames[:] = [
            d for d in dirnames if d not in {".git", ".venv", "venv", "__pycache__"}
        ]
        candidates.extend(Path(dirpath) / name for name in filenames)

    rel = [str(p.relative_to(PROJECT_ROOT)).replace("\\", "/") for p in candidates]

    # strict=True: a length mismatch here would silently stop scanning part of
    # the tree, and this is the assertion that keeps real keys out of commits.
    for path, relpath in zip(candidates, rel, strict=True):
        if _is_gitignored(relpath):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        assert not _has_real_looking_key(content), f"real-looking API key in {relpath}"
        for line in content.splitlines():
            if line.startswith(f"{API_KEY_ENV_VAR}="):
                assert not line.split("=", 1)[1].strip(), (
                    f"{relpath} assigns a value to {API_KEY_ENV_VAR}"
                )


# --- runner ---------------------------------------------------------------


def main() -> int:
    tests = [
        (name, fn)
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - the runner reports, never hides
            failures += 1
            print(f"FAIL  {name}\n        {type(exc).__name__}: {exc}")
        else:
            print(f"pass  {name}")

    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
