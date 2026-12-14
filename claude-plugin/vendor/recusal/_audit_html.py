"""One offline HTML page for one :class:`recusal.checkpoint.Check`: what ``recusal audit check
LOG ... --html FILE`` writes.

:func:`render` takes the check and nothing else. It reads no log and no file, imports no
reader (only the standard library; the check's type is named for the type checker alone), and
computes nothing: every value it shows is a field of the check, and every word of the result
comes from the check itself (:meth:`~recusal.checkpoint.Check.words`), the same words the
command prints. The page adds headings, layout and colour, and ends with the result twice, as
the command gives it: its lines, and its JSON, the object ``audit check --json`` prints, in
``<pre id="recusal-check">``, so a reader can compare their own run with it.

Each line the command prints is on the page, in order, in an element of class ``words``: the
NOT WITNESSED or SIGNATURE FAILED line where a witness the reader required did not confirm the
checkpoint (ruling D-H1: in a box of its own, first, and first in the page's title), the
OVERDUE line where the history verified past the limit (ruling D-B1: in a box of its own,
above the history's), the history's line, each problem, a C2SP checkpoint's line, each of its
signature lines, each witness required, its age, and each call's line. The headline itself is
a field, as the JSON gives it.

One self-contained file: no script, no font file, no image, no link to anything, and a
Content-Security-Policy that lets it fetch nothing, so it reads the same anywhere and opening
it tells no one. Every value is HTML-escaped. Colour is never the only signal: each coloured
state carries its status in words. The history is green only beside a checkpoint whose
log signature was checked and that every witness the reader required cosigned
(``witnessed``, 0.23 ruling D-W1), that is not overdue and that covers some entry of the log
(its history line then says NOTHING COVERED); beside any other it is neutral, with the same
words. Where a witness the reader required did not confirm the checkpoint,
nothing on the page is green (D-H1). The page names the log by its file name and SHA-256, never by
its folders. The look is recusal.io's: its palette, and Newsreader,
Inter and IBM Plex Mono where installed, with the site's fallbacks."""

import html
import json
from typing import TYPE_CHECKING, Any, List

if TYPE_CHECKING:  # the type alone: nothing of the checkpoint module runs here
    from .checkpoint import Call, Check

__all__ = ["render"]

#: The colour of each status (presentation only; the status word always stands beside it),
#: as recusal.io colours a verdict: pass green, refused rose, retry amber, pending blue.
STATES = {
    "verified": "pass",
    "short": "retry",
    "conflict": "refused",
    "broken": "refused",
    "allowed": "pass",
    "refused": "refused",
    "retry": "retry",
    "superseded": "refused",
    "provisional": "retry",
    "not_established": "pending",
    "as_given": "pending",
    "not_checked": "pending",
    "authenticated": "pending",
    "witnessed": "pass",
    "witness_missing": "retry",
    "missing": "retry",
    "signature_failed": "refused",
    "failed": "refused",
    "unknown_key": "pending",
    "no_limit": "pending",
    "fresh": "pass",
    "overdue": "retry",
    "nothing_covered": "pending",
}

#: Calls listed with their details open; past this many, each opens on its own.
OPEN_UP_TO = 20

_MARK = (
    '<svg viewBox="0 0 36 36" width="30" height="30" aria-hidden="true" focusable="false">'
    '<rect width="36" height="36" rx="8" fill="#1659ec"/>'
    '<path transform="translate(18 18) scale(.171) skewX(-10)" fill="white" '
    'd="M-68 -64H31Q63 -64 63 -34V-17Q63 11 33 15L76 64H35L-22 -9H20Q31 -9 31 -20V-26Q31 -37 '
    '20 -37H-46Z M-54 -20L-23 20V45L-42 64H-54Z"/></svg>'
)

_STYLE = """
:root{--paper:#f7f8fb;--surface:#fff;--ink:#111d35;--muted:#4d5b71;--line:#d8dfeb;
--blue:#214bbf;--blue-dark:#163895;--blue-soft:#edf2ff;--navy:#111e38;--night:#0d172c;
--rule:#2c4166;--light-ink:#f4f7ff;--light-muted:#b9c6de;
--serif:Newsreader,Georgia,"Times New Roman",serif;--sans:Inter,Arial,Helvetica,sans-serif;
--mono:"IBM Plex Mono","Courier New",monospace}
*{box-sizing:border-box}
html{background:var(--paper);color:var(--ink)}
body{margin:0;font:1rem/1.55 var(--sans)}
.top{background:var(--night);color:var(--light-ink);border-bottom:1px solid var(--rule)}
.top>div{max-width:60rem;margin:0 auto;padding:.85rem 1.25rem;display:flex;gap:.65rem;
align-items:center}
.top b{font-weight:600;font-size:1.05rem}.top span{color:var(--light-muted)}
main{max-width:60rem;margin:0 auto;padding:1.75rem 1.25rem 2rem}
h1,h2,h3{font-family:var(--serif);font-weight:600;line-height:1.2;color:var(--navy)}
h1{font-size:2.2rem;margin:.3rem 0 .5rem}
h2{font-size:1.45rem;margin:2.1rem 0 .7rem;padding-top:1.1rem;border-top:1px solid var(--line)}
.lede{color:var(--muted);max-width:47rem;margin:0}
a{color:var(--blue)}
code,pre,.mono,dd{font-family:var(--mono);font-size:.9em;overflow-wrap:anywhere}
pre{white-space:pre-wrap;background:var(--surface);border:1px solid var(--line);
border-radius:.4rem;padding:.8rem 1rem;margin:.6rem 0;font-size:.85rem}
.verdict{--result-ink:#922844;--result-line:#efccd6;--result-bg:#fff3f6;--result-tag:#f7dde5;
display:grid;grid-template-columns:auto minmax(0,1fr);gap:.75rem;align-items:start;
padding:.9rem 1rem;border:1px solid var(--result-line);border-left-width:.4rem;
border-radius:.4rem;background:var(--result-bg);margin:.6rem 0}
.verdict p{margin:0}
[data-state="pending"]{--result-ink:var(--blue-dark);--result-line:#c2d2fe;
--result-bg:#f3f6ff;--result-tag:#dee8ff}
[data-state="pass"]{--result-ink:#1a6351;--result-line:#b5ded0;--result-bg:#edf9f4;
--result-tag:#d4eee4}
[data-state="retry"]{--result-ink:#755116;--result-line:#ead6ae;--result-bg:#fff8e9;
--result-tag:#f5e7c8}
[data-state="refused"]{--result-ink:#922844;--result-line:#efccd6;--result-bg:#fff3f6;
--result-tag:#f7dde5}
.tag{display:inline-block;padding:.22rem .5rem;border-radius:.25rem;background:var(--result-tag);
color:var(--result-ink);font:600 .8rem/1.3 var(--mono);white-space:nowrap}
.problems{margin:.4rem 0 .8rem;padding-left:1.25rem}
dl.fields{display:grid;grid-template-columns:minmax(10rem,15rem) minmax(0,1fr);gap:.35rem 1rem;
margin:.7rem 0}
dl.fields dt{color:var(--muted)}
dl.fields dd{margin:0;font-size:.86rem}
details.call{border:1px solid var(--result-line);border-left-width:.4rem;border-radius:.4rem;
background:var(--surface);margin:.55rem 0}
details.call>summary{cursor:pointer;padding:.6rem .9rem;display:flex;flex-wrap:wrap;gap:.6rem;
align-items:center;background:var(--result-bg);border-radius:.3rem}
details.call>div{padding:.3rem .9rem .7rem}
.words{overflow-wrap:anywhere}
details.raw{margin:.5rem 0}details.raw>summary{cursor:pointer;color:var(--blue-dark)}
.limits li{margin:.35rem 0}
footer{max-width:60rem;margin:0 auto;padding:1rem 1.25rem 2.5rem;color:var(--muted);
font-size:.875rem;border-top:1px solid var(--line)}
@media (max-width:40rem){dl.fields{grid-template-columns:1fr}dl.fields dd{margin-bottom:.4rem}}
@media print{.top{background:none;color:var(--ink)}.top span{color:var(--muted)}}
"""


def _e(value: Any) -> str:
    """``value`` as escaped text."""
    return html.escape(_v(value), quote=True)


def _v(value: Any) -> str:
    """A field's value as the page shows it: ``None`` is "none", a truth value "yes" or "no",
    an empty tuple "none", anything else as Python writes it."""
    if value is None or value == ():
        return "none"
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return str(value)


def _state(status: str, quiet: bool = False) -> str:
    """The colour of ``status``; never green where ``quiet``: a page where a witness the
    reader required did not confirm the checkpoint shows nothing green (ruling D-H1)."""
    state = STATES.get(status, "pending")
    return "pending" if quiet and state == "pass" else state


#: The one checkpoint status beside which the history may show green: its log's signature
#: checked against a key the reader gave and every witness the reader required cosigning it
#: (0.23 ruling D-W1, which supersedes D-V1's "green when authenticated"). Beside any other,
#: a green VERIFIED would read as one green "verified" for a checkpoint no witness of the
#: reader's was shown to have seen.
WITNESSED = "witnessed"


#: The headline beside which neither the history nor the age is green: a checkpoint that covers
#: no entry of a log that holds some (0.23 sign-off review 2, section 6, item 3).
NOTHING_COVERED = "nothing_covered"


def _history_state(
    status: str, anchor_status: str, age_status: str = "no_limit", headline: str = ""
) -> str:
    """The history box's colour (and the age box's): as :data:`STATES` gives it, except that
    green stands only beside a witnessed checkpoint that is not overdue and covers some entry
    (the headline is not :data:`NOTHING_COVERED`); elsewhere the box is neutral, its words
    unchanged."""
    state = _state(status)
    neutral = anchor_status != WITNESSED or age_status == "overdue" or headline == NOTHING_COVERED
    if state == "pass" and neutral:
        return "pending"
    return state


def _fields(rows: List[Any]) -> str:
    """A definition list of ``(label, field, value)``: each value in a ``dd`` that names its
    field (``data-field``) by its place in the JSON (``anchor.head``, ``calls.0.status``; a
    shown field ``calls.0.shown.`` and its name), so the page can be read back against it."""
    out = ['<dl class="fields">']
    for label, name, value in rows:
        out.append(f'<dt>{html.escape(label)}</dt><dd data-field="{_e(name)}">{_e(value)}</dd>')
    out.append("</dl>")
    return "".join(out)


def _card(i: int, call: "Call", line: str, opened: bool) -> str:
    """One call: a summary of its status, place, decision and tool, then the command's own
    line for it (``line``), then its fields."""
    seq = "no seq" if call.position is None else f"seq {call.position}"
    covered = "covered by the checkpoint" if call.covered else "not covered by the checkpoint"
    summary = [
        f'<span class="tag">{_e(call.status)}</span>',
        f'<span class="mono">{_e(seq)}</span>',
        f"<span>recorded {_e(call.recorded)}</span>",
        f"<span>{covered}</span>",
    ]
    tool = dict(call.shown).get("tool")
    if tool is not None:
        summary.append(f'<span class="mono">tool {_e(tool)}</span>')
    key = f"calls.{i}."
    rows = [
        ("Entry hash", key + "hash", call.hash),
        ("Place in the log", key + "position", call.position),
        ("Decision recorded", key + "recorded", call.recorded),
        ("Status", key + "status", call.status),
        ("Covered by the checkpoint", key + "covered", call.covered),
        ("Refused later by (seq)", key + "corrected_by", call.corrected_by),
    ]
    rows += [(name, key + "shown." + name, text) for name, text in call.shown]
    return (
        f'<details class="call" data-state="{_e(_state(call.status))}"'
        + (" open" if opened else "")
        + f"><summary>{''.join(summary)}</summary><div>"
        f'<p class="words">{_e(line)}</p>{_fields(rows)}</div></details>'
    )


def _signatures(check: "Check", lines: Any, quiet: bool) -> List[str]:
    """Each signature line of the checkpoint: its status in a coloured box (never green where
    ``quiet``), the command's own line for it (``lines``), then its fields."""
    found = check.anchor.signatures
    if not found:
        return [_fields([("Signature lines", "anchor.signatures", found)])]
    count = f"{len(found)} signature {'line' if len(found) == 1 else 'lines'}"
    out = [
        f"<p>{count}, each checked only against a key given with <code>--key</code> or "
        "<code>--witness</code>:</p>"
    ]
    for i, (s, line) in enumerate(zip(found, lines)):
        key = f"anchor.signatures.{i}."
        rows = [
            ("Signer (key name)", key + "name", s.name),
            ("Key ID", key + "key_id", s.key_id),
            ("Signature type", key + "type", s.type),
            ("Algorithm", key + "algorithm", s.algorithm),
            ("Role", key + "role", s.role),
            ("Status", key + "status", s.status),
            ("Time it carries (POSIX seconds)", key + "time", s.time),
        ]
        out.append(
            f'<div class="verdict" data-state="{_e(_state(s.status, quiet))}">'
            f'<span class="tag">{_e(s.status)}</span>'
            f'<div><p class="words">{_e(line)}</p>{_fields(rows)}</div></div>'
        )
    return out


def _required(check: "Check", lines: Any, quiet: bool) -> List[str]:
    """Each witness the reader required (``--witness``): what became of it in a coloured box
    (never green where ``quiet``), the command's own line for it (``lines``), then its
    fields."""
    required = check.anchor.required
    if not required:
        return [_fields([("Witnesses required (--witness)", "anchor.required", required)])]
    out = []
    for i, (r, line) in enumerate(zip(required, lines)):
        key = f"anchor.required.{i}."
        rows = [
            ("Witness required (key name)", key + "name", r.name),
            ("Key ID", key + "key_id", r.key_id),
            ("Status", key + "status", r.status),
            ("Time its cosignature carries (POSIX seconds)", key + "time", r.time),
        ]
        out.append(
            f'<div class="verdict" data-state="{_e(_state(r.status, quiet))}">'
            f'<span class="tag">witness required {_e(r.status)}</span>'
            f'<div><p class="words">{_e(line)}</p>{_fields(rows)}</div></div>'
        )
    return out


def _age_box(check: "Check", line: Any) -> List[str]:
    """The checkpoint's age: for a C2SP checkpoint its status in a box with the command's own
    line for it (``line``), then its fields, which a ``COUNT:HASH`` shows too (none read)."""
    age = check.age
    out = []
    if line is not None:
        state = _history_state(age.status, check.anchor.status, headline=check.headline)
        out.append(
            f'<div class="verdict" data-state="{_e(state)}">'
            f'<span class="tag">age {_e(age.status)}</span><p class="words">{_e(line)}</p></div>'
        )
    out.append(
        _fields(
            [
                ("Age: how it stands", "age.status", age.status),
                ("Whose signed time dates it", "age.source", age.source),
                ("Signed by (key name)", "age.signer", age.signer),
                ("The signed time (POSIX seconds)", "age.signed", age.signed),
                ("Freshness limit you set (seconds, --max-age)", "age.limit", age.limit),
                ("Clock read against", "age.clock", age.clock),
                ("Clock's reading (POSIX seconds)", "age.now", age.now),
                ("Age (seconds)", "age.seconds", age.seconds),
            ]
        )
    )
    return out


def _again(check: "Check") -> str:
    """The command that gives this history again, from the log and the checkpoint you hold
    (and the keys you gave, where a signature line was checked against one, each witness you
    required, and the limit applied)."""
    anchor = check.anchor
    if anchor.form == "count_hash":
        given = f"--checkpoint {anchor.size}:{anchor.head}"
    else:
        given = "--checkpoint-file YOUR-CHECKPOINT-FILE"
        required = {(r.name, r.key_id) for r in anchor.required}
        others = [s for s in anchor.signatures if (s.name, s.key_id) not in required]
        # a line by a key no one gave reads unknown_key once any key is given: --witness explains it
        unchecked = ("not_checked", "unknown_key") if required else ("not_checked",)
        if any(s.status not in unchecked for s in others):
            given += " --key YOUR-KEY-STRING"
        given += " --witness YOUR-WITNESS-KEY-STRING" * len(anchor.required)
        if check.age.limit is not None:
            given += f" --max-age {check.age.limit}s"
    return f"recusal audit check {check.source.name} {given} --json"


def _witness_box(check: "Check", label: Any, line: Any) -> List[str]:
    """Where a witness the reader required did not confirm the checkpoint, the command's
    first line, in a box of its own above every other (ruling D-H1), and the lede says why it
    comes first."""
    if line is None:
        return []
    return [
        "<p>A witness you required (<code>--witness</code>) did not confirm this checkpoint, "
        "so that comes first: whatever the history shows, that witness did not confirm it.</p>",
        f'<div class="verdict" data-state="{_e(_state(check.headline))}">'
        f'<span class="tag">{_e(label)}</span><p class="words">{_e(line)}</p></div>',
    ]


def _overdue_box(line: Any) -> List[str]:
    """Where the history verified and the checkpoint is past the limit the reader set, the
    command's OVERDUE line, in a box of its own above the history's (ruling D-B1), and the
    lede says why it comes before the history."""
    if line is None:
        return []
    return [
        "<p>The checkpoint is past the limit you set, so that comes before the history: "
        "freshness is not established, whatever the history shows.</p>",
        f'<div class="verdict" data-state="{_e(_state("overdue"))}">'
        f'<span class="tag">OVERDUE</span><p class="words">{_e(line)}</p></div>',
    ]


def render(check: "Check") -> str:
    """The page for ``check``, as the module describes."""
    words = check.words()
    source, anchor, history = check.source, check.anchor, check.history
    quiet = words.witness is not None
    heads = [words.witness_label] if words.witness_label is not None else []
    heads += ["OVERDUE"] if words.overdue is not None else []
    heads += [] if words.label in heads else [words.label]
    out = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f'<meta name="generator" content="recusal {_e(check.recusal_version)}">',
        f"<title>recusal audit check: {_e(', '.join(heads))}, checkpoint "
        f"{_e(anchor.status)}</title>",
        f"<style>{_STYLE}</style>",
        "</head>",
        "<body>",
        f'<header class="top"><div>{_MARK}<b>recusal</b><span>audit check</span></div></header>',
        "<main>",
        "<h1>Audit check</h1>",
        '<p class="lede">One check of one audit log against one checkpoint, as '
        "<code>recusal audit check</code> computed it. The page is a view, not the evidence: "
        "run the command yourself on the same log and your own checkpoint, and compare its "
        "JSON with the copy at the end of this page.</p>",
        '<section id="result"><h2>The result</h2>',
        "<p>Two results, never one: how far the history is verified, and beside it what is "
        "known of the checkpoint it was checked against.</p>",
        *_witness_box(check, words.witness_label, words.witness),
        *_overdue_box(words.overdue),
        f'<div class="verdict" data-state="'
        f'{_e(_history_state(history.status, anchor.status, check.age.status, check.headline))}">'
        f'<span class="tag">{_e(words.label)}</span><p class="words">{_e(words.history)}</p></div>',
    ]
    if words.problems:
        out.append('<ul class="problems">')
        out += [
            f'<li class="words" data-field="problems.{i}">{_e(problem)}</li>'
            for i, problem in enumerate(words.problems)
        ]
        out.append("</ul>")
    out += [
        f'<div class="verdict" data-state="{_e(_state(anchor.status))}">'
        f'<span class="tag">checkpoint {_e(anchor.status)}</span><p>{_e(words.anchor)}</p></div>',
        f'<p>The first line leads with <b data-field="headline">{_e(check.headline)}</b>.</p>',
        f'<p>Exit code <b data-field="exit_code">{_e(check.exit_code)}</b>: {_e(words.exit)}.</p>',
        "</section>",
        '<section id="checkpoint"><h2>The checkpoint</h2>',
    ]
    if words.checkpoint is not None:
        out.append(f'<p class="mono words">{_e(words.checkpoint)}</p>')
    head = "Head: the last entry's hash" if anchor.form == "count_hash" else "Head: its root, hex"
    out += [
        _fields(
            [
                ("Form", "anchor.form", anchor.form),
                ("Size (entries it covers)", "anchor.size", anchor.size),
                (head, "anchor.head", anchor.head),
                ("Origin", "anchor.origin", anchor.origin),
                ("Deployment (the origin's last part)", "anchor.deployment", anchor.deployment),
                ("Status", "anchor.status", anchor.status),
            ]
        ),
        *_signatures(check, words.signatures, quiet),
        *_required(check, words.required, quiet),
        *_age_box(check, words.age),
        "</section>",
        '<section id="history"><h2>The history</h2>',
        _fields(
            [
                ("Status", "status", history.status),
                ("Entries verified", "through", history.through),
                ("Later entries, unwitnessed", "unwitnessed", history.unwitnessed),
                ("Entries the log holds", "source.entries", source.entries),
            ]
        ),
        "</section>",
        '<section id="calls"><h2>Calls</h2>',
    ]
    count = len(check.calls)
    if count:
        out.append(f"<p>{count} {'call' if count == 1 else 'calls'} listed.</p>")
    else:
        out.append(
            "<p>No call is listed. A call is judged only from a history that verified: "
            "<code>--call HASH</code> asks about one call, and <code>--html</code> without "
            "<code>--call</code> lists every entry the checkpoint covers.</p>"
        )
    opened = count <= OPEN_UP_TO
    out += [_card(i, c, line, opened) for i, (c, line) in enumerate(zip(check.calls, words.calls))]
    out += [
        "</section>",
        '<section id="limits"><h2>What this check does not cover</h2><ul class="limits">',
        *(f"<li>{_e(limit)}</li>" for limit in words.limits),
        "</ul></section>",
        '<section id="inputs"><h2>The bytes judged</h2>',
        _fields(
            [
                ("Log, by its file name", "source.name", source.name),
                ("SHA-256 of the bytes read", "source.sha256", source.sha256),
                ("Bytes read", "source.size", source.size),
                ("recusal version", "recusal_version", check.recusal_version),
                ("Result format", "format", check.format),
            ]
        ),
        "<p>The same result again, from the log and the checkpoint you hold: "
        f"<code>{_e(_again(check))}</code>, with <code>--call HASH</code> for one call, or "
        "<code>--html FILE</code> for every entry the checkpoint covers.</p>",
        "</section>",
        '<section id="raw"><h2>The same result, as the command gives it</h2>',
        '<details class="raw"><summary>As text (<code>recusal audit check</code>)</summary>'
        '<pre id="recusal-words">'
        + html.escape("\n".join(check.lines()), quote=False)
        + "</pre></details>",
        '<details class="raw"><summary>As JSON (<code>recusal audit check --json</code>)'
        '</summary><pre id="recusal-check">'
        + html.escape(json.dumps(check.to_dict(), indent=2, sort_keys=True), quote=False)
        + "</pre></details>",
        "</section>",
        "</main>",
        f"<footer>Written by recusal {_e(check.recusal_version)} from one check, result "
        f"format {_e(check.format)}. No script, no font file, no request: everything shown "
        "is in this file.</footer>",
        "</body>",
        "</html>",
    ]
    return "\n".join(out) + "\n"
