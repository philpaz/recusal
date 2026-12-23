# Review log

This is the record of the in-depth review of each Recusal package, round by round: what
each round found, what changed, what is still open, and where you can help. It covers
2026-11-19 to 2026-12-15, the date of the newest change it describes.

The threat model is in two parts. The model is untrusted: everything it produces is input
to the gate. The application's own code is trusted but ordinary: a decorator around a
tool, an optional audit log, a keyword spelled wrong
([the threat model](REVIEW.md#the-threat-model)). A round is one pass over one package
against that model, by reading the code and by running it against the pinned version of
the framework ([what a review round is](REVIEW.md#what-a-review-round-is)).

Every fixed finding below was reproduced before it was fixed, and the fix is pinned by a
test. The reviews are the project's own work, and a review finds what it looks for.
Recusal is a Beta (`0.x`) open-source project in active development. It is not a finished
or certified security product.

**Where each package stands today.** The sections below are the history, each written when its
round closed. This table is what is current. Each package's own page says what its gate refuses
and what it does not see.

<!-- status table: python tools/review_status.py -->

| Package | Version on `main` | Tested with | Security review |
|---|---|---|---|
| `recusal` | 0.23.1 | no framework: it has no dependencies | The rounds are below. |
| [`recusal-crewai`](../adapters/crewai/README.md) | 0.2.5 | `crewai==1.15.44` | In-depth review complete. Its fixes are released in 0.2.3. |
| [`recusal-google-adk`](../adapters/google-adk/README.md) | 0.2.6 | `google-adk==2.14.0`, `google-genai==2.34.0` | In-depth review complete. Its fixes are released in 0.2.2. |
| [`recusal-langchain`](../adapters/langchain/README.md) | 0.2.2 | `langgraph==1.2.20`, `langchain-core==1.7.7`, `langchain==1.4.10` | In-depth review complete. Its fixes are released in 0.2.0. |
| [`recusal-langgraph`](../adapters/langgraph/README.md) | 0.3.2 | `langgraph==1.2.20`, `langchain-core==1.7.7`, `langgraph-prebuilt==1.1.1`, `pydantic==2.14.3` | In-depth review complete. Its fixes are released in 0.3.0. |
| [`recusal-llamaindex`](../adapters/llamaindex/README.md) | 0.1.1 | `llama-index-core==0.14.25` | In-depth review under way. Its first release is 0.1.0, and the review continues. |
| [`recusal-openai`](../adapters/openai/README.md) | 0.2.6 | `openai==3.49.0` | In-depth review complete. Its fixes are released in 0.2.3. |
| [`recusal-openai-agents`](../adapters/openai-agents/README.md) | 0.2.10 | `openai-agents==0.24.0`, `openai==3.49.0` | In-depth review under way. Its fixes so far are released in 0.2.5, and the review continues. |
| [`recusal-openai-agents-mcp`](../adapters/openai-agents-mcp/README.md) | 0.2.3 | `openai-agents==0.24.0`, `openai==3.49.0` | In-depth review under way. Its fixes so far are released in 0.2.1, and the review continues. |
| [`recusal-pydantic-ai`](../adapters/pydantic-ai/README.md) | 0.2.5 | `pydantic-ai-slim==2.67.0` | In-depth review under way. Its fixes so far are released in 0.2.2, and the review continues. |

<!-- end of the status table -->

How to check this page:

- A released fix is in the [changelog](../CHANGELOG.md) under the package's name.
- A commit is named by its short id. `git show <id>` prints its message. Three branches
  were merged as one commit each; the commits of their rounds are kept on the branches
  `review-history/pydantic-ai`, `review-history/openai-agents` (with
  `recusal-openai-agents-mcp`), `review-history/langgraph-langchain` and
  `review-history/kernel` (fetch them first: `git fetch origin "review-history/*"`).
- A release date is the date of the tagged commit: `git log -1 --format=%ci <tag>`.
- A fix that is not on `main` yet is named with its pull request. Its changelog entry and
  its tests are on that pull request's branch.
- This page states no count of generated cases, with one exception that says so
  where it stands: the confirmation pass on the kernel change after 0.16.0, whose
  counts are that pass's own report. Several rounds ran generated test spaces, and the
  scripts that produced them are in the repository for `recusal-openai` only
  ([`tools/review/openai/`](../tools/review/openai)). One smaller set of generated turns
  runs through all nine adapters:
  [`tools/review/corpus.py`](../tools/review/corpus.py), written after these rounds.

## The kernel: `recusal`

**Where it stands.** `recusal` 0.16.0 is released (tag `v0.16.0`, 2026-11-26). It has
the change of the rounds below, merged in
[#299](https://github.com/philpaz/recusal/pull/299); `recusal` 0.15.1 (tag `v0.15.1`,
2026-11-23) has none of it, and its `recusal.invocation` is that of 0.15.0. The
commits named under the rounds below are the change as each round read it; they are
kept on the branches `review-history/kernel-299-pre-rebuild` (`293f22f`) and
`review-history/kernel-299-rounds-6-8` (all the others). A further change, which
answers what two adapter reviews found open in the walk of 0.16.0, was merged from the
pull request [#329](https://github.com/philpaz/recusal/pull/329) and is released in
`recusal` 0.17.0 (tag `v0.17.0`, 2026-11-27). A change that answers what two adapter
reviews found in 0.17.0 was merged from the pull request
[#336](https://github.com/philpaz/recusal/pull/336) and is released in `recusal` 0.17.1
(tag `v0.17.1`, 2026-11-27). A change that closes a way past the held rule of 0.17.1,
found by the design work for the next minor release, was merged from the pull request
[#342](https://github.com/philpaz/recusal/pull/342) and is released in `recusal` 0.17.2
(tag `v0.17.2`, 2026-11-28). The first part of that minor release, which gives every
adapter one reading of a tool in the kernel (`judge_tool`, `judged_parameters`,
`refusal_reason`), was merged from the pull request
[#345](https://github.com/philpaz/recusal/pull/345) and is released in `recusal` 0.18.0 (tag `v0.18.0`, 2026-11-28); the
adapters that use it say so below. It is the last entry under the rounds. `recusal`
0.18.1 is released (tag `v0.18.1`, 2026-11-30): it changes
nothing in `recusal.invocation` (every reader of a JSON file an operator supplies
now refuses input nested too deeply to parse, where it raised `RecursionError`; the
[changelog](../CHANGELOG.md) has it). Two reviews of it, each by the project and not
from outside it. The first, of commit `47016b2`, found three things. `recusal init`
and its launcher repair still ended in a traceback for a `settings.json` the parser
reads and the encoder cannot write back: closed. A gate that records to an audit log
holding such a line now skips the line where 0.18.0 stopped: stated in the entry. And
it asked for the `RecursionError` handler of `DecisionReceipt.from_json` to be
narrowed to the parse and the freezing walk; narrowed so, a body of nested objects
500 deep raised from the checks after the walk, so the handler was split in two, each
with its own words, and the second review judged that safe and truly stated. The same
commit failed this project's CI on Python 3.14 and 3.15 on Linux, where the depth its
tests called too deep is read; the tests now find the depth on the interpreter they
run on. The second review, of commit `cd8ee08`, found no defect in what the code
answers. It found the repair's handler around the encoder held by no test (the tests'
settings registered no `PreToolUse` hooks, so the repair returned before it wrote),
one refusal the crash made and the README note did not count (`recusal mcp pin
--update` over a manifest nested too deeply), a level count in the changelog that
differed from the test's, and a skip that could hide the tests on a runner that reads
every depth; each is closed, and after it `init` and the repair were given a bound of
1,000 levels on the settings they write back. A third, of commit `6d2ba22`, read
that bound and its tests, found nothing to change in either, and found one statement
false: the changelog, two comments and three notes in the tests said the encoder
stopped near 1,000 levels up to Python 3.13, where it does so only up to 3.12, so on
3.13 the bound refuses settings 0.18.0 wrote (200 MB for 9,990 levels). Each now says
so. The text as corrected has not been reviewed.

`recusal` 0.18.2 was released on 2026-12-01. It changes
`recusal.invocation` by one rule of `judge_tool`, rule L: the rules R3 and R4, which
refuse a wrapper that names a positional parameter past a method's object where a place
it could leave without a value has a default to run at, are asked of the arguments a
framework passes by position ahead of the judged ones (`leading`) too. It closes the
follow-up recorded under `recusal-openai-agents` 0.2.6 below: a `functools.wraps`
wrapper that restates a function's parameters, a run context's place with them, and
passes the judged values on without the context, which 0.18.1 read and the SDK's call
ran one place off. It is not a review round; the change was reviewed before release,
and the [changelog](../CHANGELOG.md) has what was run.

The part of the kernel under review is `recusal.invocation`
([source](../recusal/invocation.py)), which adapters use to read the parameters of a
decorated tool. `recusal-crewai` still carries its own copy.

**The rounds.**

- **With the Google ADK fix, 2026-11-20** (commit `77c3fb2`). `unsupported_signature`
  read a `functools.wraps` wrapper as the function it wraps, so a parameter the wrapper
  adds ran with its default while a gate judged a call without it. The kernel now walks
  every callable a call reaches (`reached_parameters`) and refuses such a parameter and a
  declared `__signature__`. `json_data` takes only the exact JSON types and finite
  floats. Released in 0.15.0.
- **Round one of that change** (commit `2ff9a03`). A forwarding wrapper that names a
  parameter the function also takes kept the argument, and the function ran with its own
  default. Refused now. Pinned by
  `test_a_wrapper_that_takes_a_parameter_the_function_also_takes_is_refused` in
  [`tests/test_invocation.py`](../tests/test_invocation.py). Released in 0.15.0.
- **The change of #299, as first read** (commit `293f22f`; merged with the rounds after
  it, released in 0.16.0). Three adapter reviews found the same gap: a
  decorator that applies a second wrapper inside itself calls it from its closure, and
  the walk never read that wrapper. A `functools.singledispatch` function runs an
  implementation chosen by the type of an argument, and the walk read only the base one.
  The change refuses both (`HiddenWrapper`, `DispatchedAtCallTime`), reads nothing it
  cannot read with certainty, and lists what it does not find. The commit message says
  four reviews shaped it. The review after those four held it on two items: importing
  `recusal.invocation` raised in a few environments where 0.15.0 imports (a replaced
  `functools.partial`, a `sys.modules["functools"]` that is not a module, an audit hook
  that raises on `__code__`), and the code that counts receivers was not pinned by
  tests. Both are fixed in commit `f6162a3`, the change rebuilt on main: nothing is
  prepared at import, and the checks are settled once at the first walk.
- **`functools.partialmethod`** (commit `4650c71`). Round twelve of
  `recusal-pydantic-ai` found that the walk read one level for a `partialmethod` over a
  callable object and nothing under the object. Closed in the kernel, so that every
  adapter that uses the walk gets it, and in `recusal-crewai`'s own walk. The adapters
  report the kernel's named refusals as what they are.
- **A wrapper held in a module global** (commit `a4aaf5d`). A wrapper that calls a
  second wrapper, or a single-dispatch function, of the same function by its global
  name is refused like one that holds it in a closure. The `partialmethod` refusal got
  a public name (`PartialMethodSignature`), and `unsupported_signature` gives it before
  any other reason.
- **Kernel review round six** (commit `c40ee87`). No category 1. Four shapes the walk
  read wrongly, each accepted by 0.15.0 too: a `__wrapped__` carried by a
  `functools.partial` was not followed; `functools.wraps` over `functools.lru_cache`
  over a wrapper was read as the function the cache was named for; the `__call__` of a
  class-based decorator written inside the decorator was not read for what it holds;
  and a method that delegates to a free function under `functools.wraps` of it was read
  as handing its object on. All four are closed. One regression of the change itself
  was found and fixed: the `partialmethod` check asked `functools.partialmethod` about
  every callable, so a process with another object under that name refused every tool.
  Five sentences of the changelog and the docstrings were corrected. After it, a cache
  that was named again is read as the wrapper it calls, which is picked out of what the
  cache refers to by its place, in place of refusing every such cache (a caching
  decorator written as `functools.wraps(f)` over `functools.lru_cache` over a
  forwarding wrapper was refused though nothing unjudged ran); a cache whose function
  cannot be told has a refusal of its own (`UnreadCache`); and what a cache calls is
  told once per cache (commit `e9b3dcb`).
- **Kernel review round seven** (commit `e9b3dcb`). No category 1; round six's four
  confirmed closed, and nothing 0.15.0 refused accepted in the generated shapes, which
  went to three decorators deep and to async and generator wrappers. Two category 2. The fourth shape of round six came back when the free
  function wore one decorator that only passes its arguments on (a forwarding wrapper,
  a class-based decorator, a caching decorator): the method was accepted, and the free
  function ran its first parameter at a default no signature showed. And over a method,
  a cache named again that calls something other than a plain function (a
  `functools.partial`, a callable object, a second cache) was still read by its name.
  Four regressions of the change itself: `import gc` at the top of the module raised
  where a process had None under that name in `sys.modules`; an audit hook that stopped
  the listing of a cache with a `BaseException` stopped every tool with a cache; another
  function of `gc` under `get_referents` refused every cache; and on Python 3.9 to 3.11
  `list(d.items())` could raise out of the walk when a collection it set off changed
  the dictionary. Also: 41 clean shapes refused with a reason that did not help (a
  callable object that defines `__get__`), four surviving mutants, eight sentences that
  were untrue or incomplete, and a walk that cost 1.3 milliseconds for five stacked
  decorators in a module of 5,000 globals. Closed in commit `7ab31c3`: the name a bound
  argument was taken under goes with it through every layer that only passes arguments
  on, so the delegating method is refused under any number of them. A method over a
  cache named again is read as what the cache calls. The two imports 0.15.0 did not
  make are guarded and never made at a walk; a listing a hook stops, whatever it raises
  but an interrupt from the keyboard, and a replaced `gc.get_referents` leave the cache
  read by its name; a listing a collection interrupts is made again. What is kept
  between walks is a plain `dict` by `id()` beside a weak reference, in place of a
  `weakref.WeakKeyDictionary`. The module globals a wrapper names are looked up by
  name, with the names kept for each code object. The `ValueError` for a callable
  object that defines `__get__` says the cause and what to do.
- **Kernel review round eight** (commit `7ab31c3`, whose source is that of `322ee13`).
  No category 1; round seven's two category 2 and four regressions confirmed closed,
  and nothing 0.15.0 refused accepted in the generated shapes. Held on one category 2
  that 0.15.0 has too: a wrapper that keeps one bound argument moves every argument
  bound after it up one place, and the walk tested the parameter the kept argument
  would fill where the one left without a value is the one the LAST bound argument
  would fill. `functools.partial(tools.search, "acme")` over a method that delegates to
  `def search(tenant, region="eu", limit=10)` declared `(limit=10)`, was judged
  `{'limit': 5}` and ran `region='eu'`. The review's own generator had filed these rows
  as a stated limit, by a name in the row. Category 3: a false refusal on Python 3.9
  only (a decorator over the bound delegating method, which 3.9 shows with every
  parameter of the free function); a refusal of a facade that runs correctly, because
  it passes a field of its object where the other facade passes nothing; any built-in
  type put under `weakref.ref` was used as the weak reference type, which raised from
  the second walk; two costs not stated (the first walk of a new cache on a
  free-threaded build, and the memory entries of dead objects hold until the next
  sweep); seven surviving mutants of 28 (two test gaps, five lines that were not
  needed); and nine sentences that were untrue or incomplete.
- **Kernel review round nine** (commit `f712d61`). No category 1. Round eight's
  category 2 and its 3.9 false refusal confirmed closed; the change for a signature
  declared on the class of what a method binds and the `detached` that no longer calls
  itself confirmed (the second compared with the version that called itself: no
  difference in 105,587 cases on Python 3.12, 3.9 and 3.14 free-threaded). Nothing
  0.15.0 refused accepted in the generated shapes or the scans. Verdict: release, with
  one more member of the bound-argument family reported for the maintainer's choice,
  present in 0.15.0: a facade that hands its bound argument on BY KEYWORD over a
  wrapper that keeps a leading named parameter (declared `(limit=10)`, judged
  `{'limit': 5}`, ran `limit=10`; the same through `recusal_openai.judge_and_run`).
  Also, each constructed and present in 0.15.0: a `__signature__` a class answers for
  in `__getattr__` or `__getattribute__` (a forwarding proxy), and a
  `__text_signature__` on an object whose class defines `__get__`, are honoured by
  `inspect.signature` and were not seen by the check; a callable object whose
  metaclass declares `__signature__` was refused with a reason untrue of it. To state:
  `recusal-pydantic-ai`'s plain gate counted on the `RecursionError` that `detached`
  no longer raises (no call ran without its policy being called); and a sentence on
  `detached` was inexact (a value's metaclass `__eq__` runs when its type is told).
  Not covered: the timing and memory figures in the changelog, mutation testing,
  generator modes on the free-threaded build, pydantic-ai output functions with deep
  data, and the origin of exceptions that escape four framework runners at depth,
  which are the same beside 0.15.1.
- **Kernel review round ten** (commit `5fba40c`, the change that closes round nine).
  No category 1. Round nine's findings confirmed closed on Python 3.9 to 3.15, with no
  clean row newly refused in 71,474 generated shapes of the keyword hand-on. Verdict:
  release, after one defect of the change itself is fixed: the first form of the
  text-signature rule refused every callable written in C once it was bound as a
  method (`types.MethodType(len, obj)`, a `classmethod` of a built-in), with a reason
  untrue of it, which changed 2,243 of 2,715 outcomes of a scan of the standard
  library. One more member of the bound-argument family, present in 0.15.0: the
  keyword hand-on where the keeping wrapper is HELD by the facade, which the rule made
  where the walk binds never reaches. And, constructed and present in 0.15.0: an
  object that shows a code object, a name and defaults is read by `inspect.signature`
  as a function, which hides a default (no parameter: the walk read its `__call__`
  too). Three sentences inexact. Not covered: the two-deep generator modes, the
  hostile-environment scenarios and the probes of rounds one to five on this commit,
  a real Cython function with an embedded text signature, timing, mutation testing.
- **Kernel review round eleven** (commit `788d632`, the change that closes round ten).
  No category 1. Round ten's findings confirmed closed on Python 3.9 to 3.15: no
  outcome of a callable written in C differs from 0.15.0, bare or bound, in the
  standard library or the scanned packages; the held keyword hand-on is refused held
  through a cache, a `functools.partial`, a pass-through decorator and a cache named
  again; six clean method decorators that hold a second wrapper are read. Verdict:
  release, with the last member of the bound-argument family the review could find,
  present in 0.15.0: a held wrapper whose leading parameter is its own, has a default
  and is not declared by the tool, which runs with that default when the holder hands
  the bound argument on by keyword. The review stated the family in one sentence (the
  changelog quotes it) and the one shape of it that stays a stated limit. Also: the
  lookalike rule left out an object whose `__wrapped__` is None; and a limit that was
  nowhere stated, in ordinary code and in 0.15.0: the walk compares names, not
  defaults, so a wrapper that declares a parameter again with another default runs
  that default when the call leaves the parameter out. Not covered: the two-deep
  generator modes, the kernel's test file and the keyword hand-on generator on this
  commit, hostile-environment scenarios, timing, mutation testing.
- **Kernel review round twelve** (commit `47670de`, the change that closes round
  eleven). No category 1. Round eleven's findings confirmed closed. On this commit
  every generator mode was run to the end, 3,879,764 generated shapes in nine runs
  (one, two and three wrappers deep, async and generator wrappers, third-party
  decorators, Python 3.12 and one mode on 3.9): no verdict or outcome differs from
  round nine's, and nothing 0.15.0 refused is accepted; the scans of the standard
  library and the installed packages differ from 0.15.0 only in the single-dispatch
  functions refused on purpose and two objects that are not tool shapes. Verdict:
  release, after two small things. One defect of the change itself: the held rule
  counted the places a held `functools.partial` binds itself as places a holder could
  hand on by keyword, and refused a decorator that holds
  `functools.partial(retrying(function), 5)` with a reason untrue of it. And one more
  member of the bound-argument family, present in 0.15.0: a facade that takes its
  receiver in `*args` raises no name doubt, so the rule for a wrapper the walk reads,
  made only under a doubt, did not act, where the rule for a held wrapper did. The
  review tried the rule without the doubt on every callable; see the open items.

- **Kernel review round thirteen** (commit `65370a2`, the change that closes round
  twelve). No category 1. Round twelve's findings confirmed closed; the nine generator
  runs and the scans as in round twelve, with no verdict or outcome changed; ten
  ordinary shapes of decorated methods and partials read, eight of them on Python 3.9
  (the other two, a decorator over a bound method, not compared with 0.15.0 there).
  The reviewer corrected two of its own earlier counts: the kernel's tests it had
  reported as passing under its trial fixes in rounds nine and twelve had been run
  against the unpatched tree. Verdict: release, after one change. One more member of
  the bound-argument family, constructed and present in 0.15.0: the rule for a
  wrapper the walk reads tested the LAST place the bound arguments would fill, where
  the rule for a held wrapper tests each; with two arguments bound by one
  `functools.partial` and both handed on by keyword, the judged name in the first
  place was not seen. Apart from that the review found nothing outside the stated
  limit. Not covered: its trial of the fix on the two-deep modes and on 3.9, the
  kernel's tests on five of the eight interpreters, hostile-environment scenarios,
  timing, mutation testing.

- **Kernel review round fourteen** (commit `386e21b`, the change that closes round
  thirteen). No category 1. Round thirteen's finding confirmed closed on Python 3.9
  to 3.15; the nine generator runs and the scans unchanged; no clean shape newly
  refused in 71,474 generated shapes of the keyword hand-on or in 27 ordinary shapes
  of decorated methods and partials. The review compared the rule for a wrapper the
  walk reads with the rule for a held one: the same for a wrapper that passes the
  call on, with two differences left. One is a member of the bound-argument family,
  constructed and present in 0.15.0: a held wrapper that passes the call on to
  nothing, with a default of its own for its first parameter, under a holder that
  keeps its receiver, ran with that default; the same wrapper read by the walk was
  refused. The other: the held rule excepted the names a framework injects and the
  read rule did not. Verdict: release, and tag once the first is refused or stated.
  Apart from it the review found no shape that is neither refused nor inside the
  stated limit. Not covered: a trial of the refusal, the kernel's tests on five of
  the eight interpreters, hostile-environment scenarios, timing, mutation testing.

- **Kernel review round fifteen** (commit `e05977e`, the change that closes round
  fourteen). No category 1, no category 2, and the reviewer would tag the commit.
  Round fourteen's finding confirmed closed on Python 3.9 to 3.15. The rule for a
  wrapper the walk reads and the rule for a held one are the same for a callable that
  passes the call on; for one that passes the call on to nothing they differ in the
  one stated way (a defaulted place the tool does not declare is refused on a held
  wrapper always, and on one the walk reads only under a name doubt). The review
  found no shape, on either path, that is neither refused nor the stated limit in
  substance. In the nine generator runs no clean shape is newly refused and nothing
  0.15.0 refused is accepted; in each of the three two-deep runs, two shapes that
  were accepted while something unjudged ran are refused now. Of 56 method
  decorators that hold a second wrapper (14 decorators, among them
  `pydantic.validate_call`, `tenacity`, `wrapt` and `cachetools`, on four kinds of
  tool) one differs from round fourteen: the stated twin. Removing the exception for
  injected names changed no verdict found: only `recusal-google-adk` passes such
  names to the kernel. One sentence was narrower than the limit it states (the
  parameter left at its default need not be the leading one) and is widened. Not
  covered: the kernel's tests on five of the eight interpreters on this commit,
  hostile-environment scenarios, timing, mutation testing, and the 135 generated
  shapes of the stated limit one by one (classified by the wrapper they contain).

**Open items.**

- After round fifteen, only the sentence that states the limit was changed. No code
  has changed since the commit round fifteen reviewed.
- After round fourteen, a change reviewed in round fifteen closes what it found: a
  held wrapper's leading parameter in the place of a bound argument is refused where
  it has a default the tool does not declare, whether or not the wrapper passes the
  call on; and the held rule no longer excepts an injected name. Refused by it
  although it runs correctly, and stated in the changelog: a `functools.partial`
  that binds by position the defaulted first parameter of a function whose decorator
  holds a wrapper that names the parameter again.
- After round thirteen, a change reviewed in round fourteen closes what it found: on
  a wrapper the walk reads that passes the call on, every place the bound arguments
  would fill is tested.
- After round twelve, a change reviewed in round thirteen closes what it found: the
  places a held `functools.partial` or method fills itself are not in doubt; and a
  wrapper the walk reads that passes the call on is refused, doubt or no doubt, where
  the last parameter the bound arguments would fill on it is one the tool declares or
  has a default, which is the rule a held wrapper gets.
- Tried and not kept: refusing bound arguments wherever the last parameter they would
  fill has a default, on every callable and without a name doubt. It refused no clean
  generated shape, and closed the stated limit below as well. It also refused four
  shapes the kernel's own tests pin as ordinary, among them
  `functools.partial(traced(table), "orders")` over `def table(table="users", ...)`,
  a `functools.partial` of a decorated method that binds a defaulted parameter, and a
  facade that hands its receiver on to a function that takes it as a defaulted
  parameter. Those have the signature of the stated limit and run correctly. (The
  review reported the kernel's tests as passing under its trial; they had been run
  against the unpatched tree.)
- Stated limit, by design: a wrapper the walk reads that takes a bound argument in
  `*args`, or under the very name the function has for it, and keeps it or hands it
  on by keyword, over a function the walk reads that passes the call on to nothing,
  where a parameter the bound arguments would fill there has a default the tool does
  not declare (the first, or a later one, since a kept argument moves the ones bound
  after it): the function runs at that default.
  `functools.partial(dropping(table), "orders")`, where `dropping` calls
  `function(*args[1:], **kwargs)`, is read as the partial over a pass-through
  decorator is, and ran `table="users"`.
- After round eleven, a change reviewed in round twelve closes what it found: a held
  wrapper's leading parameter in the place of a bound argument is refused where it has
  a default, as where the tool declares it; a lookalike whose `__wrapped__` is None is
  refused; the limit on defaults is stated in the changelog.
- After round ten, a change reviewed in round eleven closes what it found: a method
  is asked for a text signature as what it binds; a held wrapper that passes the call
  on and has a parameter the tool declares in the place of a bound argument is
  refused; an object called through a `__call__` written in Python that shows a code
  object and names nothing as `__wrapped__` is refused; the three sentences are
  corrected.
- After round nine, the maintainer chose to close its findings before release, in a
  change reviewed in round ten: bound arguments under a doubt are refused where
  the last parameter they would fill is one the tool declares and the callable that
  has it passes the call on; the declared-signature check makes the lookup
  `inspect.signature` makes, so a proxy that answers for `__signature__` is refused
  and a signature only the metaclass declares is not; a declared `__text_signature__`
  is refused. Two more shapes than the review found are closed in it: a text signature
  on a plain function, which `inspect.signature` reads on Python 3.9 to 3.15 (and on
  any callable object from 3.13), and a `__signature__` set on a cache wrapper or a
  `staticmethod` object, which the walk looked through without asking. The
  `recusal-pydantic-ai` difference and the `detached` sentence are stated in the
  changelog.
- Not decided: whether `recusal-pydantic-ai`'s plain gate should bound the depth of
  the arguments it hands to a policy, now that the kernel does not stop them.
- Not decided: whether `detached` and `json_data` should tell a value's type without
  the comparison a metaclass can answer (`type(value) in (...)`). A model's arguments
  are parsed JSON and never of such a class.

- After round eight, a change committed as `837047e` (on top of the rebuilt round-seven
  change, `d4ff8da`) closes the review's findings. The walk
  refuses bound arguments under a doubt where the LAST parameter they would fill has a
  default the tool does not declare, and the doubt stays with the arguments bound after
  the doubted one and with the same arguments further in; one more shape of it than the
  review found is closed (a wrapper between the facade and the function that hands the
  next argument on, under one partial that binds both). A parameter the tool declares
  is not refused, unless a wrapper on the way (one the walk reads or one a decorator holds) takes it by name itself, which ends the
  false refusal on 3.9. Only the interpreter's own weak
  reference type is used. A cache laid out in neither known way is refused outright.
  Seven simplifications the review listed are applied. The two test gaps are pinned,
  and the five lines that were not needed are gone. The sentences are corrected and
  the two costs stated. Reviewed in round nine.
- Simplification 8 was tried and not kept: removing the legacy reading of a method over
  a cache named for a non-function lost the `DeclaredSignature` refusal of a class-level
  `__signature__` and accepted stated-limit holders that run an unjudged default. The
  legacy reading stays.
- Found while trying it, present in 0.15.0, and closed in a change reviewed in round
  nine: a callable object whose class declares `__signature__`, bound as a method
  (by its own `__get__`, by `types.MethodType`, by a `classmethod`, or under a
  `functools.wraps` wrapper used as a method), was read as the signature it declared,
  and a parameter that signature left out ran at its default. The walk now looks at
  what a method binds as it looks at the method. Refused although it runs correctly,
  by decision: a bound object that declares a signature, whatever the signature says,
  among them a method over a cache named for the method that calls such an object.
- Refused although it runs correctly, by decision: a facade whose method passes a value
  of its own in the place of the object
  (`return search(self.tenant, *args, **kwargs)` under `functools.wraps(search)`, the
  first parameter defaulted) has the signature of the facade that keeps the object, and
  the walk reads parameters, not bodies. 0.15.0 accepts it. The changelog, the message
  and the exception say so, with the remedy: register a plain function that names every
  parameter the tool takes and calls the facade.
- A wrapper that takes the object of a method under the same name as the first
  parameter of the function it wraps, and does not hand it on, is read as handing it
  on: the two cannot be told apart from signatures. Stated in the changelog; not fixed.
- The changelog entries for 0.16.0 list what the walk does not find by design, under
  "Not found, by design". Those are stated limits, not fixed.
- Not reviewed: stacks more than three decorators deep. Rounds seven and eight ran
  generated shapes to three deep, with async and generator wrappers.
- **After 0.16.0: what two adapter reviews found open in its walk** (the pull
  request #329, merged; released in 0.17.0).
  The review of `recusal-openai-agents` 0.2.2 and a review of `recusal-pydantic-ai`
  beside 0.16.0 found the same gaps by different routes, each reproduced on 0.16.0
  before it was changed:
  - A `weakref.proxy` on the way was read through as the object it stands for, so what
    the walk tells by type was not told: a cache named again behind it was read by its
    name, a dispatcher with an implementation registered as its base, and the
    `__call__` of a class-based decorator not at all. An object that answers for
    `__wrapped__` without holding one had the same effect: a proxy written in Python,
    and the ordinary class-based decorator that keeps the function in an attribute and
    hands every other attribute on to it with `__getattr__`. Both are refused
    (`WeakProxy`, `ProxiedCallable`), the second although such a decorator runs
    correctly; with `functools.update_wrapper(self, fn)` in its `__init__` it is read.
  - A single-dispatch function with nothing registered was read as its base, and a
    wrapper that registers an implementation on its first use ran it for the call that
    was judged. Refused (`OpenDispatch`), although one nothing is ever registered on
    runs correctly.
  - A held wrapper that takes the tool's parameters in another order was read as
    passing them on. Refused where it takes, in a place an argument passed by position
    can fill, another name than the tool declares there. Under a bound argument (a
    method's receiver, a positional argument of a partial) a leading place named as
    the tool names a parameter is counted as that parameter's, and a place named
    otherwise as the bound argument's.
  - A held wrapper with a parameter of its own was not found where its way to the
    function passed a class-based decorator, a callable object, a `functools.partial`
    that carries a `__wrapped__`, a weak proxy, a cache named again for another
    function, or a second held wrapper. Each is followed.
  - Two reasons were not true: a `DeclaredSignature` said nothing, and gates wrote "a
    `__signature__`" for a `__text_signature__`; and the reason for a bound argument
    said a parameter "runs at a default" where it has none. Both say what holds.
  - Two public functions are added so that an adapter needs no walk of its own beside
    the kernel's: `reached_callables` and `cache_target`. No adapter used them at the
    release of 0.17.0, so `recusal-pydantic-ai` 0.2.0 still refuses the stack the
    changelog names, which the kernel reads; `recusal-pydantic-ai` 0.2.1 uses both
    (see its section below).
  - Pinned by the tests named `test_o_` and `test_p_` in
    [`tests/test_invocation.py`](../tests/test_invocation.py). The changelog entry
    for 0.17.0 lists what is refused although it runs correctly and what is
    still not found.
  - **One round on the change itself**, on its first form (commit `d67e744`). It found
    no tool that 0.16.0 refuses and the change reads, and these, each closed in the
    commit after it and pinned by the tests named `test_v_`:
    - The order rule was wrong under a bound argument. Under a method it took the
      first place of a held wrapper for the receiver's whatever its name, so a held
      `def second(force, sql)` whose decorator keeps the receiver was read and ran
      swapped, and the same decorator over `def second(sql, force)` was refused for a
      place that wrapper does not take. The rule above is the corrected one.
    - A held wrapper reached two ways, with another count of bound arguments each,
      was judged for the first way alone, so an attribute nothing calls could hide a
      parameter of the wrapper's own. It is judged for each way.
    - Read by 0.16.0 too, and closed: an object whose `__class__` shows a function, a
      method or a partial it is not; a subclass of `functools.partial` with a
      `__call__` of its own; a cache whose `__wrapped__` is None or deleted. And two
      exceptions that were no refusal: the `ReferenceError` of a proxy whose object is
      gone, and whatever a `__getattr__` raised for `__wrapped__`.
    - Refused although it ran correctly, and read again: a class-based decorator with
      some hundreds of plain attributes, a wrapper that holds hundreds of harmless
      callable objects (the search stopped at 512 values of any kind), and a held
      proxy of a partial or of a bound method the walk had read.
    - Sentences that were not true of the code, in the changelog, in this log and on
      the `recusal-openai-agents` page: corrected.
  - **A confirmation pass on the corrected change** (commit `9516c7f`), again a review
    of the change by the project and not one from outside it. It changed no behaviour:
    what it found is sentences and stated limits, corrected in the commit after it,
    which differs from `9516c7f` in `recusal/invocation.py` by docstrings and comments
    alone. The counts below are the pass's own report; its scripts are not in the
    repository.
    - What it ran again: the probes of the first pass, unchanged; and its sweep of
      generated stacks, 979,496 of them, compared three ways. Refused by 0.16.0 and
      read now: 0. Read again since the first form of the change: 6,266 stacks, in the
      two classes that were meant to be (a held wrapper in the tool's own order under
      a bound argument, and a held proxy of a partial or a method the walk stood on),
      none of them misrunning because of it. Accepted while a call misruns: 733 stacks
      of one stated class (a proxy that forwards a call and names nothing as
      `__wrapped__`, over a `functools.partial`), accepted by 0.16.0 too. It made
      25,620 calls of the public functions on callables whose hooks raise: none raised
      anything outside `DeclaredSignature`, `TypeError` and `ValueError`. It read
      library objects in four configurations of `wrapt` (1.17.2 and 2.5.2, each in its
      C and its Python build) and found one verdict change beyond those the changelog
      stated, the first item below.
    - What it found, each now stated in the changelog and the docstrings, and pinned
      where a test can hold it (`test_w_`): the list of what is refused although it
      runs correctly left out an object that shows another class, holds a `__wrapped__`
      of its own and names its parameters in its own `__call__` (a subclass of
      `wrapt.CallableObjectProxy`; refused in three of the four configurations, read
      in the Python build of 2.5.2); the name rule for a bound place reads two shapes
      that run otherwise, a holder that hands its receiver on to a wrapper whose
      leading place is named like a parameter of the tool, and a held wrapper with a
      required parameter of its own in the leading place; the bound of 16,384
      callables is on one search and not on a walk, which has no ceiling (it measured
      10, 40 and 160 callable attributes over one shared graph of 16,000 objects at
      0.75 s, 3.1 s and 12.2 s); a proxy whose object is gone is a `WeakProxy` as the
      tool and under a wrapper, and a plain `ValueError` as the function of a partial
      or of a method; three `__class__` properties written to deceive are still read,
      as in 0.16.0, because the walk's other type tests believe `__class__`; and any
      `Exception` raised while the walk reads, a fault of the kernel's own included,
      is reported as a `ValueError` that names the callable's hooks.
    - What it did not cover: Python 3.9 to 3.11, the free-threaded build, threads,
      the paths where the checks are off, the adapters' tests and messages, any corpus
      of real method decorators, depths four and five other than by sampling, more
      than one base signature, `skip` parameters, Django's lazy objects, and wrappers
      a C extension builds other than those of `wrapt`.
  - The generated stacks of the `recusal-openai-agents` review, and the three-layer
    stacks of the review of the change, were run again beside the corrected change;
    the scripts are not in the repository, so no count is stated here.
  - Still open: a wrapper held where no instance dictionary shows it (a slot, a wrapper
    a C extension builds), by an object that is not callable, in a container, in a
    class attribute or as an argument a `functools.partial` binds; a second wrapper
    that names nothing as `__wrapped__`; a wrapper built on first use; and the
    `__call__` of a held callable object that names nothing.
- **After 0.17.0: what two adapter reviews found in its walk and its messages** (merged
  from the pull request [#336](https://github.com/philpaz/recusal/pull/336) and released
  in `recusal` 0.17.1). The review of
  `recusal-openai-agents` 0.2.3 and that of `recusal-pydantic-ai` 0.2.1, each beside
  `recusal` 0.17.0, reproduced each of these on 0.17.0; the pull request reduces each to
  a test without any framework:
  - A doubt about a bound argument was taken for settled by a reason that holds for a
    call by keyword alone. A facade that exposes a module function as a method and
    drops its object, under a wrapper that names the object `self` where the function
    names that place `database`, was read because `database` has no default, so a call
    by keyword that kept the object fails. A framework that hands every declared
    parameter in by position ran `execute(database='SELECT 1', sql='DELETE FROM
    audit_log', note='')` for judged `sql='SELECT 1'`, `note='DELETE FROM
    audit_log'`. The change refuses it unless the tool declares no parameter an
    argument passed by position can fill, and refuses the same shape in a wrapper a
    decorator holds. Refused although they run correctly: wrappers that take the bound
    argument under another name and do hand it on, listed in the changelog.
  - The same facade where it takes its object in `*args`, or under the name the
    function has for that place, runs shifted the same way and is still read: no name
    is in doubt, and the shape is that of every method decorator that hands its
    receiver on. Stated in the changelog, not closed.
  - A cache named again over a wrapper that names the receiver `self` and drops it
    (found by the `recusal-pydantic-ai` review) is that stated shape in the kernel,
    which reads it alike with the cache and without; the adapter's own stricter rule
    did not see the cache, and is being changed in the adapter.
  - The advice in the kernel's own refusal messages reopened the gap: "register a plain
    function that calls it", followed literally, gives a tool a gate reads by its
    parameters alone, and both reviews ran the refused hazard through one. The change
    rewrites every piece of advice to a remedy that removes the cause, each built and
    checked by a test.
  - Pinned by the tests named `test_x_` in
    [`tests/test_invocation.py`](../tests/test_invocation.py).
  - **One review of the change itself**, at commit `278aa47`, again a review by the
    project and not one from outside it. It found nothing 0.17.0 refuses that the change
    reads, and no class changed for a tool both refuse. It found three ways through,
    each closed in the commit after it and pinned by the tests named `test_y_`: a helper
    held under the module's own idiom `functools.wraps(f)(functools.partial(helper, f))`
    was not judged; a held wrapper whose chain of `__wrapped__` comes back on itself was
    read as reaching nothing; and the follower of a held wrapper's way gave up without
    refusing at its bound. It asked for two limits to be stated plainly, a held wrapper
    written without `functools.wraps` and a method decorator that forgets to pass `self`
    on, and for the advice to stop suggesting a `functools.partial`, which
    `unsupported_signature` refuses. Each is in the changelog entry.
- **After 0.17.1: a held wrapper named for what the walk does not read** (merged from
  the pull request [#342](https://github.com/philpaz/recusal/pull/342), released in
  `recusal` 0.17.2). The design work for the next minor release
  found it, and reproduced it on 0.17.1 without any framework:
  - The held rule judged a held value only where it led, by identity, to a callable the
    walk read. A decorator that calls a held `functools.wraps(Other().fetch)` wrapper with
    a `dry_run=False` of its own, in place of the function, was read, and a call ran
    `dry_run=False` with nothing judged. `recusal-google-adk` 0.2.2 had found and dropped
    the same condition in its own copy of the look.
  - The change judges a held value that names a `__wrapped__` whatever that names, and
    passes over what the walk itself stands on or steps through, so ordinary stacked
    decorators are read as before. The same condition decided whether a held cache
    whose function cannot be told is refused, and whether what a held wrapper holds is
    searched in turn; each now follows the new rule. A held single-dispatch function
    stays on the rule of 0.17.1: it always names its base as `__wrapped__`. The names a wrapper's code refers to were read 32 functions deep and the rest
    skipped; the held search now refuses there. What only the new rule refuses is raised
    after every refusal 0.17.1 makes, so a tool 0.17.1 refused keeps its class and
    reason.
  - Refused although they run correctly, listed in the changelog: a decorator that
    names an unrelated `functools.wraps` helper with a parameter of its own and only
    calls it with values of its own, and one that calls such a helper in place of the
    function, handing it the function and the tool's arguments. Still read, and
    stated: a held wrapper that names nothing as `__wrapped__` (its `__wrapped__` on
    its class, a property or a slot included), also under a `functools.lru_cache`, and
    a held single-dispatch function that reaches nothing the walk read and whose base
    is not itself a `functools.wraps` wrapper the rule judges.
  - Checked by a differential of generated decorator stacks against 0.17.1, in separate
    processes, each called by position and by keyword; the script is not in the
    repository, so no count is stated here. Three tests of
    [`tests/test_invocation.py`](../tests/test_invocation.py) that pinned a held shape as
    read now pin it as refused, each where the new verdict is the rule's: a held wrapper
    of an equal but other callable, a wrapper of another function named as a global,
    and a class-based decorator whose `__call__` names a wrapper of another function. One adapter test changes the same way:
    `test_a_helper_a_body_only_names_is_refused_and_the_remedy_is_read` in
    [`tests/test_google_adk_gate.py`](../tests/test_google_adk_gate.py), since the kernel
    now refuses one of the two remedies the `recusal-google-adk` 0.2.2 page gives for
    that row (the page is not changed by this release). Pinned by the tests named
    `test_z_` in [`tests/test_invocation.py`](../tests/test_invocation.py).
  - **One review of the change itself**, at commit `9e4dcc6`, again a review by the
    project and not one from outside it. It found the way closed, nothing 0.17.1
    refuses read, every bound refusing, and ordinary decorators read. It asked for one
    verdict to be taken back: a decorator that hands the tool's result to a
    `functools.singledispatch` serializer was refused, while a plain `def to_json(obj)`
    in its place is read, and a held dispatcher called in place of the function can do
    no more than a plain held helper, which is already a stated limit; a held
    single-dispatch function is judged as 0.17.1 judged it now. It asked for three
    sentences of the changelog to be completed: a `__wrapped__` kept on the class, by a
    property or in `__slots__` names nothing, so such a held wrapper is read; a helper
    called in place of the function with the function and the tool's arguments
    (`inner(fn, *a, **k)`) is refused although it runs correctly; and a held wrapper
    that names nothing misruns with no cache over it too.
- **0.18.0, the kernel part** (merged from the pull request
  [#345](https://github.com/philpaz/recusal/pull/345), released in `recusal` 0.18.0). The rules each adapter asked of a tool in a copy of its own, beside the walk (a
  bound object past a wrapper, a positional `functools.partial` over a wrapper, a
  receiver's place under another name, a wrapper's kinds, order and defaults, a held
  `functools.wraps` wrapper that takes a bound argument's place), are asked once, as
  their union, by `judge_tool`, at the call style a framework passes the judged values
  in; `judged_parameters` gives the values a judged call runs with, and
  `refusal_reason` the reason for every refusal. The existing functions keep their
  verdicts and classes; one text of their messages changes, the advice of a
  `BoundArgumentKept`, which now says where taking the argument under the function's
  name removes the cause. Checked by a differential of generated decorator stacks
  against 0.17.2, and by each of the four adapters that carry such rules today
  (`recusal-pydantic-ai`, `recusal-google-adk`, `recusal-openai`,
  `recusal-openai-agents`) run beside `judge_tool` on the same stacks and on its own
  test file; the scripts are not in the repository, so no count is stated here. The
  shared table of shapes is
  [`tests/conformance/shapes.py`](../tests/conformance/shapes.py); the scan of adapter
  sources is [`tests/test_adapter_boundary.py`](../tests/test_adapter_boundary.py). Not
  in this part: the adapter layer of the conformance suite, which drives the rows that
  are read through each route's real entry point and so checks the call style and the
  leading arguments each route passes; it must land with the first adapter's move to
  `judge_tool`. Until then the registry's call styles are read by nothing.
  - **The review of the pull request**, by the project, found the boundary scan blind to
    aliases, built names, `.kind` read before a comparison and the kernel's private names
    read as attributes; the reason past the held bound advising what its helpers already
    did; Python's words for a `functools.partial` that binds what its function does not
    take, with the values it binds, passed on in a refusal by the walk and by
    `judge_tool`; and `judged_parameters` judging otherwise than `judge_tool` and
    reading the signature a second time. Each is closed in 0.18.0 and held by a test.
    A second review by the project, of the change as closed, stated one residual: a
    `ValueError` or `TypeError` of a subclass that a callable's own code raises keeps its
    words through the existing functions, and `judge_tool` and `refusal_reason` convert
    it; the changelog entry says so.

**Where you can help.**

- Read `own_parameters`, `_next_callables` and `reached_parameters` in
  [`recusal/invocation.py`](../recusal/invocation.py) and tell us a callable they read
  wrongly.
- Hand `recusal.invocation.unsupported_signature` a tool wrapped the way your code wraps
  tools, with the decorators of the libraries you use, and report an answer that is
  wrong.
- Read the "Not found, by design" lists in the changelog entries for 0.16.0, and "Still
  not found, by design" in the kernel entry for 0.17.0, and say which of those
  shapes exist in real code you know.
- Read "Refused although it runs correctly" in the entry for 0.17.2 and tell us whether
  a decorator you use names or calls a decorated helper that way.

## The Codex CLI hook (in `recusal`)

**Where it stands.** Released in 0.20.0 (Beta), review continuing. The hook is a mode of the
kernel's own gate (`recusal/codex.py`), installed with `python -m recusal init --host codex`
and checked with `python -m recusal doctor --host codex`. It came in with the pull request
[#398](https://github.com/philpaz/recusal/pull/398) (refs
[#290](https://github.com/philpaz/recusal/issues/290)). Codex's hook contract was read from its
source at the release tag `rust-v0.174.0`. One live Codex session ran the hook on 2026-12-06,
on the code before 0.20.0 (the README's Codex status gives what it showed). The README's
Works with row says Released (Beta), review continuing: issue 290 asks for review rounds until
one finds nothing; round twenty-seven found no blocker but changed the documentation, and the
first run on Linux and macOS after it fixed three findings. Every round below was a pass over the branch by a
reviewer working from the code, and each fixed finding is pinned by a test in
`tests/test_codex_review*.py`. Each fix's test was also run against the code with the fix taken
back out, and failed.

**The rounds.** Commits are on the branch `codex-hook`.

- **Round one** (2026-12-04, commit `46d6a0e`). The gate now starts its interpreter with `-I`.
  Interactive sessions, `hooks.json` read the way Codex reads it, writes into `site-packages`,
  and `CODEX_HOME` were all fixed.
- **Round two** (2026-12-04, commit `9b2b829`). Fixed: the `.codex` control folder, a quoted
  `cd`, `CODEX_HOME` set by a variable, a child Codex started with hooks off, `pyvenv.cfg`, the
  gate's own interpreter, the session reader, and the doctor reading `config.toml`.
- **Round three** (2026-12-04, commits `f31e11c`, `2ae7a2e`).
  - A protected working folder, PowerShell aliases and 8.3 short names, wildcards, more
    hooks-off forms, Codex profile configs, `zshenv`, and linked worktrees.
  - `hooks.json` is now read against Codex's own serde types.
- **Round four** (2026-12-04, commit `09d8c27`).
  - Paths with `.` and `..`, NTFS stream names and cmd's `^` escape.
  - `CODEX_HOME` and project names spelled other ways, and login files.
  - The session check reads quoting, substitutions and heredocs, and refuses what it nests too
    deep to read.
- **Round five** (2026-12-04, commit `0bb75f4`).
  - A `..` after a shell operator keeps the name before it.
  - The session check reads assignments, arithmetic, `$'...'`, heredoc words, case arms,
    functions and PowerShell's grammar.
- **Round six** (2026-12-04, commit `47fdb25`).
  - The terminal under any file descriptor, and a pager after a pipe.
  - PowerShell statement forms, and `HOME` set before a Codex.
  - A process substitution is read, not assumed.
- **Round seven** (2026-12-05, commit `bc85f67`).
  - Shell startup files are protected, and Codex is recognised under its package names.
  - ANSI-C escapes are decoded, and console names are read.
- **Round eight** (2026-12-05, commit `25b99a0`).
  - `$PROFILE`, cmd's AutoRun and `/etc/profile.d` are protected.
  - A redirection writes only its target, and brace expansion is read.
- **Round nine** (2026-12-05, commit `be2668c`). A redirection in a line naming a protected path is
  a write again, as on `main`. `HOME` by every setter, and `CODEX_HOME` in its other spellings.
- **Round ten** (2026-12-05, commit `19139e7`). A decoded `$'...'` and a folded `..` are read
  beside the line as written, never in its place. `main`'s rulings are pinned for both shell
  families.
- **Round eleven** (2026-12-05, commit `7f31000`). cmd.exe's caret is read beside `main`'s
  readings. Wildcards are read within a budget of entries, keeping only the names that matter.
- **Round twelve** (2026-12-05, commit `8ace880`).
  - `main`'s rulings are pinned by `tools/pin_main_rulings.py`.
  - Wildcards with quotes and bash classes are read, and so is every name a wildcard reaches,
    its link name too.
- **Round thirteen** (2026-12-05, commit `d40dc88`).
  - PowerShell wildcards reach dot folders, and `site-packages` and `dist-packages` are control
    folders.
  - A network path written long is never read.
- **Round fourteen** (2026-12-05, commit `f6c8cbc`).
  - `apply_patch` is a write verb wherever it is named.
  - Every word of a change of folder is read, and dot names match as the running shell reads
    them.
- **Round fifteen** (2026-12-05, commit `2965af3`). The `\??\` spelling of a path, a volume by its
  own name, and bash's and zsh's dot switches.
- **Round sixteen** (2026-12-05, commit `f4ab11d`). A wildcard word is read again with the
  escapes a shell drops removed.
- **Round seventeen** (2026-12-05, commit `9bbd05c`).
  - The quote-joined reading is kept beside the loose one.
  - Read: bash's extglob, zsh's patterns, and the escapes of cmd, fish and PowerShell 7.
- **Round eighteen** (2026-12-05, commit `d54a99c`).
  - Each reading is judged on its own.
  - Read: PowerShell's bound values and lists, `**`, bash's equivalence classes and
    `nocaseglob`.
  - A loop's body is read for each item.
- **Round nineteen** (2026-12-05, commit `617e2a1`). One budget and one deadline for every reading
  of a line. Loops are read in more forms.
- **Round twenty** (2026-12-05, commit `df349e2`). A loop reads as one copy of the line per item,
  capped at 256 copies and refused past the cap. Added: cmd's `for /r`.
- **Round twenty-one** (2026-12-05, commit `a380da8`). Judging every reading is timed and refused
  past 30 seconds. The force-push pattern no longer backtracks.
- **Round twenty-two** (2026-12-05, commit `2cee711`). The gate process refuses a call it has not
  judged in 45 seconds and ends, inside Codex's 60-second limit. One clock covers every command
  value of a call.
- **Round twenty-three** (2026-12-05, commit `dacda66`). Bash patterns are matched without
  backtracking, and parameter forms are worked out as bash 5.2 does. The gate's time covers the
  audit record.
- **Round twenty-four** (2026-12-05, commit `de66081`).
  - A value too long to judge is read no further.
  - `${f////x}` and case conversion outside ASCII are worked out as bash does.
  - Patterns bash 5.2 reads in ways no single rule gives are refused.
- **Round twenty-five** (2026-12-05, commit `8055a2e`).
  - Ranges past ASCII are refused.
  - Read: `nocasematch`, `globasciiranges` and `extglob`.
  - Quoted pattern parts are read as letters.
- **Round twenty-six** (2026-12-05, commits `ca2f756`, `c6ee929`).
  - Replacing forms are worked out both with and without `nocasematch`, folded as bash folds.
  - Ranges on letters past U+00FF are refused.
  - A `$'...'` string with an escaped quote is read as one quoted string.
- **Round twenty-seven** (2026-12-05) found no blocker. Its one change is documentation, in
  commit `ceee4af`: a `shopt` whose name is built at run time is not seen.
- **The first run on Linux and macOS** (2026-12-05, commits `7fd765b`, `3842844`, `cbaac72`).
  - A venv's `bin/python` is a link to an interpreter outside the project. Because the link
    itself is in the project, the interpreter warning now reads the path as written.
  - A name the system will not resolve (`/proc/<pid>/fd/0`) is refused by rule, not by an
    error.
  - The hook gives an in-process caller its working folder back.

**What the hook cannot see**, as the README's Codex section states:
- Codex channels that never reach the hook: input written to a running shell (`write_stdin`),
  code-mode cells, tool search, hosted web search, and a hook Codex does not trust.
- A name built at run time, or a tool that unpacks files (`git apply`, `tar`, `unzip`).
- A loop item that is a wildcard is worked out as written and as each name it matches in the
  folder that looks like part of a protected path, not as every name bash would match it to
  (`for f in s*; do cp x ${f/src/.codex}/hooks.json; done` is not refused).
- A variable the line never sets, read as empty inside a path (`> .codex/${u}hooks.json`); a
  replacing form on a variable set empty (`u=; > ${u/#/.codex}/hooks.json`); a loop inside a
  loop whose items come from the outer loop's.
- A Codex the agent starts in another folder (`codex -C`), when the hook is installed for the
  project. `--scope user` covers it.

**What it refuses that the line alone would pass.** On Windows, `*` is read as PowerShell reads
it, reaching dot folders, so a bash line such as `(cd */ && npm install)` is refused there.

Not covered yet: Codex releases other than 0.174.0, and live Codex sessions beyond the one on 2026-12-06 (Windows).

## `recusal-crewai`

**Where it stands.** `recusal-crewai` 0.2.2 is released (tag `recusal-crewai-v0.2.2`,
2026-11-23); the fixes of its review are in 0.2.1 (tag `recusal-crewai-v0.2.1`,
2026-11-20), and 0.2.2 raised the CrewAI floor. 0.2.3 is released (tag
`recusal-crewai-v0.2.3`, 2026-11-28) and requires `recusal` 0.17.2. It is not a review round: it asks the
kernel's walk of every tool and refuses the call on any exception that walk raises, gives
every refusal of the walk a reason of its own, and its package page states what that walk
refuses, what it refuses that runs correctly and what it still reads (the changelog entry
for 0.2.3, under Unreleased). It is tested with the versions in
[`adapters/crewai/tested-with.txt`](../adapters/crewai/tested-with.txt).
[Package](../adapters/crewai/README.md).

**The rounds.** The commits name the fifth to the ninth review. The fixes of the reviews
before the fifth are in one commit. All are in the changelog entry for 0.2.1.

- **Before the fifth review** (commit `47ba412`, 2026-11-19). CrewAI finds a tool by its
  normalised name in more than one place, and the places disagree when two tools
  normalise alike: the policy judged one tool's arguments while another tool ran with
  its own defaults. The gate now reads, in the CrewAI function about to run the tool,
  which tool that is, and refuses a call it cannot tie to it. Two earlier attempts were
  each broken by the next review and were never released.
- **Fifth review** (commit `a0b57ec`). A hook that replaces the argument dict had its
  replacement judged while CrewAI ran its own dict. Refused on every route. A declared
  `__signature__` further down a callable is refused. The tests of this round are under
  the comment "round five" in [`tests/test_crewai_gate.py`](../tests/test_crewai_gate.py).
- **Sixth review** (commit `e40ffd8`). A hook that points the context at another tool had
  that tool judged while CrewAI ran the one it selected. A `(*args, **kwargs)` tracer
  around a `_run` hid a default the schema omits. Both refused.
- **Seventh review** (commit `a50abbf`). Two refusals without cause: a default that is
  not a valid value of its own type (`limit: int = None`), and a `wrapt` wrapper around
  CrewAI's hook entry, which made the gate refuse every call. Both run judged now.
- **Eighth review** (commit `c6aaf75`). A tracer behind a `functools.partial` or a
  callable object's `__call__` hid the wrapped function's defaults. The gate now follows
  every callable a call reaches. A default must be of the exact JSON types.
- **Ninth review** (commit `5db2d7c`). CrewAI validates the arguments once more after the
  gate. The gate now judges arguments only when validating them again gives them back
  exactly, and refuses a schema whose validation would change them.
- **After the ninth** (commit `fd18711`). Documentation only: which MCP tools are refused,
  and where an error raised by a hook is outside the gate.
- **0.2.3, beside `recusal` 0.17.2** (no new review round). The project's own work while
  0.2.3 was prepared, each shape with a real tool through a real `Crew` on both routes,
  beside 0.17.2 and, for 0.2.2, beside 0.15.1 and 0.17.2:
  - Found while 0.2.3 was prepared, on main after 0.2.2 (not released): the gate asked
    the kernel's walk but let every exception of it but four classes through
    (`except Exception: return None`). A weak proxy of a cache named again over a wrapper
    with a parameter of its own, and a `__text_signature__` over a parameter the schema
    omits, each ran `skip_review=True` unjudged. Every exception the walk raises now
    refuses the call. Held by
    `test_the_code_on_main_after_0_2_2_let_two_of_these_run_unjudged`.
  - Closed by the floor: 0.2.2 asks no walk of the kernel's, and beside 0.17.2 it gated a
    tool of each refusal class of the walk, most of which ran a value no policy judged.
    Held by `test_each_refusal_of_the_kernels_walk_through_a_real_crew` in `TestKernel0172`
    in [`tests/test_crewai_gate.py`](../tests/test_crewai_gate.py).
  - CrewAI calls a tool by keyword (`self.func(**parsed_args, **kwargs)` in
    `CrewStructuredTool.invoke`, `tool_func(**args_dict)` on the native routes). So the
    shapes the kernel refuses because a call by position would run shifted fail under
    CrewAI when they keep the object, and run correctly when they hand it on.
  - The reasons. The advice to call the refused function from a plain function and give
    the tool that is gone from the reasons and the page: the gate reads a plain
    function's parameters and never its body. Every refusal of the walk has a reason of
    its own, and the advice of each, followed on a real tool, is gated and runs as judged
    or is refused for a second cause. The kernel's advice to take a bound argument under
    the name the function has for it and hand it on by position, followed where another
    decorator drops the object, gives a tool that is gated and whose call CrewAI fails
    with `TypeError`; the two reasons that quote that advice say so before it.
  - Refused although they run correctly, new in 0.2.3: the package page lists each with
    what to write instead, each held by
    `test_refused_although_correct_beside_the_kernel_of_0_17_2`.

**Open items.**

- No open finding of a review is recorded in the repository for this package.
- The package still carries its own copy of the walk (`_reached_parameters` in
  [`_gate.py`](../adapters/crewai/src/recusal_crewai/_gate.py)). From 0.2.3 it also asks
  the kernel's walk of every tool, holds every level that walk returns to the schema, and
  refuses the call on any exception that walk raises; the floor is `recusal` 0.17.2.
- Stated on the package page from 0.2.3, each held by a test named `test_open_`: a
  decorator that holds a plain inner function with a parameter of its own, which names
  nothing as `__wrapped__`, plain or under a `functools.lru_cache` (that parameter runs at
  its default, unjudged), and a decorator that drops a method's object over a function
  whose first parameter has a default (that parameter runs at its default, unjudged;
  with no default, a wrapper that passes the rest on as it received them makes CrewAI's
  call raise `TypeError`). The kernel's entries for 0.16.0 and 0.17.2 state these as
  read. Found by the review at `d642634`, and stated too: a decorator on a `BaseTool`'s
  `_run` that restates the parameters and passes them on by position without `self`
  (`def w(self, account, amount=7): return f(account, amount)`), keyword-only or held
  by a pass-through `outer(*a, **k)`, runs each value one place off (judged
  `{'account': 'ACCT', 'amount': 55}`, it ran `self='ACCT'`, `account=55`, `amount=7`).
- An MCP tool with an `enum` parameter is refused on every call, because CrewAI builds
  the parameter as a `Literal`. The README says so.

**Where you can help.**

- Review `_calling_site` and `_identity_problem` in `_gate.py`. They read CrewAI's own
  functions to find the tool about to run, and tests pin each local variable and
  attribute they read there.
- Review `_kernel_refusal` and `_walk_reason` in `_gate.py`, and decorate a tool the ways
  your application does.
- Run the adapter's tests against a CrewAI release newer than the pinned one and report
  what fails.
- The scripts of this package's review are not in the repository, so it has no section in
  [REVIEW.md](REVIEW.md). Writing a mutation script for `_gate.py`, as
  [`tools/review/openai/mutate.py`](../tools/review/openai/mutate.py) does for
  `recusal-openai`, would give it one.

## `recusal-google-adk`

**Where it stands.** `recusal-google-adk` 0.2.1 is released (tag
`recusal-google-adk-v0.2.1`, 2026-11-22). Its gate is the one 0.2.0 shipped (tag
`recusal-google-adk-v0.2.0`, 2026-11-21): 0.2.1 adds annotations only. 0.2.2 is released
(tag `recusal-google-adk-v0.2.2`, 2026-11-28) and requires `recusal` 0.17.1. It was not a
review round: it adds rules of the gate's own (the two `recusal-pydantic-ai` has, for a
method's object past a wrapper that names its parameters and for a wrapper that takes a
parameter under another kind than the function's, and one for a held wrapper that names
a method's object), gives every refusal of the
kernel's walk a reason of its own, and its package page states what that walk refuses, what it
refuses that runs correctly and what it still reads (the changelog entry for 0.2.2, under
Unreleased). It is tested with the versions in
[`adapters/google-adk/tested-with.txt`](../adapters/google-adk/tested-with.txt).
[Package](../adapters/google-adk/README.md).

**0.2.3.** `recusal-google-adk` 0.2.3 requires `recusal` 0.18.0 and is the first
adapter moved to the kernel's one reading of a tool (`judged_parameters`,
`refusal_reason`); it is released (tag
`recusal-google-adk-v0.2.3`, 2026-11-29). It is not a review round.
The change as first prepared (commit `4805c82`) had one review, which found a tool
0.2.2 refused that the change allowed (a `None` default left for Python to fill under a
wrapper that restates the parameter with no default), a tool newly refused that the
page did not list (a fixed signature that leaves a parameter out), a tool for which the
wiring the gate hands the kernel was untrue (a positional-only context, which the ADK
passes by position), a comparison that never ran in CI, and three sentences that were
not true. A second review, of the change with those answered (commit `45d05d0`),
found no tool that 0.2.2 refused read, no value run that the policy did not see
outside a wrapper's own body, and no leak, and found the page incomplete: three tools newly refused that it did not list (a
wrapper that restates the parameters in another order, and two decorators that take
the ADK's context by name), a third cost of writing every `None` default (a
confirmation callable that does not take every parameter of the tool), a body that
tells a parameter left out from a `None`, and two forms the boundary scan missed.
A third review, of the change with those answered (commit `f0fe584`), found the same
criteria to hold and the context decorators still listed shape by shape, with two more
shapes unlisted (a decorator that takes a context the function does not take, and one
that takes it first and hands it on); a held class-based wrapper refused over a plain
function too, under a class-based decorator; five tests and the differential's tests
part that failed with the ADK's argument validation switched on in the environment;
and three sentences that said more than was so. The page now states the context
decorators as one family, and the differential runs that family in full for
`tool_context` and counts as a finding a tool of it that is not as the page says. A
fourth review, of the change with those answered (commit `dbd4258`), found the family
statement to take in a wrapper that restates the whole signature, the same refusals
for `input_stream` unlisted, and one broken sentence here. A check of the change with
those answered (commit `b0c07fd`) found restating wrappers that take the context
otherwise than the function newly refused and unlisted, and three sentences that said
more than was so. Each is answered in the changelog entry for 0.2.3, under
Unreleased; the change as it
stands has not been reviewed. What was checked while it was prepared is in
that entry: the adapter layer of the reading conformance suite
([`tests/test_reading_conformance_google_adk.py`](../tests/test_reading_conformance_google_adk.py))
and a differential against the released 0.2.2
([`tools/differential/google_adk.py`](../tools/differential/google_adk.py)).

Left for the kernel, and not done: its rule for a wrapper's default refuses a default
that is not the function's own and reads a wrapper that restates a parameter with no
default at all, and it holds no default of a held wrapper to the function's, so the
default `judged_parameters` gives is not the one every callable a call reaches would
fill. `recusal-google-adk` 0.2.3 therefore writes every judged default into the call,
which costs a `None` default whose type does not admit `None` (the changelog entry
says what). A kernel that refused both would let an adapter leave a default out again.
And a held class-based wrapper with a `staticmethod` `__call__` and a parameter of its
own is refused on a method and read over a plain function. For a framework that calls
by keyword, the kernel's rule for a parameter taken under another kind and its rule
for a wrapper that names a parameter and also forwards hold for a name in `skip` too,
one the framework fills itself by keyword: a decorator that takes the ADK's
`tool_context` as a keyword-only parameter, or names it with a default and forwards
the rest, is refused although it runs correctly, where 0.2.2's own rule left such
names out. The kernel could leave them out for that call style; it does not, and
nothing of the kernel is changed here.

Worded by the adapter, and disclosed: two refusals for a tool are this gate's own
texts and not `refusal_reason`'s, since each is about the ADK and not about what a
call reaches. "the ADK's own validation refuses None for ...; declare the parameter
Optional" (0.2.2's text, kept), and the refusal of a parameter the ADK fills that the
tool takes as a positional-only one ("Make it a parameter a keyword can fill"). The
second rests on an inference and not on a reading: the function the ADK calls is not
the tool's own (`FunctionTool._get_compatible_func`) only where the function has a
positional-only parameter. The package page says both.

**The rounds.** The commits name six reviews and two confirming rounds, and the tests in
[`tests/test_google_adk_gate.py`](../tests/test_google_adk_gate.py) carry the same labels
in their docstrings ("Review round 1" to "Review round 6", "Confirming round"). All are
in the changelog entry for 0.2.0.

- **The findings recorded on 2026-11-19** (commit `77c3fb2`). Tools the model provider
  runs on its own side never reach a callback, and the gate accepted them. A
  `FunctionTool` subclass could change the arguments after the policy judged them. Every
  `AgentTool` call was refused. Fixed: default-deny on tool kinds, the tool's run path
  held to `FunctionTool`'s own, a plain `AgentTool` judged.
- **First review** (commit `2ff9a03`). Under `RecusalPlugin` with
  `include_plugins=False`, a sub-agent's calls ran unjudged. An `AgentTool` call is now
  judged only when the sub-agent's own calls are judged too.
- **Second review** (commit `af3e42e`). A plugin is handed tool calls only, so a `task`
  delegation and a `code_executor` ran with no policy asked. The plugin now checks every
  agent a run can reach before the run starts.
- **Third review** (commit `eb409fd`). A continued session can start at a sub-agent, so
  the run check now walks the tree from its root. A run whose `RunConfig` sets
  `support_cfc` is refused.
- **Fourth review** (commit `bed63f0`). Judging the `set_model_response` call guarded
  nothing, because the model can give the same answer as plain text that no callback
  sees. An agent's answer is its output and is not judged. The README says so.
- **Fifth review** (commit `5861cd9`). With the ADK's argument validation off, its
  default, the policy judged the model's raw text while the function ran converted
  values. The gate now validates the arguments itself. A model object that turns on the
  provider's own web search is refused.
- **Sixth review** (commit `bb833ce`). A refusal without cause: a parameter whose default
  is `None` failed the gate's validation, so every call to such a tool was refused. It
  is judged as `None` now.
- **Confirming round** (commit `0b0cc58`). A `None` default left for Python to fill ran as
  whatever a wrapper declared for the same parameter. It is left out only when every
  callable that names the parameter declares `None`.
- **Second confirming round** (commit `dc5a365`). The provider web plugin was found as a
  list and not as a tuple. Fixed, with wording in the README.

- **0.2.2, beside `recusal` 0.17.1** (no new review round). Run by the project while
  0.2.2 was prepared, each shape with a real tool through a real agent, beside 0.17.1 and,
  for 0.2.1, beside 0.15.1:
  - Closed by the walks of 0.16.0 to 0.17.1, each gated by 0.2.1 beside 0.15.1 with a
    value no policy judged: a decorator that holds a second wrapper with a parameter of
    its own, and such a wrapper under a `functools.wraps(f)(functools.partial(helper,
    f))` decorator or a `functools.lru_cache` named again. Held by
    `test_closed_a_wrapper_with_a_parameter_of_its_own_that_0_2_1_ran`.
  - The ADK calls a tool by keyword (`target(**kwargs)`, in
    `google/adk/utils/_sync_runner.py`). So the shapes the kernel refuses in 0.17.1
    because a call by position would run shifted fail under the ADK when they keep the
    object, and run correctly when they hand it on: refused although they run correctly,
    or changing nothing that runs.
  - The reasons. Advice on main after 0.2.1, unreleased, to call the decorated function
    from a plain function and register that one is gone: the gate reads a plain
    function's parameters and never its body. Every refusal of the walk has a reason of
    its own, and the advice of each, followed on a real tool, is gated and runs as
    judged. Found while 0.2.2 was prepared: the kernel's advice to take a bound argument
    under the name the function has for it and hand it on by position, followed where
    another wrapper on the way keeps the object, gives a tool that is gated and raises
    `TypeError` under the ADK (and runs one place off by position). The two reasons that
    quote that advice say so before it; `TestReasonAdvice` holds both cases.
  - Refused although they run correctly, newly beside 0.16.0 to 0.17.1: the package page
    lists each under the release that refuses it, each held by
    `test_refused_although_correct_beside_the_kernels_of_0_16_0_to_0_17_1`.

**Open items.**

- No open finding of a review is recorded in the repository for this package, and no
  round after the second confirming round is.
- Stated on the package page from 0.2.2, each held by a test named `test_open_`: a method
  decorator that forgets to pass the object on (gated; the ADK's call raises `TypeError`),
  the same where the place it leaves has a default (that parameter runs at its default,
  unjudged), a held wrapper without `functools.wraps` that takes the object under another
  name and drops it, and a held wrapper the kernel's walk does not find. The kernel's
  entries for 0.17.0 and 0.17.1 state each as read.
- Closed while 0.2.2 was prepared, by the rule `recusal-pydantic-ai` has for the object of
  a bound method: a method decorator that names the method's parameters and passes them
  on by position without the object (`def wrapper(self, table, limit=10): return
  fn(table, limit)`) ran shifted under the ADK's call by keyword too, and is refused
  where a parameter with a default could fill the gap. Held by
  `test_closed_a_decorator_that_names_the_parameters_and_drops_the_object`.
- The project's review of that rule (at commit `0029945`) found two variants it missed,
  each gated and run one place off: a wrapper whose names after the object are
  keyword-only, or some of them (the rule counted positional names only), and a held
  wrapper of the shape called with the object by a decorator that names the function.
  The first is refused since b0384a1, and the second there only under
  `outer(self, *a, **k)`, through the kernel's walk of the method's function with the
  object unbound; held by
  `test_closed_a_keyword_only_or_mixed_wrapper_that_drops_the_object` and
  `test_closed_a_held_wrapper_that_names_the_object_and_drops_it`. It also found advice
  that, followed onto a decorated function, ran a decorator's `dry_run` unjudged, now
  rewritten, and a reason that named one of two causes, now both.
- The confirmation review of b0384a1 found two more, each gated and run one place off on
  both routes: the held drop under a plain `outer(*a, **k)` (released
  `recusal-pydantic-ai` 0.2.2 gates it too), now refused by a look at what the callables
  on the way hold; and a wrapper that takes a parameter under another kind than the
  method's, which left the count nothing empty, now refused by the rule
  `recusal-pydantic-ai` has for it. Held by
  `test_closed_a_held_wrapper_that_names_the_object_under_a_plain_outer` and
  `test_closed_a_wrapper_that_takes_a_parameter_under_another_kind`. A body with the
  method's own kinds that drops the object and leaves a keyword out is stated as open,
  the decorator's own code, held by a `test_open_`. The final passes on that look found
  two false refusals (the function a wrapper decorates taken for a held one, now passed
  over) and a fix that let two held drops through again (now failing closed, so a helper
  a body only names is refused although it runs correctly); it also follows what a held
  wrapper holds in turn, which closes a held drop two deep.

**Where you can help.**

- Review `_prepared`, `_signature_reason`, `_unseen_reason` and `_provider_tool_option` in
  [`_gate.py`](../adapters/google-adk/src/recusal_google_adk/_gate.py).
- The default-deny on tool kinds means a tool kind added in a later ADK release is
  refused. Run the tests against a newer ADK and tell us which kinds should be judged.
- The scripts of this package's review are not in the repository. A corpus or a mutation
  script for it would give it a section in [REVIEW.md](REVIEW.md).

## `recusal-llamaindex`

**Where it stands.** In review. The first release is 0.1.0, and the review continues. The gate
it is built on is @Varma0604's
([#311](https://github.com/philpaz/recusal/pull/311)). Both rounds below are of
[#376](https://github.com/philpaz/recusal/pull/376), and neither found a refused call that ran.

- **Audit route** (2026-12-03, commit `b149dc1`). A call with an argument the model named `self`
  was refused with no entry on the log, and `ReActAgent` had every list and object it sent
  refused, because LlamaIndex parses them into types of its own. Both are fixed. A test now
  holds that a policy which changes its input changes neither the call nor the record.
- **The package** (2026-12-03, commit `c8576f8`). Beside `recusal` 0.18.2, a sink that fails after
  an allow was written left the refused call on the log as allowed, so the package requires
  0.19.0. Names of arguments the model invented went into the reason on the log whole, and are
  now bounded. Tests were added where a weakened gate still passed.

Not covered yet: real model providers, LlamaIndex packages other than `llama-index-core`, and a
comparison with an earlier release: the rounds above were before 0.1.0, the first one.

## `recusal-openai`

**Where it stands.** `recusal-openai` 0.2.2 is released (tag `recusal-openai-v0.2.2`,
2026-11-22). 0.2.3 is released (tag `recusal-openai-v0.2.3`, 2026-11-28) and requires
`recusal` 0.17.1. It was not a review round: it gives every refusal of the kernel's walk a
reason of its own, refuses a method decorator that passes the method's parameters on
without the object by a rule of the gate's own, and its package page states what that
walk refuses, what it refuses that runs correctly and what it still reads (the changelog
entry for 0.2.3, under Unreleased). [Package](../adapters/openai/README.md).

**0.2.4.** `recusal-openai` 0.2.4 requires `recusal` 0.18.0 and is the second
adapter moved to the kernel's one reading of a tool (`judged_parameters`,
`refusal_reason`); it is released (tag
`recusal-openai-v0.2.4`, 2026-11-30). It is not a review round.
The change as first prepared (commit `f618089`) had one review, which found no tool
that 0.2.3 refused read, no value run that the policy did not see outside the stated
limits, and no leak, and found: three sentences of the page that said more than was
so, each for shapes the differential's grids did not generate (a count of held
callables over a plain function, a partial that a pass-through holds or that is of a
bound method, and a held wrapper its decorator keeps outside its closure, which is
read and runs one place off as under 0.2.3); a tool whose own code raises while the
gate asks how it is declared, which raised for the whole turn instead of refusing the
one call, in 0.2.3 too; and a count of the tests' newly refused calls that did not
say which the tests force. A second review, of the change with those
answered (commit `f461bfb`), found the fix for such a tool to hold and every number to
reproduce, and found: the named-partial sentence still taking in partials the kernel's
rule does not ask about (it keys on `__wrapped__`), one question about the tool asked
outside the guard, and the held count worded more widely than what the kernel counts.
Each is answered in the changelog entry for 0.2.4, under Unreleased; the change as it
stands has not been reviewed. It was prepared with what the four reviews of
`recusal-google-adk` 0.2.3 found in mind (above): each of them found a newly refused
shape the page did not list, so this page states what is newly refused as five families
of decorators, and the differential generates each family in full and fails on a member
that is not as the page says, and on a call newly refused for a cause the page does not
list. What was checked while it was prepared is in the changelog entry for 0.2.4, under
Unreleased: the adapter layer of the reading conformance suite
([`tests/test_reading_conformance_openai.py`](../tests/test_reading_conformance_openai.py))
and a differential against the released 0.2.3
([`tools/differential/openai.py`](../tools/differential/openai.py)).

Left for the kernel, and not done; nothing of the kernel is changed with 0.2.4:

- The kernel of 0.18.0 does not say how a tool is declared (`async def`, a generator
  function) or whether it is a `functools.lru_cache`, so this gate keeps two readings of
  its own for its synchronous call, `_declared` and `_cached`, each through a bound
  method and the wrappers that only pass a call on. They are transition entries of
  [`tests/test_adapter_boundary.py`](../tests/test_adapter_boundary.py) dated 0.19.0.
  `_declared` was inventoried under 0.18.0, and its date was corrected with this change:
  whoever plans the later MINOR should confirm that it moves both.
- The kernel's rule for a wrapper's default refuses a default that is not the function's
  own and reads a wrapper that restates a parameter with no default at all, and it holds
  no default of a held wrapper to the function's (recorded for `recusal-google-adk`
  0.2.3 above). This gate passes every judged default into the call, as 0.2.3 did, so
  neither changes what runs under it.
- A held wrapper that is not named with `functools.wraps`, names the method's parameters
  and drops the object is read (the row `held-without-wraps` of the shared table), and
  under a gate that calls by keyword it runs every judged value one place off. The same
  wrapper named with `functools.wraps` is refused. The page states it under Open.
- A held class-based wrapper whose `__call__` is a `staticmethod` or another callable
  object, with a parameter of its own, is refused where an argument is bound on the way
  and read over a plain function with no class-based decorator in the stack, where that
  parameter runs at its default (recorded for `recusal-google-adk` 0.2.3 above for the
  `staticmethod`). The page states it under Open.
- A held `functools.wraps` wrapper is found only in a closure cell or a module global
  the code names. Kept in an attribute of an object, a dict, a tuple, a function's or a
  module's attribute, or behind a `functools.partial` in the closure, one that names
  the method's parameters and drops the object is read and runs every judged value
  one place off. The page states it under Open.
- A `functools.partial` that a pass-through holds in its closure and does not name is
  read whatever it binds, and a value it binds for a helper's own parameter runs
  unjudged. The page states it under Open.
- The rule for a `functools.partial` asks about one that carries `__wrapped__`. A
  partial given annotations by hand, and one that a wrapper carrying the function's
  annotations points its `__wrapped__` at, are read by the signature the partial
  shows: a value bound by position runs unjudged, and a helper that names the
  function's parameters can hand them on in other places. The page states it under
  Open.
- The look at what the callables on the way hold, and its bound of about 512, apply
  only where an argument is bound on the way: over a plain function a decorator whose
  code names 2,000 callables is read. The page states it in the held-count family.
- A named partial that binds a parameter of the tool by keyword
  (`functools.wraps(f)(functools.partial(f, limit=7))`) is refused for the parameter's
  kind ("takes `limit` as a keyword-only parameter where the function takes it as a
  positional or keyword one"), which is true of the signature the partial shows and
  says nothing of the partial; a reason of its own would be clearer.

Worded by the adapter, and disclosed: seven refusals for a tool are this gate's own texts
and not `refusal_reason`'s, since each is about this gate's own call or about the model's
arguments and not about what a call reaches: that the tool is declared async, that it is
a generator function, that it is cached and was handed a list or an object, that the
arguments do not bind to it (naming a required parameter that is missing and counting
the arguments it does not take), that the invocation cannot be copied as JSON data for
the policy, that the tool is unknown, and that how it is declared cannot be read
because the tool's own code raised while it was asked. The package page lists the
seven.

**The rounds.** Four rounds. This is the one package whose review scripts are in the
repository, so its rounds, its numbers and the commands that reproduce them are in
[REVIEW.md](REVIEW.md#recusal-openai), each finding with the test that pins it. In short:

- **Round one** (commit `d24c9c3`). The plain loop and the loop that writes an audit log
  did not decide the same way. A function call that carried a namespace ran the
  application's function of the same bare name. A call that was not finished ran.
- **Round two** (commit `b633a04`). A recording keyword without an audit log refused every
  call. A tool name the model chose was written into a refusal and an audit entry with
  no bound.
- **Round three** (commit `071f405`). The package still allowed a kernel without the walk
  of a decorated tool's wrappers. A call id the model chose had no bound.
- **Round four** (commit `b6ef47c`). The commit message says no bypass was found. Its
  tests pin two behaviours that do not change which calls run.

- **0.2.3, beside `recusal` 0.17.1** (no new review round). Run by the project while
  0.2.3 was prepared, each shape with a real tool through the Responses loop, beside
  0.17.1 and, for 0.2.2, beside 0.15.1, 0.16.0, 0.17.0 and 0.17.1:
  - Closed by the walks of 0.16.0 to 0.17.1, each gated by 0.2.2 beside 0.15.1 with a
    value no policy judged: a decorator that holds a second wrapper with a parameter of
    its own, a held helper with a parameter of its own whose `__wrapped__` names itself,
    and a held wrapper that takes the object under another name and drops it over a
    parameter with a default. Held by the tests of `TestKernel0171` in
    `tests/test_openai_responses_gate.py`.
  - Closed by a rule of the gate's own: a method decorator that names the method's
    parameters and passes them on by position without the object, which 0.2.2 gated
    beside every kernel (judged `{table: 't', limit: 5}`, it ran `self='t'`, `table=5`,
    `limit=10`). The kernel's entry for 0.17.1 states it as read; the rule is after
    `recusal-pydantic-ai`'s. Held by
    `test_closed_a_method_decorator_that_passes_the_parameters_on_without_the_object`.
    The review of the change at `a2cfa95` found the rule read such a wrapper where it
    takes the parameters keyword-only, or some of them (it ran one place off, also over a
    required parameter); the rule now holds a wrapper's kinds to the method's, as
    `recusal-pydantic-ai`'s does, and counts its keyword-only parameters
    (`test_closed_a_method_wrapper_that_takes_a_parameter_as_another_kind`). Open, and
    stated on the package page: such a wrapper held by another under a pass-through.
  - This gate calls a tool by keyword (`func(**invocation)` in `_judge`). So the shapes
    the kernel refuses in 0.17.1 because a call by position would run shifted fail here
    when they keep the object, and run correctly when they hand it on: refused although
    they run correctly, or changing nothing that runs.
  - The reasons. Advice on main after 0.2.2, unreleased, to call the decorated function
    from a plain function and register that one is gone: the gate reads a plain
    function's parameters and never its body. Every refusal of the walk has a reason of
    its own, and the advice of each, followed on a real tool, is gated and runs as judged
    or is refused. The review at `a2cfa95` found the second advice for a bound argument,
    followed over a function with a wrapper of its own, gated with that wrapper's value
    unjudged; it now says to hand the values on only to a function this gate accepts on
    its own, and how to check that. The same review found a reason that blamed the
    kernel's walk for a refusal of this gate's rule; it now says whose it is. Found while 0.2.3 was prepared: the kernel's advice to take a bound argument
    under the name the function has for it and hand it on by position, followed where a
    method decorator on the way drops the object, gives a tool this gate refuses or one
    that is gated and raises `TypeError` (and runs one place off by position). The two
    reasons that quote that advice say so before it.
  - Refused although they run correctly, newly beside 0.16.0 to 0.17.1 and by the gate's
    own rule: the package page lists each under the release that refuses it, each held by
    `test_refused_although_correct_beside_the_kernels_of_0_16_0_to_0_17_1`.

**Open items.**

- No open finding of a review is recorded in the repository for this package.
- The gate has no helper for streaming, and the corpus holds no streamed response.
  [REVIEW.md](REVIEW.md#what-it-does-not-show) says what else the numbers do not show.
- Stated on the package page from 0.2.3, each held by a test named `test_open_`: a method
  decorator that forgets to pass the object on (gated; this gate's call raises
  `TypeError`), the same where the place it leaves has a default (that parameter runs at
  its default, unjudged), a held wrapper without `functools.wraps` that takes the object
  under another name and drops it, a held wrapper the kernel's walk does not find, and a
  held method wrapper that names the method's parameters and drops the object, under a
  pass-through (it runs each value one place off; found by the review at `a2cfa95`).
  The kernel's entries for 0.17.0 and 0.17.1 state each but the last as read.

**Where you can help.**

- Run the three scripts against your own checkout:
  `python tools/review/openai/corpus.py --summary`, and the same for `keyword_matrix.py`
  and `mutate.py`.
- Write a mutation of `_gate.py` that no test catches. `mutate.py --list` prints the ones
  that exist.
- Add a form of model output the corpus does not generate.
- Review `_signature_reason`, `_kept_object_reason` and `_bound_past_a_wrapper` in
  [`_gate.py`](../adapters/openai/src/recusal_openai/_gate.py), and decorate a tool
  the ways your application does.

## `recusal-pydantic-ai`

**Where it stands.** `recusal-pydantic-ai` 0.2.1 is released (tag
`recusal-pydantic-ai-v0.2.1`, 2026-11-27), with the answer to round thirteen and to the
reviews of 0.2.1 before its release, merged in
[#334](https://github.com/philpaz/recusal/pull/334); it requires `recusal` 0.17.0. 0.2.0
(tag `recusal-pydantic-ai-v0.2.0`, 2026-11-22) has the fixes of rounds one to eleven,
merged in [#292](https://github.com/philpaz/recusal/pull/292). 0.2.2 is released (tag
`recusal-pydantic-ai-v0.2.2`, 2026-11-28) and requires `recusal` 0.17.1. The review
continues: its package page states the open items below.
[Package](../adapters/pydantic-ai/README.md).

**0.2.3.** `recusal-pydantic-ai` 0.2.2 is released (tag
`recusal-pydantic-ai-v0.2.2`, 2026-11-28). 0.2.3 requires `recusal` 0.18.2 and is the
fourth adapter moved to the kernel's one reading of a tool (`judged_parameters`,
`refusal_reason`), after `recusal-google-adk` 0.2.3, `recusal-openai` 0.2.4 and
`recusal-openai-agents` 0.2.6. It is not a review round; the change was reviewed
before release. The gate asks the kernel by
keyword, with one leading argument where Pydantic AI's schema says the function takes the
run context, and does not ask by name: Pydantic AI validates the arguments against the
schema it built before the hook runs, and asking by name would refuse tools 0.2.2 gates
(a variadic, a positional-only or an unannotated parameter, a `Literal`, `Any`, a union,
`Field(default_factory=list)`). What 0.2.3 newly refuses is stated on the package page as
seven families, each generated in full by
[`tools/differential/pydantic_ai.py`](../tools/differential/pydantic_ai.py), which
compares the released 0.2.2 with 0.2.3 through Pydantic AI's real agent run and fails on
a tool 0.2.2 refused that 0.2.3 reads, on any difference in what is judged or run, on a
member of a family that is not as the page says, and on a call newly refused for a cause
the page does not list. What was checked while it was prepared is in the changelog entry
for 0.2.3, under Unreleased.

Left for the kernel, and not done; nothing of the kernel is changed with 0.2.3:

- Three questions this gate asks after the kernel has read a tool, which the kernel of
  0.18.0 does not answer: which names a callable on the way fills otherwise than from
  the arguments (the run context, the object of a method, a value a `functools.partial`
  binds by position), which the arguments may then not give (`_filled_otherwise`);
  whether a callable on the way takes `*args` or `**kwargs` where a tool is given its
  schema by hand (`_variadic_by_hand`, new, over 0.2.2's `_variadic`); and which of the
  function's parameters are positional-only and which is its `*args` (`_kinds`, new:
  0.2.2 asked it inside `_with_defaults`), since `judged_parameters` returns names and
  defaults and no kinds. The code kept is 0.2.2's, with the walk it reads (`_view`,
  `_steps`) and the helpers under it, but `_filled_otherwise`, whose walk that raises
  now refuses the call where 0.2.2 let it through, and the two new functions. It was
  inventoried under 0.18.0 in
  [`tests/test_adapter_boundary.py`](../tests/test_adapter_boundary.py) and is dated
  0.19.0 with this change: whoever plans the later MINOR should give the kernel these
  questions, or confirm the date.
- A cache named again for another function over a callable object whose `__call__`
  takes `*args` and `**kwargs` and that names nothing it wraps
  (`functools.wraps(shown)(functools.lru_cache(Timed(hidden)))`) is read by
  `judge_tool` at either call style, with or without `by_name`, and the function behind
  it runs a default no policy judged. 0.2.2 refused it by a question of its own
  (`_calls_through_an_object`), which 0.2.3 keeps, unedited, dated 0.19.0. The first
  form of 0.2.3 dropped it and read the tool; the move of this package's tests to the
  kernel's reasons found it (case G1 of
  `test_r13b_a_forwarding_object_at_the_end_of_the_walk_is_refused`). An independent
  review of that form found the same object behind the name a `functools.partial`
  carries as `__wrapped__` read as well (`functools.update_wrapper(functools.partial(
  helper), Timed(fn))`, which ran `dry_run=True` judged without it), and five
  neighbours of it; 0.2.2 refused each with `_carried_cause`, and 0.2.3 refuses each
  again, by `_carried_through_an_object`, dated 0.19.0. The kernel should take over the
  question for a forwarding callable object that names nothing it wraps, wherever its
  walk meets one, the names a partial carries included; until it does, this package
  keeps both functions, and the differential's carried-name family holds them.
- A wrapper that names the run context's place and forwards the rest (`def
  wrapper(ctx, *args, **kwargs): return fn(ctx, *args, **kwargs)`), under any name, is
  refused by rule K although it runs correctly; 0.2.2 read it, and its page stated it
  as read.
  The same for a wrapper that names the function's first parameter and forwards the
  rest where neither has a default for it.
- A class registered as the tool (a dataclass, which Pydantic AI calls with the
  validated arguments) is refused: the kernel does not read a class as a callable.
  0.2.2 read it by the signature Pydantic AI validates against.
- With `recusal` 0.18.2, rule L refuses a wrapper that restates the parameters of a
  function that takes the run context first (0.2.2 read it, and one that drops the
  context ran each judged value one place off); the package page states it as the
  context-restating family. What rule L does not see stays open, held by
  `test_open_a_run_context_dropped_where_rule_l_does_not_look`: a held wrapper that
  names nothing as `__wrapped__` and drops the context, which runs each value one
  place off, and a drop in a wrapper's body behind `*args` and `**kwargs`, whose call
  fails with a `TypeError`.
- The limits the package page states as open, which the differential counts as such.

**The rounds.** Eleven rounds have a commit each on `review-history/pydantic-ai`, after
the first commit. A twelfth found the open items below, and a thirteenth, read-only,
reviewed the adapter beside `recusal` 0.16.0.

- **The findings recorded on 2026-11-19** (commit `ef48d32`). An output function ran with
  no policy asked. A toolset wrapper changed the arguments after the gate judged them. A
  call handed to the application to run left the run unjudged. All three are judged or
  refused now.
- **Round one** (commit `36d1c13`). A `Choices` output whose value is callable ran
  unjudged. A wrapper added to the run later sat outside the check. A request that
  offers the model a tool the provider runs is refused.
- **Round two** (commit `c6e026b`). No bypass against a plain setup, several in specific
  ones, most where another capability answers deferred calls. The gate now takes the
  deferred handler itself and judges first.
- **Round three** (commit `2173123`). A gate inside a `WrapperCapability` lost its place,
  so a hook listed after it rewrote the call. The gate now reads the order the run
  dispatches in and refuses a call when an application hook comes after it.
- **Round four** (commit `0d1600d`). A tool given its schema by hand is not validated, so
  a parameter the model left out ran with the function's default, which no policy had
  seen. The defaults are now written out and judged.
- **Round five** (commit `748c5b5`). The same gap was still open on one public form of the
  gate. A function that takes `**kwargs` behind such a tool is refused.
- **Round six** (commit `b49fad1`). Round five had reopened a gap: a keyword default on a
  decorator in the middle of a stack was read by nothing. Every callable the call
  reaches is read again.
- **Round seven** (commit `1778fcd`). When one decorator could not be inspected, the gate
  read only the outermost callable. A stack that cannot be walked is refused as a whole.
- **Round eight** (commit `eb609e4`). Three more ways for a wrapper's own parameter to
  reach a tool unjudged. The rule became: a wrapper must be transparent, or the call is
  refused before the policy runs.
- **Round nine** (commit `0ad5452`). A wrapper was matched by name while Pydantic AI passes
  by position in some cases, so the policy judged one path and the function wrote to
  another. Name and position must agree now.
- **Round ten** (commit `bff524f`). The commit message says no bypass a model can cause
  was found, and six that an ordinary setup causes, most behind a `functools.partial`
  with a keyword. It cites a generated space of decorator stacks. That script is not in
  the repository.
- **Round eleven** (commit `0c846ce`). A `functools.partial` that binds a value by position
  hid the leading parameter of every wrapper under it. Such a partial is allowed only
  over the function itself or over wrappers that take nothing but `*args` and `**kwargs`.

**Open items**, from round twelve. The wrong advice is fixed in 0.2.0; the others are
not, and the package page states the first two.

- **The most serious.** A tool built with `functools.partialmethod` over a callable
  object, such as a class-based decorator, is read one level deep. What is under the
  object is not read, so the rules above for wrappers are never asked there: the policy
  can judge one value while the tool runs another, and a default can run unjudged. Over
  a plain function the same `partialmethod` is read correctly. The gap is in the
  kernel's walk (`own_parameters`, `_next_callables`) and in the adapter's `_steps`.
  Fixed in the kernel's walk in commit `4650c71`, which is released in `recusal`
  0.16.0; 0.15.0 and 0.15.1, which 0.2.0 also allows, have the gap. 0.2.1 requires
  0.17.0.
- **Wrong advice, fixed in 0.2.0.** The README and two refusal reasons said to set
  `__name__` and `__doc__` on a partial. Pydantic AI needs `__name__` and
  `__qualname__`, which they now say.
- **Not judged, now stated on the package page.** A keyword a partial binds that names
  no parameter and lands in the function's `**kwargs`.
- **Documentation.** The docstring of `_with_defaults` does not list every rule it
  applies. The README reads as if a partial's own `__wrapped__` were followed. It does
  not say that decorators built on `wrapt` count as naming a parameter. One refusal
  reason describes a `functools.partial` where the developer wrote a `partialmethod`.
- **Tests.** Some checks are not pinned by a test: in the rule that the signature
  Pydantic AI validates against is the one the gate reads, and in `_as_bound`.

**Round thirteen** (read-only, of the adapter on main beside `recusal` 0.16.0, with real
`Agent` runs on `pydantic-ai-slim` 2.67.0 and Python 3.12.5). What it found, and what 0.2.1
does about it:

- **Ran a value no policy judged, beside 0.16.0, all in how a decorated tool is read.**
  A tool registered as `weakref.proxy(x)` was gated where `x` itself is refused: a
  class-based decorator that takes the tool's parameters swapped ran them swapped, one
  with a `dry_run=False` of its own ran it, a proxy of a cache named again or of a
  registered dispatcher ran a parameter of what stands behind it. A wrapper a decorator
  only holds, in four shapes, ran its own parameter or the tool's two swapped. A wrapper
  that registers an implementation of a single-dispatch function on its first use ran
  that implementation for the call that was judged. Closed in the kernel's walk, released
  in `recusal` 0.17.0, and in this package by its floor: 0.2.1 requires 0.17.0, and gives
  each of the three new refusals (`WeakProxy`, `ProxiedCallable`, `OpenDispatch`) a reason
  of its own where 0.2.0 said "cannot be inspected". Each shape is held by a test named
  `test_r13_` in [`tests/test_pydantic_ai_gate.py`](../tests/test_pydantic_ai_gate.py), and
  was reproduced again through the gate on main before 0.2.1 beside 0.16.0. The cost,
  stated on the page: some of these run correctly and are refused (a proxy of a plain
  function, the class-based decorator that answers attributes from `__getattr__`, a
  single-dispatch function nothing is registered on).
- **A false refusal.** `logged(functools.update_wrapper(functools.partial(f), f))` was
  refused as "cannot be inspected": the gate counted the callables of a walk of its own
  against the kernel's levels, and the kernel had read one more. 0.2.1 takes the
  callables from the kernel (`reached_callables`), and its own walk of steps follows the
  links the kernel's does (`cache_target` among them), so its rules are asked of every
  callable the kernel lays a level for. This changes verdicts: stacks of these shapes
  that the gate before it refused are read. The review of 0.2.1 (below) found two
  shapes among them that ran a value no policy judged, and its generator a further
  class that did so before the change too.
- **Reasons and sentences that were not true.** A `__text_signature__` was refused as a
  `__signature__` (the reason now names the attribute, from `DeclaredSignature.declared`);
  the page said "31 decorators" where class-based ones are read 15 deep under a function
  wrapper; a value a `functools.partial` binds by position is not shown to the policy and
  the page did not say so (stated, not changed: it is the application's constant);
  under `run_stream` a refused output function ends the stream, where the page said a
  refusal asks the model again (stated); a call handed to the application with no
  arguments is judged as `{}` and handed on as `None` or `''`, where the page said
  "exactly the arguments judged" (stated); two lines of the page said 0.15.1 is the
  newest kernel, and the page and the project README said the fixes so far are released
  in 0.2.0, which was not true of what is installable (each corrected in 0.2.1).
- **Not covered by round thirteen:** MCP toolsets, durable execution, tools the provider
  runs, realtime sessions, `run_stream_events`, any Python but 3.12, and mutation testing
  of the gate.

**The review of 0.2.1 before its release** (read-only, of PR #334 at `098aeb7`, with real
`Agent` runs). It confirmed that no finding of round thirteen reopened, the depth figures,
the `run_stream` and no-argument statements and every new reason, and would not release
0.2.1 as written. What it found, and what closes it:

- **Ran a value no policy judged, in 0.2.0 too.** A method under `functools.wraps(fn)`
  above `functools.lru_cache` above a wrapper that drops `self` ran the values shifted
  (the gate counted a cache named again as a copy of the level under it; it counts as
  the wrapper it calls now). A class-based decorator that answers every attribute from
  the function with `__getattr__`, over a `functools.partial`, on a context-taking tool,
  ran defaults nothing showed, because the walk read nothing past the object's
  `(*args, **kwargs)`. The review's generator found stacks of this class among those
  that the change to the kernel's callables (round thirteen, above) lets through.
- **Crashed the run.** A name the model sends for a parameter a partial fills by
  position, where the function takes `**kwargs`, raised `TypeError` out of the run.
- **Advice that admits what it should not.** Followed literally, the advice in four
  reasons ("call it from a plain function and register that one") gave an allowed tool
  that ran an unjudged value. The page said such a function "is read to the end".
- **Smaller.** The cost of two walks for a view; the changelog and this log quoted
  counts of generated stacks no committed script reproduces, and said no verdict
  differed where some did; the page said a keyword a partial binds into `**kwargs` is
  "never the model's" (the model can send that name); a descriptor class-based decorator
  got the generic reason.
- What answered them (commit `5d7deb6`, with the tests named `test_r13b_`) was reviewed
  in its turn, below; the final state is what that round left.

**The confirmation review of 0.2.1** (read-only, of `40b1d99`, with real `Agent` runs and
the review's generator of decorator stacks). It confirmed the cache fix, the refusals of
the shapes reported, the one walk for a view, the changes to the pages and the
descriptor's reason, and no stack refused at `098aeb7` and read now. It would not release
0.2.1 as written:

- **Ran a value no policy judged.** The forwarding object of the item above was asked
  only at the end of the walk: under a `functools.partial` the walk lays its `__call__`
  down as a partial of the bound method, and the generator's stacks with the object under
  a partial ran values nothing showed; behind the `__wrapped__` of a partial that names
  another such partial, two names deep, the same. Every level of the walk is asked now,
  and the chain of names is followed to its end.
- **Crashed the run.** The run context's name (`ctx`), a wrapper's name for a method's
  object (`self` over `def lookup(svc, ...)`) and a classmethod's `cls`, sent by the
  model into `**kwargs`, still raised `TypeError`. Any name the tool's function does not
  take and a callable on the way does is refused now.
- **Advice that does not work.** The `functools.update_wrapper(self, fn)` remedy cannot
  be built by Pydantic AI over a `functools.partial` of an annotated function (the reason
  now says to give the partial the function's annotations, which builds and runs as
  judged); and the plain-function remedy, followed literally, raised a second value
  where the decorator fixes a parameter itself (the plain function now calls the
  innermost function directly). Three sentences of this log, the changelog and the page
  said more than the code did; each is corrected.
- Each is held by a test named `test_r13b_` that fails on `40b1d99`.
- **Its last finding, on `3f4c1dd`.** The same forwarding object with a `__wrapped__`
  slot that is declared and never set was taken for one that names what it wraps (the
  class shows the slot) and ran `dry_run=True` unjudged. An object names what it wraps
  now only where it holds a `__wrapped__` value that is not None, read without
  `__getattr__`; the empty slot names nothing and is refused. Held by the same test,
  which fails on `3f4c1dd`.
- **Its one text item, at the release.** The page listed where an object names what it
  wraps ("in its own dictionary, in a slot that is set, or from a property") without a
  plain attribute of its class, which `_holds_wrapped` counts. Corrected in 0.2.2.

**0.2.2, beside `recusal` 0.17.1** (prepared, then reviewed below; real `Agent` runs on
`pydantic-ai-slim` 2.67.0 and Python 3.12.5, of 0.2.1 beside 0.17.0 and beside 0.17.1,
with the generator and the probes of the reviews of 0.2.1):

- **Ran a value no policy judged, beside 0.17.0.** A decorator that holds a callable whose
  chain of `__wrapped__` comes back on itself (a helper that names itself, two that name
  each other, a `functools.partial` that names itself) was read as reaching nothing, and
  a held wrapper with a `dry_run=False` of its own ran it, judged without it. The
  generator does not build such a chain; a probe written for 0.17.1 did. Closed by the
  walk of `recusal` 0.17.1, and in this package by its floor: 0.2.2 requires 0.17.1.
- **Reasons that commented on advice no longer given.** After the kernel's words for a
  bound argument and a cache, 0.2.1 said what the gate does with the plain function the
  kernel of 0.17.0 advised; 0.17.1 advises none. Each reason that passes the kernel's
  words on now ends with the gate's remedy, offered beside the kernel's or alone where
  the kernel names none, and a test follows each piece of advice as written.
- **What 0.17.1 refuses although it runs correctly**, for this package: method decorators
  and facades that take the object under another name and hand it on, or pass a value of
  their own in its place, where that place has no default, and held chains of
  `__wrapped__` that come back on themselves. The page lists each with what to write
  instead.
- **Sentences of the page that were not true, beside 0.17.0 too.** The example of "a
  method whose decorators were written for free functions" was refused by the kernel's
  walk (the shape that is read, and runs a default no policy judged, takes the object
  under the very name the function has for that place; stated); the fourth of the "four
  decorator shapes" is refused by the kernel and not by a rule of this gate's; and a
  forwarding wrapper under a cache named again is refused on a method with a defaulted
  positional parameter, where the page said it is accepted on a method as on a plain
  function (stated as refused although it runs correctly, not changed).
- **Not covered** by the preparation: what round thirteen did not cover.

**The review of the change to 0.2.2** (read-only, by the project, of PR #339 at `30b2212`,
with real `Agent` runs on `pydantic-ai-slim` 2.67.0 and Python 3.12). It confirmed that the
three held loops ran `dry_run=False` beside 0.17.0 and are refused beside 0.17.1, the
list of what 0.17.1 refuses although it runs correctly, and the new example of a method
decorator that keeps the object under the function's own name; and, over shards 3 and 6
of the generator (seed 7), that 0.2.2 gives the verdicts of 0.2.1 beside 0.17.1, with no
judged value different and nothing read and run with a value no policy judged. Nothing
it found runs an unjudged value. It would not release 0.2.2 as written:

- **A crash the reasons did not admit.** The kernel's advice for a wrapper that takes the
  object under another name, followed where another wrapper on the way keeps the object
  under the function's own name, gave a tool that is read and whose call raised
  `TypeError` out of `run_sync` (missing `self`, or `ctx` for a tool that takes the run
  context); the changelog said each remedy followed runs as judged or is refused. No
  signature tells that keeper from a method decorator that hands the object on, so it is
  stated: on the package page, and in the reason after the kernel's advice, which says the
  advice removes the cause only where no other wrapper keeps the argument and to
  register the function itself there.
- **A refusal stated too broadly, and a remedy that fails.** The page said a method under
  `functools.wraps(fn)` above `functools.lru_cache` above any pass-through wrapper is
  refused; only a pass-through that is itself a `functools.wraps(fn)` forwarder is
  (without it the stack is read and runs as judged). The remedy it gave, to leave out the
  `functools.wraps(fn)` above the cache, fails for the ordinary form: Pydantic AI then
  shows `(*args, **kwargs)` and every call fails validation. The page now gives two
  remedies that each run as judged, checked by a test.
- **This log.** It called 0.2.2 not yet reviewed and listed a review of it as not
  covered; it records this one now.
- **Not covered by this review:** shards other than 3 and 6, any Python but 3.12, a chain
  of `__wrapped__` whose link back is a slot or an answer of `__getattr__`, and changes to
  the kernel beyond what the adapter exercises.

**Where you can help.**

- Read `_steps`, `_as_bound` and `_with_defaults` in
  [`_gate.py`](../adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py).
- Write the test that reproduces the `partialmethod` item, or a test for one of the
  unpinned checks.
- The generator of decorator stacks is not in the repository. Writing one under
  `tools/review/pydantic-ai/` would let anyone rerun it.
- Hand the gate a tool decorated the way your code decorates tools and report a refusal
  whose reason is not true of your tool.

## `recusal-langgraph` and `recusal-langchain`

The two packages share one gate: `recusal-langchain` uses the gate of
`recusal-langgraph`.

**Where it stands.** `recusal-langgraph` 0.3.0 is released (tag
`recusal-langgraph-v0.3.0`, 2026-11-22). `recusal-langchain` 0.2.0 is released (tag
`recusal-langchain-v0.2.0`, 2026-11-22). The fixes of both were merged in
[#298](https://github.com/philpaz/recusal/pull/298).
Packages: [LangGraph](../adapters/langgraph/README.md),
[LangChain](../adapters/langchain/README.md).

**The rounds.** Seven rounds, by the message of the commit that merged them (`51bbf68`).
The tests carry the labels of rounds one to six: in
[`tests/test_langgraph_gate.py`](../tests/test_langgraph_gate.py) one class for each, with
the round in its docstring, and in
[`tests/test_langchain_agent_gate.py`](../tests/test_langchain_agent_gate.py) in comments
and docstrings. The changelog entries are under `recusal-langgraph` 0.3.0 and
`recusal-langchain` 0.2.0. The entry says no bypass by the model against an ordinary
setup was found.

- **Round one** (`TestWhatRunsIsWhatWasJudged`). Values the function ran with that the
  policy never saw: a call id the model wrote, a wrapper's own default, the default
  behind an injected argument nothing filled. Ordinary tools that were always refused.
  For LangChain: the sync and the async middleware could not be used on one agent, and a
  tool the provider runs reached no middleware.
- **Round two** (`TestWhatTheGateCannotReadIsRefused`). Arguments handed on to code the
  gate could not read: a decorator built without `functools.wraps`, an `_arun` that hands
  the call to `_run`. And an answer that did not come from the execution the gate
  judged.
- **Round three** (`TestForwardersAndTheNamesLangChainKeeps`). A function that takes only
  `*args` and `**kwargs` under the schema LangChain infers from it. Refusal reasons that
  were not true of the call they refused.
- **Round four** (`TestAForwarderThatNamesOnlyWhatOthersFill`). A forwarder whose only
  named parameter is one the framework or the host fills.
- **Round five** (`TestAReservedNameIsNeverAParameterOfItsOwn`). One more forwarder of the
  same family. The family was closed by rule: a parameter the framework or the host
  fills is never the function's own.
- **Round six** (`TestTheFrameworksAnswerIsNeverSetAside`). Round five's rule read a
  parameter's raw annotation, so an alias or a forward reference was read wrongly. The
  rule now reads annotations as the frameworks do.
- **Round seven.** The commit message says it found no call a model can cause to run
  unjudged and none an ordinary setup causes.

**Open items.**

- The latest round found no security finding.
- What the gate does not read is listed in each README. For LangGraph that includes a
  function that names its parameters and then calls another function, a default an MCP
  server applies to an argument the model left out, and `runtime.tool_call_id`.
- A function that takes only `**kwargs` under a schema is refused, because the gate
  cannot tell it from a forwarding decorator. These ran judged before 0.3.0. The README
  says what to give the node instead.

**Where you can help.**

- Review `_read_to_the_end`, `_not_its_own` and `_filled_type` in
  [`_gate.py`](../adapters/langgraph/src/recusal_langgraph/_gate.py): the forwarder rule
  of rounds three to six.
- The gate depends on private LangChain and LangGraph names, which the README lists.
  [`tests/test_compat_langgraph.py`](../tests/test_compat_langgraph.py) holds the probes
  for them. If a public API can replace one of those names, tell us.
- Report a published tool or decorator that is refused and should not be, with the
  reason the gate gave.
- The scripts of this review are not in the repository.

## `recusal-openai-agents`

**Where it stands.** `recusal-openai-agents` 0.2.1 is the release with the fixes of
rounds five and six, merged in [#308](https://github.com/philpaz/recusal/pull/308); 0.2.0
(tag `recusal-openai-agents-v0.2.0`, 2026-11-22) has the fixes of the rounds before them,
merged in [#297](https://github.com/philpaz/recusal/pull/297). The review continues: a
seventh round found the open items below, which the package page states. 0.2.2 is not a
review round: it requires `recusal` 0.16.0, whose walk closes the first two open items
of round seven, and gives each refusal of that walk a reason of its own (the changelog
entry for 0.2.2). 0.2.3 is not a review round either: it requires `recusal` 0.17.0,
whose walk and whose `cache_target` close the first three of the four items the review
of 0.2.2 left open, and gives the three refusals that walk adds reasons of their own
(the changelog entry for 0.2.3, under 0.17.1). 0.2.4 is not a review round either: it
requires `recusal` 0.17.1, whose walk refuses four shapes 0.2.3 gated and ran one place
off, and its reasons say what holds of the kernel's advice beside that kernel (the
changelog entry for 0.2.4, under Unreleased). 0.2.5 is not a review round either: it
reads the parameter model `openai-agents` 0.26.1 generates, whose fields that SDK
keeps under a decoder of its own, where 0.2.4 refused every function tool
([#358](https://github.com/philpaz/recusal/issues/358); the changelog entry for 0.2.5,
under Unreleased). 0.2.10 is not a review round either: it reads the adapter of an agent
tool where `openai-agents` 0.27.0 holds it, behind a context manager of that SDK's own,
where 0.2.9 refused every tool made by `agent.as_tool(...)` (the changelog entry for
0.2.10, under Unreleased).
[Package](../adapters/openai-agents/README.md).

**0.2.6.** `recusal-openai-agents` 0.2.6 requires `recusal` 0.18.0 and is the
third adapter moved to the kernel's one reading of a tool (`judged_parameters`,
`refusal_reason`); it is released (tag
`recusal-openai-agents-v0.2.6`, 2026-11-30). It is not a review round.
The change as it stands has had no review. A second reading of it as first prepared found: a method with a positional-only parameter, under a decorator that takes the object by name or under `functools.lru_cache`, is newly refused although it runs correctly and was not stated; a function that takes the run context as `*ctx` is newly refused for a cause the page did not list; a restating wrapper that drops the run context is gated and runs every judged value one place off, in 0.2.5 too, and was not stated; a helper a method decorator only names, or names for another function, was stated for the run context and not for a method; the page said nothing of the SDK's `on_tool_start` hooks, which run after the guardrail; the differential told a cause by the words up to the first comma of its reason, which the kernel's four rules for a method's object share; and it called one row of the table with no arguments, which do not validate, so that neither gate read it. Each is answered in the changelog entry for 0.2.6, under Unreleased. It was prepared with what the reviews
of `recusal-google-adk` 0.2.3 and of `recusal-openai` 0.2.4 found in mind
(above): each found a newly refused shape the page did not list, or a sentence about a
family that said more than was so. So this page states what is newly refused as ten
families of decorators, and the differential generates each family in full and fails
on a member that is not as the page says, and on a call newly refused for a cause the
page does not list. What was checked while it was prepared is in the changelog entry
for 0.2.6, under Unreleased: the adapter layer of the reading conformance suite
([`tests/test_reading_conformance_openai_agents.py`](../tests/test_reading_conformance_openai_agents.py)),
through `Runner.run` and `Runner.run_streamed`, and a differential against the released
0.2.5 ([`tools/differential/openai_agents.py`](../tools/differential/openai_agents.py)),
beside `openai-agents` 0.24.0 and 0.26.1.

One thing in it departs from the kernel's design for 0.18.0, and was ruled on and kept before this entry was written: the gate does not ask the kernel by name (`by_name`). The design
named `by_name=True` for the two Agents SDK routes, for the variadic parameter this gate
refuses. `by_name` asks three more questions with it, and each refuses tools 0.2.5
gates and judges as the SDK prepares them (a `Literal`, `Any`, a parameter with no
annotation, a union, an `Annotated` description, `Field(default_factory=list)`, a
positional-only parameter). The registry of
[`tests/test_adapter_conformance.py`](../tests/test_adapter_conformance.py) now names
`by_name` False for both routes, the gate keeps its own refusal of a variadic parameter,
and a test holds both halves for seven such tools.

Left for the kernel, and not done; nothing of the kernel is changed with 0.2.6:

- The kernel of 0.18.0 asks whether a parameter is variadic only together with three
  questions a gate that judges prepared values must not ask (`by_name`). So this gate
  keeps `_judged_names` and `_VARIADIC`, which read the kinds of the signature the
  SDK's schema keeps of the tool, for the variadic refusal and for naming the values
  the SDK prepared by position and by keyword. They were inventoried under 0.18.0 in
  [`tests/test_adapter_boundary.py`](../tests/test_adapter_boundary.py) and are dated
  0.19.0 with this change: whoever plans the later MINOR should give the kernel the
  variadic question alone,
  or confirm the date.
- Closed by `recusal` 0.18.2 and 0.2.7 (below): a `functools.wraps` wrapper that restates a function's parameters, the run context's place with them, and passes the judged values on without the context (`def wrapper(ctx, table, limit=10): return fn(table, limit)`) was read under `leading=1`, as the one that hands the context on is, and by position it ran every judged value one place off, under 0.2.5 as under 0.2.6. The kernel now asks of a leading argument the rules it asks of a method's object past a wrapper that names a positional parameter (rule L of `judge_tool`).
- A method with a positional-only parameter after the object is refused under a decorator that takes the object by name and hands everything on, and under `functools.lru_cache`, although it runs correctly (the kernel's rule for a parameter after the object that is positional-only). The page states it as a family. And a first parameter annotated as the SDK's run context that no position can fill (`*ctx`) is refused, since the kernel finds no place for the leading argument; under 0.2.5 it ran as judged.
- `judged_parameters` returns names and defaults and no kinds. A gate whose framework passes each value by the kind its own schema has cannot hold the function's kinds to the framework's from what the kernel returns. This gate builds `inspect.signature` of the function again on every call, the call the SDK built its kept signature with, and compares the two whole (`_schema_changed`); it does not cover a callable object. The kernel could return the kind with each parameter, or take the signature a framework expects and refuse another.
- The walk of the gate's own three questions (a single-dispatch function, a
  `functools.partialmethod`, a weak proxy) stays, as decision D7 of the design leaves
  it, dated 0.19.0. Where only the kernel finds one, the reason is the kernel's since
  0.2.6; where the gate's own walk finds it first, the gate's own.
- The kernel's text for a held wrapper that takes a bound argument under another name
  than the function has for it advises giving it the function's name for that place
  and handing the argument on by position. Under `judge_tool` the held wrapper so
  written is refused as well (it takes the object by name; found by this package's
  `TestReasonAdvice`, which follows the advice on a real tool). The advice that gives a
  gated tool is to take the object in `*args` with the rest, which the kernel's remedy
  for a held wrapper says; the page says so.
- Under a method decorator that keeps the object and hands a held `functools.wraps`
  wrapper the judged values alone, the kernel refuses a held wrapper that names the
  method's parameters in the method's order, although it runs correctly (the
  kept-object family of the page), and its words for it say that the wrapper takes a
  parameter "in the place where the tool declares `self`", which the tool does not
  declare. A reason of its own would be clearer.
- A held wrapper that is not named with `functools.wraps`, names the method's
  parameters and drops the object is read (the row `held-without-wraps` of the shared
  table), and under a gate that asks by position it runs every judged value one place
  off. So does one named with `functools.wraps` that its decorator keeps anywhere else
  than its closure or a module global its code names. The page states both under Open.
- A method decorator that takes the object as `self`, as `cls` or in `*args` and does
  not pass it on is read (the rows `forget-self` and `forget-in-args`), and by position
  it runs every judged value one place off. The page states it under Open, as before.
- A `functools.partial` that a pass-through holds in its closure and does not name is
  read whatever it binds, and a partial that carries no `__wrapped__` is judged by the
  signature it shows (both recorded for `recusal-openai` 0.2.4 above). The page states
  both under Open.
- A held class-based wrapper whose `__call__` is a `staticmethod` or another callable
  object, with a parameter of its own, is refused where an argument goes in ahead of
  the judged ones or is bound on the way, and read over a plain function with nothing
  bound, where that parameter runs at its default (recorded for `recusal-google-adk`
  0.2.3 above). The page states it under Open.

Worded by the adapter, and disclosed: the refusals for a tool that are this gate's own
texts and not `refusal_reason`'s, since each is about the SDK or about a question the
gate still asks itself: that the tool was not built by `function_tool`; a variadic
parameter; a parameter type, a default or a default factory the SDK prepares only by
running the tool's code; a mapping's key type; a parameter model that cannot be read;
a single-dispatch function, a partialmethod and a weak proxy the gate's own walk finds,
a callable those questions cannot be asked of, and more callables than they are asked
of; an invoker that exposes no function; and a function that shows other parameters
than the SDK built its schema from. The package page lists them.

**The rounds.** `review-history/openai-agents` holds a first commit and the commits of
rounds two to four. A fifth and a sixth round found what the next two entries close, and
a seventh found the open items.

- **The first commit** (`bfc41e5`). For one kind of tool the gate named every argument
  one parameter off, so the policy saw the SQL under the wrong name and it ran. The gate
  now reads the names from the SDK's own schema for the tool. A wrapper that adds or
  takes a parameter is refused when the agent is built. The gated copy of an agent
  shared its `handoffs` list with the original. It has its own now.
- **Round two** (commit `dcbe813`). A `functools.singledispatch` tool with a registered
  implementation, a mapping keyed by another type than `str`, and model settings that
  add tools through `extra_body` are refused when the agent is built.
- **Round three** (commit `bab48e3`). An agent used as a tool with a `parameters` model
  was judged on the model's raw JSON while the sub-agent received the validated input.
  The policy is now handed what the sub-agent is given.
- **Round four** (commit `e216933`). A single-dispatch function used as a
  method is recognised, and the refusal of an agent tool's `parameters` type names its
  reason.

- **Round five** found four things, all in 0.2.0, and the changelog entry for 0.2.1
  closes them. They are pinned by `TestFifthReview` in
  [`tests/test_openai_agents_gate.py`](../tests/test_openai_agents_gate.py).
  - The most serious. A single-dispatch tool with nothing registered was accepted. The
    SDK checks every call of a model turn before any tool body runs. So an
    implementation registered during the same turn, by another tool call or by the
    tool's own first use, ran without having been judged. Every single-dispatch function
    is now refused when the tool is gated, whether or not anything is registered.
  - A single-dispatch function that is a callable object's `__call__`, under a
    `functools.wraps` wrapper, was not found. The question is now asked of every
    callable `_reached_callables` finds, which follows `__call__`.
  - A single-dispatch function was recognised by one code object read at import. If
    `functools` was reloaded, or `functools.singledispatch` was replaced before the
    import, one was not recognised, and one kind of replacement made the package's
    import raise. It is now recognised in three ways, any one of which is enough, and
    whatever stands at `functools.singledispatch`, the import goes on.
  - `_agent_tool_parameters_reason` named the wrong cause for some fields: a pattern
    field, a list of nested models, a model with a validator. Two sentences of the
    README overstated what is found.

- **Round six**, on the changes that close round five, found seven things. The same
  changelog entry closes them, and they are pinned by `TestSixthReview` in the same
  file.
  - The most serious, and in 0.2.0 too. A `functools.partialmethod` hid the callable it
    holds. Read from a class, or from an object when the held callable has no `__get__`,
    it showed the gate the held callable's parameters, and nothing read what was under
    that callable. A single-dispatch function or a wrapper with a parameter of its own
    there ran with a value no policy judged. A callable that is or carries a
    partialmethod is now refused, whatever it holds.
  - A `weakref.proxy` of a single-dispatch function was accepted: the walk read
    `__wrapped__` through the proxy and stepped past the dispatcher. A weak proxy is now
    refused.
  - An ordinary event bus, a function that closes over a `dispatch` function over a
    `registry` dict, was refused as a single-dispatch function. The closure test now
    also asks for the two other names `functools` uses.
  - The README said a change to a tool's function is refused on every call. A change a
    tool body makes is seen from the next model turn, not by the other calls of the
    same turn. The README says so now.
  - Two sentences were not true: that the gate's walk takes every step the kernel's
    walk takes, and that no code of the object runs. Both now say exactly what is read
    and how.
  - The refusal's advice, "dispatch inside its body", could be read as "call the
    dispatcher from a plain function", which is not read. It now says to branch on the
    type.
  - Five mutations of the gate passed the suite. Each is now killed by a test.

- **Round seven**, on the changes that close round six, confirmed those closed and found
  no call a model can cause to run unjudged. It found two ordinary stacks of decorators
  that run a wrapper's own parameter unjudged. Both come from how the kernel's walk in
  `recusal` 0.15.0 and 0.15.1 reads them, both are in 0.2.0 too, and neither is fixed in
  0.2.1: the fix is in the kernel, merged in
  [#299](https://github.com/philpaz/recusal/pull/299) and released in `recusal` 0.16.0.
  They are the first two items below. It also found sentences that overstated what the
  walk reads, which 0.2.1 corrects, and refusal reasons whose advice or wording is the
  third and fourth items.

**Open items.**

- A `functools.partial` that carries a `__wrapped__` (a decorator written with
  `functools.update_wrapper` over a partial) was read as a pass-through, so a wrapper
  under it with a parameter of its own ran that parameter unjudged. Closed beside
  `recusal` 0.16.0, which 0.2.2 requires; open in 0.2.0 and 0.2.1 beside `recusal`
  0.15.0 or 0.15.1.
- `functools.wraps` written above `functools.lru_cache`: the cache names one function and
  calls the wrapper it was built over, which was not read. Closed and open as the item
  above.
- Four refusal reasons advised calling the function from a plain function and
  registering that one, without saying that what its body calls is not read, and a
  fifth, for a callable the gate cannot question, advised registering one plain
  function. In 0.2.2 every reason that gives that advice says so, and a test holds
  them to it.
- Two refusals named only an exception class (`DeclaredSignature` for the `decorator`
  package, `TypeError` for a wrapper over `wrapt.ObjectProxy`), with no cause or advice.
  In 0.2.2 a `DeclaredSignature` has a reason with both. The other is open.
- A single-dispatch function that a wrapper calls from a closure, a global or an
  attribute, and not through `__wrapped__`, is not found, and neither is one a plain
  function's body calls. The README lists it under what the gate does not see.
- A change a tool body makes to another tool's function is not seen by the other calls
  of the same model turn. The README lists it there too.
- The reasons given for the kernel's refusals (`DispatchedAtCallTime`, `HiddenWrapper`,
  `PartialMethodSignature`) were tested with stand-in classes of those names. In 0.2.2
  each class the walk of `recusal` 0.16.0 raises is tested with a real tool of that
  shape and the kernel's own class (`TestKernelRefusals` in
  [`tests/test_openai_agents_gate.py`](../tests/test_openai_agents_gate.py)). An
  `UnreadCache` is raised there by shortening what the cache lists, as the kernel's own
  test does: no supported interpreter gives one.
- Found by the review of 0.2.2 before its release, in 0.2.1 too, open beside
  `recusal` 0.16.0, and closed in 0.2.3, which requires `recusal` 0.17.0. The first
  two are closed by the gate's own walk, which now follows what a cache named again
  calls (the kernel's `cache_target`) and asks its own questions there, and by the
  kernel's walk of 0.17.0 (the last entry under the kernel's rounds above), which
  refuses them as well; the last two by that walk alone. Each is held as refused by a
  test named `test_closed_` in `TestStatedLimits` in the same file:
  - Behind a `functools.lru_cache` named again for another function, the gate's own
    questions were not asked in 0.2.2: its walk followed what the cache names. The
    kernel's walk of 0.16.0 read what the cache calls, and refused a single-dispatch
    function there only once an implementation was registered, and a weak proxy not at
    all. A single-dispatch function with nothing registered was gated where the wrapper
    that reaches it carries none of the dispatcher's attributes
    (`functools.partial(dispatcher)`, a `functools.wraps(dispatcher, updated=())`
    wrapper, a class-based decorator that sets only `__wrapped__`). An implementation
    registered after a call was judged ran for it, and the judged call itself could
    register it. The declared parameters ran with the judged values; a parameter the
    implementation adds ran at its default.
  - Behind such a cache, a `weakref.proxy` hid what stood behind it beside 0.16.0: a
    wrapper with a parameter of its own, with no dispatcher anywhere, and a dispatcher
    with an implementation registered before the tool was gated, which ran on every
    turn and was never refused.
  - A decorator that holds a `functools.wraps` wrapper which takes the tool's own
    parameters in another order was gated beside 0.16.0, and the function ran with the
    values swapped. The same wrapper on the `__wrapped__` chain was refused. This was in
    how the kernel read a held wrapper.
  - A decorator that holds a `functools.wraps` wrapper with a parameter of its own was
    gated beside 0.16.0 where the way from that wrapper to the function passes a
    class-based decorator, a callable object, a `functools.partial` that carries a
    `__wrapped__`, a weak proxy, a cache named again or a second held wrapper. The
    kernel's entries for 0.16.0 stated these as not found; its walk of 0.17.0 follows
    them.
- Refused although they run correctly beside `recusal` 0.16.0, and gated by 0.2.1
  beside `recusal` 0.15.1: a decorator that holds a cache named again for the function
  over anything but a plain function, a cache named again over a
  `functools.partial` of a second cache or of a `staticmethod` object, and a
  `functools.partial` of a `staticmethod` object under a decorator written with
  `functools.update_wrapper` over a `functools.partial` (under an ordinary
  `functools.wraps` decorator 0.2.1 refused that one too). The package page
  and the changelog entry for 0.2.2 say so, with the two the kernel's own entries
  state: a facade that does pass its bound argument on, and a declared signature that
  matches the real parameters.
- Found in review round nine of `recusal-openai-agents-mcp`, and closed in 0.2.2:
  arguments that did not arrive as JSON text (a `dict`, a list, a number) left the gate
  as a `TypeError`, on the hosted approval callback that package builds on this one's
  `refusal`. Nothing was approved, but it was an exception and not a refusal. The one
  place the package decodes arguments now refuses them before the policy runs, for the
  hosted seam, a function tool and an agent tool alike, and an empty `dict` or list,
  `0` and `False` are no longer read as no arguments. The type is asked exactly and the
  value is never asked whether it is true, so an instance of a subclass of `str` or
  `bytes` is refused too. Pinned by `TestArgumentsThatAreNotText` in the same file.
- Found by the confirmation review of 0.2.2, in 0.2.1 too, and open, as part of what
  stands behind a `weakref.proxy` behind a cache named again: a second cache named
  again that calls a `functools.partialmethod` through a `functools.partial` or a
  wrapper is gated, and the callable the partialmethod holds runs with a parameter of
  its own at its default. Built directly over the method, that second cache is refused,
  only because `functools.lru_cache` copies the partialmethod's mark onto it. Without a
  proxy of a cache between, the kernel's walk reaches the partialmethod and refuses it.
  Closed in 0.2.3: the gate's own walk follows what the outer cache calls and refuses
  the proxy, and the kernel's walk in 0.17.0 refuses it too. Tests in
  `TestStatedLimits` hold each shape as refused.
- The fourth item the review of 0.2.2 left open, and open in 0.2.3, narrower: what the
  kernel's walk raises for a callable it cannot read, other than by a class of its own,
  is refused with the name of the exception class alone (a cache named again over a
  `functools.partial` of a second cache: "cannot be inspected (ValueError)"). Beside
  `recusal` 0.17.0, 0.2.2 refused the three classes that kernel adds that way too
  (`WeakProxy`, `OpenDispatch`, `ProxiedCallable`); in 0.2.3 each has a reason, held by
  `TestKernelRefusals`.
- Found while 0.2.3 was prepared, in 0.2.2 too, and open in 0.2.3: the kernel's stated
  limit of its name rule for a bound place reaches this gate. A held wrapper with a
  required parameter of its own in the leading place, under a method decorator that
  keeps the object, is gated, and the function runs with the judged values one place
  off (judged `sql="S"`, `force=True`; ran `sql=True`, `force=False`). The kernel's
  entry for 0.17.0 states it; the package page stated it under what the gate does not
  see, from 0.2.3. Closed in 0.2.4, which requires `recusal` 0.17.1: its walk refuses
  a held wrapper that takes the object's place under another name than the function it
  hands the call to; held by
  `test_closed_a_held_wrapper_whose_leading_place_is_taken_for_the_objects`.
- Refused although they run correctly beside `recusal` 0.17.0, and gated by 0.2.2 beside
  `recusal` 0.16.0, each run through the gate while 0.2.3 was prepared: a weak proxy of
  a plain function and a single-dispatch function nothing is registered on, each behind
  a cache named again; a class-based decorator that hands its attributes on with
  `__getattr__` over a function that names a `__wrapped__`; a decorator that holds a
  wrapper in another order and calls it by keyword; a decorator that holds a weak proxy
  of a helper; and a decorator that holds a cache named again for another function
  over a `functools.partial`. The package page and the changelog entry for 0.2.3 list
  them with what to write instead.
- Found by the reviews of 0.2.3 before its release, and answered in it:
  - A method facade that drops its object, over a function whose first parameter has no
    default, was gated (in 0.2.2 too) and ran with every value one place off, because
    the SDK passes every declared parameter by position. The kernel's walk of 0.17.0
    reads it. The gate refuses it itself where the dropped place is not named `self` or
    `cls`, and the same shape through a `functools.partial`. Where it is so named, a
    method decorator that forgets to pass the object on is gated and runs every value
    one place off (judged `sql="S"`, `force=True`; ran `self="S"`, `sql=True`,
    `force=False`): the signature cannot tell it from the ordinary decorated method. That
    is open, found by the confirmation review, and stated on the package page; held by
    `test_open_a_method_decorator_that_forgets_the_object`. Held by `test_closed_a_method_facade_that_drops_its_object` and
    `test_closed_a_partial_that_binds_an_argument_a_wrapper_drops` in `TestStatedLimits`.
  - Followed literally, the advice of 11 of 15 reasons gave a gated tool that ran the
    cause: it was to call the refused function from a plain function, whose body the
    gate never reads. Every reason now advises removing the cause, and
    `TestReasonAdvice` (14 tests) follows each piece of advice and runs the result.
  - A callable object whose class has a member named `partialmethod`, behind a cache
    named again, was refused, which 0.2.2 gated: the gate asks that name, which Python
    never reads, and now only of what the object itself holds.
  - Stated, not changed: a bounded cache named again over a callable that cannot be
    weakly referenced is listed on every check, once more by the gate than by 0.2.2.
- 0.2.4, beside `recusal` 0.17.1, with the review probes of 0.2.3 run again beside that
  kernel (no new review round):
  - Closed by the walk of 0.17.1, each gated by 0.2.3 beside 0.17.0 and run one place
    off: the held wrapper above; a held `functools.wraps` wrapper that takes the object
    under another name and drops it; a method decorator that takes the object as `self`
    over a class method's `cls` and forgets to pass it on; and, found by the probes, a
    facade that drops its object over a module function whose first parameter is named
    `cls`, which the gate's own rule does not refuse. Each is held by a test named
    `test_closed_` in `TestStatedLimits`.
  - Refused although they run correctly, by the same walk: a method decorator that
    takes the object under another name than the method has for it and hands it on, a
    held wrapper that does the same, and a held helper whose chain of `__wrapped__`
    comes back on itself. The package page lists them with what to write instead.
  - The note of 0.2.3 that said not to follow the kernel's advice to call the refused
    function from a plain function is gone: no text of 0.17.1 advises it. Found while
    0.2.4 was prepared: the kernel's advice to take a bound argument under the name the
    function has for it and hand it on by position, followed literally where another
    wrapper on the way keeps the object, gives a tool that is gated and runs one place
    off (the open method decorator that forgets the object). The two reasons that quote
    that advice now say so before it, and `TestReasonAdvice` follows both the kernel's
    advice and the gate's on a real tool of each kind.
  - Open, and stated on the package page: a method decorator that forgets the object
    where it takes it under the name the method has for it, in `*args`, or names the
    method's parameters, or calls a held wrapper whose leading place has the method's
    name; and a held wrapper that names nothing as `__wrapped__`, takes the object under
    another name and drops it. The kernel's entry for 0.17.1 states each under "Still
    read, by design".

- 0.2.6, beside `recusal` 0.18.0 (above). It is not a
  review round.
  - Closed, each stated as open or as not found up to 0.2.5, which gated it: a method
    decorator that names the method's parameters and passes them on without the object,
    and one that keeps the object and calls a held wrapper whose leading place has the
    method's name (each ran every judged value one place off); and a wrapper with a
    parameter of its own handed in as the argument a named `functools.partial` binds
    (its parameter ran at its default). Each is held by a test named `test_closed_` in
    `TestStatedLimits`.
  - Closed: the fourth item the review of 0.2.2 left open. A callable the walk cannot
    read is refused with the kernel's reason, which says what could not be read and
    what to register and passes on none of the words raised, where 0.2.5 named an
    exception class alone.
  - Open, and stated on the package page: a restating wrapper that drops the run context
    (found by a second reading of the change as first prepared, in 0.2.5 too; closed by
    0.2.7, below); a method decorator that forgets the object
    where it takes it under the name the method has for it or in `*args`; a held
    wrapper that names nothing as `__wrapped__`, or that its decorator keeps anywhere
    else than its closure or a module global its code names; a `functools.partial` that
    a pass-through holds, or that carries no `__wrapped__`; and a held object whose
    `__call__` is not a plain method, over a plain function with nothing bound on the
    way.

- 0.2.7, beside `recusal` 0.18.2, released (tag `recusal-openai-agents-v0.2.7`,
  2026-12-02). It is not a review round; the change was reviewed before release.
  - Closed, stated as open in 0.2.6 and gated by 0.2.5 and 0.2.6: a restating wrapper
    that drops the run context, which ran every judged value one place off. The kernel's
    rule L refuses it, and the wrapper of the same signature that hands the context on,
    although it runs correctly: the context-restating family on the package page, which
    the differential generates in full.
    `test_a_restating_wrapper_over_the_run_context_is_refused` holds both through
    `Runner.run` and `Runner.run_streamed`, where
    `test_open_a_restating_wrapper_that_drops_the_run_context` held the first as gated.

**Where you can help.**

- Read `_steps`, `_reached_callables`, `_held_partialmethod`, `_dispatch_function`,
  `_dispatch_method` and `_agent_tool_parameters_reason` in
  [`_gate.py`](../adapters/openai-agents/src/recusal_openai_agents/_gate.py).
- Run the adapter's tests against an `openai-agents` release newer than the one in
  [`adapters/openai-agents/tested-with.txt`](../adapters/openai-agents/tested-with.txt).
- The scripts of this review are not in the repository. The differential of 0.2.6
  against 0.2.5 is: run `python tools/differential/openai_agents.py --summary` against
  your own checkout, and write a decorator of one of the page's eleven families that is
  not as the page says.

## `recusal-openai-agents-mcp`

**Where it stands.** `recusal-openai-agents-mcp` 0.2.1 is the release with the fixes of
rounds five to ten, in [#309](https://github.com/philpaz/recusal/pull/309); 0.2.0 (tag
`recusal-openai-agents-mcp-v0.2.0`, 2026-11-22) has the fixes of the rounds before them,
merged in [#297](https://github.com/philpaz/recusal/pull/297) with those of
`recusal-openai-agents`. 0.2.1 requires `recusal` 0.16.0 and `recusal-openai-agents`
0.2.2 (0.2.0 required 0.15.0 and 0.2.0). The review continues: its package page states
what is open, and what each round did not cover is below.
[Package](../adapters/openai-agents-mcp/README.md).

**The rounds.** The same commits as `recusal-openai-agents`, on
`review-history/openai-agents`: a first commit, rounds two to four, and a fifth round that
found the open items below.

- **The first commit** (`bfc41e5`). The gate judged the arguments as sent while the
  server converted types and filled its schema's defaults: `dry_run` sent as the string
  `"false"` passed a policy and ran as `False`, and an empty call ran the server's
  defaults. The arguments are now checked against the tool's listed schema and completed
  with its listed defaults, and the completed arguments are judged, recorded and sent.
- **Round two** (commit `dcbe813`). The first schema check was too weak: a value the
  server would convert one level down, and a default nested inside an object, ran
  unjudged. The gate now validates against the whole listed schema and writes every
  listed default at every depth.
- **Round three** (commit `bab48e3`). A default listed inside an alternative of a
  property's own `anyOf`, the shape zod publishes, ran unjudged. JSON text for a
  parameter that may be null ran as null. And checking a call against a schema that
  refers to itself could hold the event loop for minutes. All three fixed.
- **Round four** (commit `e216933`). The gate had predicted from the schema
  which form of a union a server runs, and the two SDKs do not follow the schema there.
  The class is closed by rule: an object is refused where the schema offers more than
  one object form, unless a tag tells them apart. The gate no longer evaluates a
  server's regular expressions on the model's text. The commit cites generated spaces of
  calls against a zod server and a Python server. Those scripts are not in the
  repository.

**Open items**, from round five, as 0.2.0 was released. The untrue sentence is corrected
in 0.2.0, and the 0.2.0 package page states the others; none of the others is fixed in
0.2.0. The changes that answer them, and the findings of a sixth round on those changes
(JSON text nested deeper, or holding a longer integer, than the gate's own Python
decodes ran as a list on a server under another Python; and the time one call takes
grew with what the model sent, which a ceiling on the steps of one call now bounds)
and of a seventh round (a check that failed wrote out the whole value, at every level
of a schema that nests, which no step counted; a subschema that declares a draft, and
a `$ref` back to a root that declares one, were checked by none of the gate's own
keywords; and the steps did not bound the size of a call, which a ceiling on the size
of one call's arguments now does) and of an eighth round (on a Python without the
limit on the digits of an integer, one long integer made the size check quadratic,
so an integer of more than 4,300 digits is now refused from its bits on every Python;
the gate's own readings of the arguments recursed, so their time moved with the depth
the sender nested at; a call a little over the size ceiling was read almost to its
end; the gate read a `$ref` its own way; and three exceptions left the gate
uncaught) and of a ninth, a tenth and an eleventh round (below),
are in the changelog entry for 0.2.1. 0.2.1 copies a call's arguments with the
kernel's `recusal.invocation.detached`, as 0.2.0 does, and requires `recusal` 0.16.0,
the first whose copy does not recurse.

- **The most serious.** In 0.2.0 a model can still stall the agent's process. Under
  `uniqueItems`, integers chosen to share one hash make the uniqueness check slow, and
  the step allowance does not count that work (`_unique_items`, `_key` in `_schema.py`).
- **Not seen, now stated on the package page.** A zod server that converts text
  (`z.coerce`) beside another type in a union reads a string by JavaScript's rules, and
  the gate reads number text by Python's. A Pydantic server converts the keys of a `dict`
  parameter, and the key type is not in the listing. An integer too large for a double on
  a zod `integer` parameter, which the README now names beside a `number` parameter. A
  member the schema lists that a Pydantic server ignores or reads from elsewhere, and a
  union a Pydantic server reads left to right (`union_mode='left_to_right'`).
- **A sentence that was not true, corrected in 0.2.0.** The README, the module text and
  the changelog said the schema is read once, when the listing is read. It is read at the
  first call after each listing, which they now say.
- **Wrong advice.** The refusal reason "Send the value as JSON, not as text" is wrong
  where the text is not that number, such as a zip code. The reason should tell the
  server's author to type the parameter `str`.
- **Cost, to be stated.** The rule on JSON text also refuses strings on zod servers,
  which never decode them. Checking `unevaluatedProperties` on a very large hand-written
  schema is slow. The gate costs many times the server's own validation.
- **Tests.** Not pinned by a test: `_stray` with `unevaluatedProperties`, and the upper
  side of `_STEPS_PER_VALUE`.
- **Not verified.** Whether a hand-written `anyOf` of two `required` lists is refused by
  the union rule.

**Round nine** (2026-11-27, of the 0.2.1 changes as they stood after the eighth; the
fixes are in the same changelog entry).

- **What it found.** A `$ref` to a place no keyword the scan knows holds was validated
  against and never read, so a `patternProperties` there had `jsonschema` run the
  server's regular expression on member names the model chose, and a schema that never
  ends was not refused as one. The three stricter readings admitted what the schema
  forbids under `not`, as the condition of an `if`, in a `oneOf` and under
  `maxContains` (`0.0` under `{"not": {"const": 0}}`), and `pattern`, never evaluated,
  refused every string under a `not` with a reason that was not true. A member named
  `default` was taken for the keyword, which refused every call of a Pydantic tagged
  union with the tag `"default"`. A step did not count what a wide schema costs (a
  model of 2,000 optional fields, an `allOf` of 1,000 empty schemas). A member name
  that failed `propertyNames` was reported as the object failing `enum`. A server that
  lists one tool name twice was read by its last listing where the SDK calls its
  first. And, as a consequence nobody was told of: the defaults the gate writes are
  values the call set, which a Pydantic partial-update tool acts on.
- **What closed it.** Whatever a `$ref` names is read by the scan's rules, wherever it
  stands. What stands under one of the four keywords is read by two bounding readings,
  and a call they answer differently for is refused as not decided, with the keyword
  and the cause. Maps of names (`dependentRequired`, a `discriminator`) are read as
  names. The names a schema lists are looked up, not looped over, and the subschemas
  that check nothing, the names of a `dependentRequired` list and the values of a
  default are counted. The reason for `propertyNames` says it is a member's name. A
  tool listed twice is refused. The consequence of the written defaults is stated on
  the package page and the design is not changed. Tests: `TestNinthReview` in
  `tests/test_openai_agents_mcp_gate.py`, and in
  `tests/test_compat_openai_agents_mcp.py` a comparison with `jsonschema` as it ships
  (round ten extended it and gives its counts) and a count of what is handed to
  Python's `re` module (no pattern of a listed schema, across those and 13,041 more).
- **What it did not cover**, by its own list: the timing figures on the package page;
  the measuring tool's `stack` mode; Python 3.10; real transports (stdio, HTTP);
  `_audit.py` beyond the package's own tests; `tool_filter`, `cache_tools_list`,
  `MCPServerManager`, realtime agents, a resumed `RunState` and a rejected approval;
  the internals of `recusal_openai_agents`, and hosted MCP in a real run; a live zod
  server; the kernel's `decide` and its fingerprint; the pages sentence by sentence;
  the wide-schema cost on 0.2.0; and six cases of its fuzzing that it did not read.
- **Still open after it.** The steps did not count what `jsonschema` itself reads of a
  schema for `unevaluatedProperties` and `unevaluatedItems`, nor the walk of a `$ref`
  pointer of many parts (round ten closed the first, and bounded the second by the
  characters of a reference, not by its parts: see round eleven). A hosted approval whose `arguments`
  is not text raised `TypeError` in `recusal-openai-agents`, which this package builds
  on (found by this round, belongs to that package): `recusal-openai-agents` 0.2.2
  refuses such an approval, and 0.2.1 of this package requires it. The time tables on
  the package page are of the code before round eight.

**Round ten** (2026-11-27, of round nine's changes; the fixes are in the same
changelog entry). It confirmed every finding of round nine closed, found no ordinary
Pydantic schema refused that 0.2.0 sends, and compared 1,213,330 calls with
`jsonschema` without one the gate sends and `jsonschema` rejects, outside what follows.

- **What it found.** One shape the gate still sent although the schema forbids it: an
  `if` beside `unevaluatedProperties` or `unevaluatedItems`, under a keyword that turns
  a failure into a pass. What `jsonschema` gathers as evaluated takes the branch of
  the `if` on one reading's own answer, so neither of round nine's two readings was a
  bound there. One place where the gate and `jsonschema` as it ships disagree and the
  gate is right: `uniqueItems`, which `jsonschema` checks by sorting. Two ways a small
  listed schema held the event loop: definitions that each name the next one twice
  beside `unevaluatedProperties` (two minutes for 1.8 KB of schema), and a `$ref` of a
  million characters. A listing the SDK's server hands out and does not keep, which
  left the gate judging by the schema before it (suspected from the SDK's source,
  then reproduced). And sentences that said more than is so: what reaches Python's
  `re` module while a listing is read, what the SDK does with a tool listed twice,
  and a reason that named a list where an item of it was meant.
- **What closed it.** The gate works out what was evaluated itself, as a bound for
  each reading, once for a schema and a value, with steps; a `$ref` has a longest
  length; the gate reads the listing that was handed out beside the one the server
  object keeps, and lists again or refuses where they differ. The `uniqueItems`
  difference is stated on the package page and held by the comparison, which is now
  made with `jsonschema` compared pairwise for that keyword and counts the calls
  where `jsonschema` as it ships differs. The sentences are corrected. Tests:
  `TestTenthReview` in `tests/test_openai_agents_mcp_gate.py`, and in
  `tests/test_compat_openai_agents_mcp.py` the comparison (245,248 calls, a family
  for this shape among them) and a test of which patterns are run while a listing is
  read.
- **What it did not cover**, by its own list: timings beyond their order of
  magnitude, and the time tables on the package page; the measuring tool's `stack`
  mode; Python 3.10; real transports; a live zod server; `_audit.py`; hosted MCP in a
  real run; `tool_filter`, `cache_tools_list`, `MCPServerManager`, realtime agents, a
  resumed `RunState` and a rejected approval; a proof that the two readings are
  bounds; sentences outside the diff it reviewed; and the 2019-09 `unevaluatedItems`
  path where `jsonschema` raises `TypeError` on `items: true`.
- **Still open after it.** No proof of the bounds: the evidence is the comparison.
  Reading a listing is not counted in steps (once for a listing; round eleven says
  what it grows with). The time tables on the package page are of the code before
  round eight. And what round eleven found.

**Round eleven** (2026-11-27, of round ten's changes; the fixes are in the same
changelog entry).

- **What it confirmed.** The shape of round ten closed, over about 2.2 million calls
  (about 1.6 million on grids built by hand and about 0.6 million from two random
  generators), none of them sent although `jsonschema` rejects it; the handling
  of a listing that is handed out and not kept; the longest reference; the step counts
  the package page states; and no ordinary schema refused that was sent before.
- **What it found.** A list no step counted. A call notes each doubt the two readings
  meet, and an answer that is worked out once kept every note and wrote them all into
  the list again each time it was used again: definitions that each name the next one
  twice doubled them (67 million notes and a peak of 4.2 GB for 1,920 characters of
  schema and an argument of one character, in 169 steps), and one definition of many
  doubts named many times multiplied them. Present since round nine. One sentence of
  the package page that was not so (the gate judges by the most recent listing, not
  by the one an agent was handed), one about what is not counted that needed
  checking again, and a figure in the changelog.
- **What closed it.** An answer that is worked out once keeps one note, the kinds of
  doubt and the last keyword not decided, and adds that one when it is used again; a
  reason reads nothing else of the notes. Looking for the same fault elsewhere found
  one more collection that a reference fills for one step, what the keywords of a
  subschema evaluated, and a step is now counted for each member where one is gone
  into. The sentences are corrected. Tests: `TestEleventhReview` in
  `tests/test_openai_agents_mcp_gate.py`, which count the notes of a call and assert
  that they do not grow with the depth and grow by one for each naming.
- **What it did not cover**, by its own list: 21 of the 24 object parts and 14 of the
  16 list parts of its grid; the race inside the SDK's own server classes; Python
  3.10; real transports; a live zod server; `_audit.py`; timings beyond their order of
  magnitude; the doubling case at 28 definitions and more; the changes of
  `recusal-openai-agents` 0.2.2 beyond one probe; sentences outside the diff it
  reviewed; and a proof of the bounds.
- **The confirmation pass** (2026-11-27, of the fix above). It compared 2,234,030 calls
  line by line between the code before the fix and after: none differs in what is
  sent, in what is refused or in a reason. The doubling case ends with 3 notes at
  every depth it ran (10 to 26) and a peak of 96 MB. Six other routes were measured
  for memory, and nothing grew without steps. It found one cost the page did not
  state: a `$ref` of many pointer parts inside the 1,024 characters allowed (190
  parts took the check of 30,000 integers from 0.3 s to 3.2 s for the same steps;
  500 parts are refused when the listing is read). It is stated on the page and not
  changed. It did not cover: the doubling case on a Python other than 3.12 or at 28
  definitions and more; the rest of its grid; clean timings of its memory probe;
  real transports; a live zod server; `_audit.py`; the race inside the SDK's own
  server classes; and a proof that gathering the notes loses none.
- **Still open after it.** No proof of the bounds. Reading a listing, and the walk of
  a `$ref` pointer of many parts, are not counted in steps. The time tables on the
  package page were measured again on the code of 0.2.1.

**Where you can help.**

- Read `_unique_items`, `_key`, `_number_text` and `_members` in `_schema.py` on the
  branch `fix-openai-agents-gates`.
- Point the gate at an MCP server you run, list its tools, and report a call that is
  refused though the server would run it, or a value the server ran that the policy was
  not shown.
- The two generators, for a zod server and for a Python server, are not in the
  repository. Writing them under `tools/review/` would let anyone rerun them.
- The changelog entry names the servers the findings were reproduced against: one built
  with the MCP Python SDK and one built with the TypeScript SDK and zod. A server built
  another way is not in the record. Try yours.

## How to help

- **Read the code.** Each section above names the functions that carry the rules. A gate
  is one file in each package: `adapters/<package>/src/<module>/_gate.py`.
- **Run the review scripts against your own stack.**
  [REVIEW.md](REVIEW.md#reproducing-a-number) has the commands: one set of generated
  turns for all nine adapters, and three deeper scripts for `recusal-openai`. Scripts as
  deep for another package are a welcome contribution.
- **Report a security gap privately**, not in a public issue:
  <https://github.com/philpaz/recusal/security/advisories/new>.
- **Contribute.** [CONTRIBUTING.md](../CONTRIBUTING.md) says how, and what a good pull
  request looks like. The open items above are a list of places to start.
- **Credit.** Contributors are credited in the [changelog](../CHANGELOG.md) and in the
  [Contributors](../README.md#contributors) section of the README.
