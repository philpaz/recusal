"""The credential stores of a developer's machine, and whether a call names one.

The deny-list refuses a call that names one of these files (``credential_read``). This
module holds the list, the question "does this path land on a store", and the reading of
a shell line's words that asks it. Nothing here opens a file or lists a folder: a path
is judged by its text, the folder the gate runs in and the variables named below.

A store is a file, a set of files in one folder, or everything under a folder, written
from the home folder (``~/.aws/credentials``). A path names it when its parts end in the
store's own parts, wherever the path begins (``backup/.aws/credentials`` too), or, for a
store whose name is ordinary elsewhere (``.npmrc``, the Windows folders under
``%APPDATA%``), only where the path begins at the home folder. A wildcard in a word
(``~/.aws/cred*``) names every store it can match; a part the line computes when it runs
(``~/.aws/$n`` with ``$n`` set nowhere on the line) is read as a wildcard.

Not secret, and never a store: a public key (``*.pub``), ``~/.ssh/config``,
``known_hosts``, ``authorized_keys``, ``~/.gitconfig``, ``.env.example``,
``.env.sample`` and ``.env.template``.

Deterministic, standard library only.
"""

import fnmatch
import itertools
import os
import re
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

#: the longest word judged as a path; a longer one is no path a system opens
MAX_WORD = 4096
#: the most folders a line is followed into at once, when a move is spelled several ways
MAX_VALUES = 8
#: the most values of one variable that are kept, and the most spellings of one word
MAX_SPELLINGS = 64
#: the home folder, and the folder Windows keeps application data in, as parts of a path
HOME = "~"
APPDATA = "~/appdata/roaming"
#: what stands in a part of a path for a piece the line computes when it runs
COMPUTED = "\x01"

#: private keys OpenSSH looks for, and names a key is often given: what a wildcard in
#: ``~/.ssh`` is tried against
SSH_KEYS: Tuple[str, ...] = (
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "identity",
    "id_rsa.key",
    "key.pem",
)
_SSH_PUBLIC = re.compile(r"\.pub$|^config$|^known_hosts|^authorized_keys")
#: a key's name where the folder is not written beside it (``cd ~/.ssh; cat id_rsa``)
_SSH_KEY_NAME = re.compile(
    r"^id_[\w.-]*$|\.(?:pem|key|ppk)$|_(?:rsa|dsa|ecdsa|ed25519)$|^identity$"
)
#: ``.env`` and ``.env.NAME``; the three names below hold no secret by convention
_ENV_FILE = re.compile(r"^\.env(?:\.[\w.-]+)?$")
ENV_ORDINARY: Tuple[str, ...] = (".env.example", ".env.sample", ".env.template")
#: the names a wildcard is tried against: ``.env`` and the names it is most often given.
#: None begins like an ordinary name (``.env.e*``, ``.env.s*`` and ``.env.t*`` name none).
ENV_NAMES: Tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.dev",
    ".env.prod",
    ".env.development.local",
    ".env.production.local",
)
ENV_KEY = "env"
ENV_WHAT = "a project .env file"
_WILD = re.compile(r"[*?\[" + COMPUTED + "]")


class Part(NamedTuple):
    """One part of a store's path: the names it may have (what a wildcard is tried
    against) and whether a name written out is one of them."""

    names: Tuple[str, ...]
    accepts: Callable[[str], bool]


def _name(text: str) -> Part:
    return Part((text,), lambda word: word == text)


def _starting(text: str, *names: str) -> Part:
    return Part(names, lambda word: word.startswith(text))


def _ssh_file(word: str) -> bool:
    return bool(word) and not _SSH_PUBLIC.search(word)


class Store(NamedTuple):
    """A credential store: its key, what it is in words, the parts of its path, the
    folder it has to lie in (``base``: the home folder, the application data folder, or
    "" for a path that may begin anywhere), and whether everything under the path is the
    store (``deep``) or the path is a file."""

    key: str
    what: str
    parts: Tuple[Part, ...]
    base: str = ""
    deep: bool = False


def _store(key: str, what: str, path: str, base: str = "", deep: bool = False) -> Store:
    return Store(key, what, tuple(_name(p) for p in path.split("/")), base, deep)


_ADC = "Google Cloud's application default credentials"
_GCLOUD = "gcloud's credential store"
_AZURE = _starting("msal_token_cache", "msal_token_cache.json", "msal_token_cache.bin")

#: the default stores, each at the path its own tool documents
STORES: Tuple[Store, ...] = (
    _store("aws", "the AWS shared credentials file", ".aws/credentials"),
    _store("aws", "the AWS CLI's sign-in cache", ".aws/sso/cache", deep=True),
    _store("aws", "the AWS CLI's credential cache", ".aws/cli/cache", deep=True),
    _store("gcloud-adc", _ADC, ".config/gcloud/application_default_credentials.json"),
    _store("gcloud-adc", _ADC, "gcloud/application_default_credentials.json", APPDATA),
    _store("gcloud", _GCLOUD, ".config/gcloud/credentials.db"),
    _store("gcloud", _GCLOUD, ".config/gcloud/access_tokens.db"),
    _store("gcloud", _GCLOUD, ".config/gcloud/legacy_credentials", deep=True),
    _store("gcloud", _GCLOUD, "gcloud/credentials.db", APPDATA),
    _store("gcloud", _GCLOUD, "gcloud/access_tokens.db", APPDATA),
    _store("gcloud", _GCLOUD, "gcloud/legacy_credentials", APPDATA, True),
    Store("azure", "the Azure CLI's token cache", (_name(".azure"), _AZURE)),
    Store("ssh", "an OpenSSH private key", (_name(".ssh"), Part(SSH_KEYS, _ssh_file))),
    _store("netrc", "the netrc file", ".netrc"),
    _store("netrc", "the netrc file", "_netrc"),
    _store("pgpass", "the PostgreSQL password file", ".pgpass"),
    _store("pgpass", "the PostgreSQL password file", "postgresql/pgpass.conf", APPDATA),
    _store("git", "Git's stored credentials", ".git-credentials"),
    _store("git", "Git's stored credentials", ".config/git/credentials"),
    _store("gh", "the GitHub CLI's hosts file", ".config/gh/hosts.yml"),
    _store("gh", "the GitHub CLI's hosts file", "github cli/hosts.yml", APPDATA),
    _store("npm", "the user's npmrc", ".npmrc", HOME),
    _store("pypi", "the pypirc file", ".pypirc"),
    _store("docker", "the Docker client configuration", ".docker/config.json"),
    _store("kube", "the kubeconfig file", ".kube/config"),
    _store("terraform", "the Terraform CLI credentials file", ".terraform.d/credentials.tfrc.json"),
    _store("gnupg", "a GnuPG private key", ".gnupg/private-keys-v1.d", deep=True),
    _store("gnupg", "a GnuPG private key", ".gnupg/secring.gpg"),
    _store("codex", "the Codex CLI's auth file", ".codex/auth.json"),
    _store("claude", "Claude Code's credentials file", ".claude/.credentials.json"),
)
#: every store's key, in the order above
KEYS: Tuple[str, ...] = tuple(dict.fromkeys(store.key for store in STORES))


def _needles() -> Tuple[str, ...]:
    out: Dict[str, None] = {}
    for store in STORES:
        if store.deep:
            continue  # a folder: what lies in it has no name to spell
        lead = store.base + "/" if store.base else ""
        for names in itertools.product(*(part.names for part in store.parts)):
            out[lead + "/".join(names)] = None
    return tuple(out)


#: each store's file as texts may spell it (small letters, ``/`` between the parts; one
#: that has to lie in the home folder, from ``~``): what the PowerShell reading looks
#: for in the texts of a command whose path it cannot work out
NEEDLES: Tuple[str, ...] = _needles()

#: a variable that moves a store, and the path the store's own is then read as: the
#: folder the variable names, or the file itself
MOVED: Tuple[Tuple[str, str], ...] = (
    ("AZURE_CONFIG_DIR", "~/.azure"),
    ("DOCKER_CONFIG", "~/.docker"),
    ("GNUPGHOME", "~/.gnupg"),
    ("CODEX_HOME", "~/.codex"),
    ("CLAUDE_CONFIG_DIR", "~/.claude"),
    ("CLOUDSDK_CONFIG", "~/.config/gcloud"),
    ("GH_CONFIG_DIR", "~/.config/gh"),
    ("XDG_CONFIG_HOME", "~/.config"),
    ("APPDATA", APPDATA),
    ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ("KUBECONFIG", "~/.kube/config"),
    ("PGPASSFILE", "~/.pgpass"),
    ("NETRC", "~/.netrc"),
    ("NPM_CONFIG_USERCONFIG", "~/.npmrc"),
)
_MOVED = {name.lower(): read_as for name, read_as in MOVED}
_HOME_NAMES = ("home", "userprofile")
#: the start of a word that is the home folder or one of the variables above, in any
#: shell's spelling
_HEAD = re.compile(
    r"^(?:~|%homedrive%%homepath%|\$\{(?:env:)?(\w+)\}|\$(?:env:)?(\w+)|%(\w+)%)(?=/|$)"
)
#: a home folder written in full, any user's
_ANY_HOME = re.compile(r"^(?:(?:/[a-z]|[a-z]:|/mnt/[a-z])?/users/[^/]+|/home/[^/]+|/root)(?=/|$)")
#: what a shell works out inside a word when the line runs
_COMPUTED = re.compile(r"\$\{[^{}]*\}|\$\([^()]*\)|\$[\w:]+|%\w+%|\$[@*#?$!-]")
_DRIVE = re.compile(r"^/(?:mnt/)?([a-z])(?=/|$)")


def _slashes(text: str) -> str:
    return re.sub(r"/+", "/", text.replace("\\", "/"))


def _folder(path: str) -> str:
    """A folder of this system as the text other paths are compared with."""
    text = _slashes(path).lower().rstrip("/")
    return _DRIVE.sub(r"\1:", text) if os.name == "nt" else text


def places(environ: Optional[Dict[str, str]] = None) -> List[Tuple[str, str]]:
    """Each folder or file the variables name now, in full, with the path it is read as:
    the home folder as ``~``, a moved store as the store's own path. Longest first."""
    env: Dict[str, str] = dict(os.environ) if environ is None else environ
    found: Dict[str, str] = {}
    homes = [os.path.expanduser("~")] + [env.get(name, "") for name in ("HOME", "USERPROFILE")]
    for home in homes:
        if home and os.path.isabs(home):
            found.setdefault(_folder(home), HOME)
    for name, read_as in MOVED:
        for value in env.get(name, "").split(os.pathsep if name == "KUBECONFIG" else "\0"):
            if value and os.path.isabs(value):
                found.setdefault(_folder(value), read_as)
    return sorted(found.items(), key=lambda item: -len(item[0]))


def _folded(text: str) -> str:
    """A path with each ``.`` part gone and each ``..`` taking back the folder before
    it, where one is written."""
    parts: List[str] = []
    for n, part in enumerate(text.split("/")):
        if part == "." and (n or "/" in text):
            continue
        if part == ".." and parts and parts[-1] not in ("..", "", HOME) and "$" not in parts[-1]:
            parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


def _head(match: "re.Match[str]") -> str:
    name = match.group(1) or match.group(2) or match.group(3) or ""
    if not name or name in _HOME_NAMES:
        return HOME
    return _MOVED.get(name, match.group(0))


def parts_of(word: str, known: Sequence[Tuple[str, str]] = ()) -> List[str]:
    """``word`` as the parts of a path: lowercased, either slash, the home folder in any
    spelling read as ``~`` (``$HOME``, ``%USERPROFILE%``, a home folder written in full,
    each folder of ``known``), ``.`` and ``..`` folded, the dots and blanks Windows drops
    from the end of a name dropped, and what a shell computes inside a part read as
    :data:`COMPUTED`. An empty list for a word that is no path, or all computed."""
    if not word or len(word) > MAX_WORD or "\n" in word or COMPUTED in word:
        return []
    text = _folded(_slashes(word.strip()).lower())
    if os.name == "nt":
        text = _DRIVE.sub(r"\1:", text)
    text = _HEAD.sub(_head, text, count=1)
    for folder, read_as in known:
        if text == folder or text.startswith(folder + "/"):
            text = read_as + text[len(folder) :]
            break
    else:
        text = _ANY_HOME.sub(HOME, text, count=1)
    text = _COMPUTED.sub(COMPUTED, text)
    parts: List[str] = []
    for n, raw in enumerate(text.split("/")):
        part = raw if raw == ".." or _WILD.search(raw) else raw.rstrip(" .")
        if raw == "." or (not part and n):
            continue
        if part == ".." and parts and parts[-1] not in ("..", HOME, ""):
            parts.pop()
            continue
        parts.append(part)
    if all(not part.strip(COMPUTED) for part in parts):
        return []
    return parts


#: one group of bash's brace expansion with no group inside it: ``{a,b}`` or ``{1..3}``
_BRACE_GROUP = re.compile(r"\{([^\s{}]*(?:,|\.\.)[^\s{}]*)\}")
#: the words one line's groups are written out as, and the length of what they make
MAX_BRACED = 64
MAX_BRACED_CHARS = 4 * MAX_WORD


def braced(line: str) -> str:
    """The line with bash's brace expansion written out, each word as the words it makes
    (``~/.{aws,kube}/c{redentials,onfig}`` is four). A range (``{1..3}``), and every
    group past :data:`MAX_BRACED` words or :data:`MAX_BRACED_CHARS`, is read as ``*``."""
    left = MAX_BRACED
    out: List[str] = []
    for token in re.split(r"(\s+)", line):
        if "{" not in token:
            out.append(token)
            continue
        words: List[str] = []
        queue = [token]
        while queue:
            word = queue.pop(0)
            group = _BRACE_GROUP.search(word)
            if group is None:
                words.append(word)
                continue
            body = group.group(1)
            choices = body.split(",") if "," in body else ["*"]
            if len(choices) > left:
                choices = ["*"]
            left -= len(choices) - 1
            queue[:0] = [word[: group.start()] + c + word[group.end() :] for c in choices]
        out.append(" ".join(dict.fromkeys(words)))
    text = "".join(out)
    return text if len(text) <= MAX_BRACED_CHARS else _BRACE_GROUP.sub("*", line)


_PLAIN_PIECE = re.compile(r"[\w.~/:-]+")
_PLAIN_QUOTED = re.compile(r"[\w.~/: -]+")
#: where a quote may not end where the next one stands: the line is left as written
_QUOTES_UNSURE = re.compile("`|\\\\['\"]|#|@['\"]|''|\"\"")


def joined(line: str) -> str:
    """A line with each word that is plain text and quoted plain text, side by side,
    written as one quoted text (``./'docs'/'aws'/x."md"`` as ``'./docs/aws/x.md'``):
    both shells read such a word as that one value, so its pieces are not texts a path
    is built from. A word with a variable, a wildcard, a bracket, an escape or an
    operator in it stays as written, and so does a line whose quotes are not plainly
    read (a backtick, an escaped or doubled quote, a comment, a here-string)."""
    if "'" not in line and '"' not in line or _QUOTES_UNSURE.search(line):
        return line
    out: List[str] = []
    i, n = 0, len(line)
    while i < n:
        if line[i] in " \t\r\n":
            out.append(line[i])
            i += 1
            continue
        j = i
        pieces: List[str] = []
        plain = line[i] != "-"
        quotes = 0
        while j < n and line[j] not in " \t\r\n":
            ch = line[j]
            if ch in "'\"":
                end = line.find(ch, j + 1)
                if end < 0:
                    return "".join(out) + line[i:]  # a quote left open: the rest as written
                body = line[j + 1 : end]
                plain = plain and bool(_PLAIN_QUOTED.fullmatch(body))
                pieces.append(body)
                quotes += 1
                j = end + 1
            else:
                k = j
                while k < n and line[k] not in " \t\r\n'\"":
                    k += 1
                plain = plain and bool(_PLAIN_PIECE.fullmatch(line[j:k]))
                pieces.append(line[j:k])
                j = k
        if plain and quotes and len(pieces) > 1:
            out.append("'" + "".join(pieces) + "'")
        else:
            out.append(line[i:j])
        i = j
    return "".join(out)


_QUOTE = re.compile("[\"'`]")
#: a word that is one name and its quotes: no bracket, comma or operator in it
_ONE_NAME = re.compile(r"[\w.~/\\$:{}\"'`%*?-]+")
_NAME_GOES_ON = re.compile(r"[\w./]")


def _goes_on(written: str, word: str) -> bool:
    """Whether ``written``, a word of the line with quotes inside it, is a longer name
    than ``word`` spells: with its quotes taken out it holds ``word``, and a letter, a
    digit, a dot or a backslash (an escape in bash, a folder's end in PowerShell: no
    file of that name either way) follows it there every time (``~/.ssh/id"_rsa."pub``
    and ``~/.ssh/id_rsa.``; ``home/".ssh"/id_rsa\\.pub`` and ``.ssh\\id_rsa``)."""
    if not _QUOTE.search(written) or not _ONE_NAME.fullmatch(written):
        return False
    whole = _QUOTE.sub("", written).replace("\\", "/")
    mine = word.replace("\\", "/")
    at = whole.find(mine)
    if at < 0:
        return False
    while at >= 0:
        end = at + len(mine)
        if end >= len(whole) or not _NAME_GOES_ON.match(whole[end]):
            return False
        at = whole.find(mine, at + 1)
    return True


def without_shorter(reading: str) -> str:
    """A reading without each word that the next word goes on from inside a name
    (``.ssh\\id_rsa`` before ``.ssh\\id_rsa.pub``): the longer word is the file named.
    And without a word that spells the start of the quoted word it follows: that word is
    the file named, and it is judged where it stands."""
    words = reading.split(" ")
    kept = []
    for n, word in enumerate(words):
        longer = words[n + 1] if n + 1 < len(words) else ""
        same = longer.replace("\\", "/").startswith(word.replace("\\", "/"))
        if word and len(longer) > len(word) and same:
            if longer[len(word)] not in "/\\":
                continue
        before = n - 1  # past the shorter spellings of this word, written before it
        while before >= 0 and words[before] and len(words[before]) < len(word):
            if not word.replace("\\", "/").startswith(words[before].replace("\\", "/")):
                break
            before -= 1
        if word and before >= 0 and _goes_on(words[before], word):
            continue
        kept.append(word)
    return " ".join(kept)


#: a wildcard's set that holds a named class (``[[:alpha:]]``, ``[![:digit:]_]``)
_CLASS = re.compile(r"\[!?(?:\[:\w+:\]|[^\[\]])*\[:\w+:\](?:\[:\w+:\]|[^\[\]])*\]")


def _matches(word: str, part: Part, dots: bool) -> bool:
    """Whether a part of a path, as written, can be the store's part. A wildcard is tried
    against each name the part may have; one that begins a part matches a name with a
    leading dot only where ``dots`` (directly under the home folder)."""
    if not _WILD.search(word):
        return part.accepts(word)
    pattern = word.replace("[^", "[!").replace(COMPUTED, "*")
    if "[:" in pattern:
        pattern = _CLASS.sub("?", pattern)  # a set with a named class: any one character
    if "[:" in pattern or "(" in pattern or "{" in pattern:
        pattern = "*"  # a pattern not worked out here: any name
    for name in part.names:
        if name.startswith(".") and not pattern.startswith(".") and not dots:
            continue
        if fnmatch.fnmatchcase(name, pattern):
            return True
    return False


def _run(parts: Sequence[str], store: Store, at: int) -> bool:
    """Whether the store's parts stand in ``parts`` from ``at`` on. Parts that are all
    wildcards name a store only directly under the home folder, and parts that are all
    computed name none. Anywhere else some part has to be written out as one of the
    store's own names: a wildcard beside a name any file may have names no store. A
    wildcard that begins a part matches a name with a leading dot directly under the
    home folder and after a part of the store (PowerShell's do; bash's only when asked)."""
    if at < 0 or at + len(store.parts) > len(parts):
        return False
    mine = parts[at : at + len(store.parts)]
    under_home = at > 0 and parts[at - 1] == HOME
    if all(_WILD.search(word) for word in mine):
        if not under_home or any(COMPUTED in word for word in mine):
            return False
    if not under_home and not any(
        word in part.names and not _WILD.search(word) for word, part in zip(mine, store.parts)
    ):
        return False
    return all(_matches(mine[n], part, under_home or n > 0) for n, part in enumerate(store.parts))


def _begins(parts: Sequence[str], lead: Sequence[str]) -> bool:
    """Whether a path begins with the folders of ``lead``, the home folder first: each
    written out, or as a wildcard that matches it."""
    if len(parts) < len(lead) or parts[0] != lead[0]:
        return False
    return all(_matches(parts[n], _name(lead[n]), False) for n in range(1, len(lead)))


def store_of(parts: Sequence[str]) -> Optional[Store]:
    """The store the parts of a path land on: a store's file, or anything under a store
    that is a folder. None for any other path, a store's own folder included."""
    # where each name stands, and where a wildcard does: a store that may begin
    # anywhere is tried only there (its first part is always one written name)
    where: Dict[str, List[int]] = {}
    for at, word in enumerate(parts):
        where.setdefault(COMPUTED if _WILD.search(word) else word, []).append(at)
    wild = where.get(COMPUTED, [])
    for store in STORES:
        n = len(store.parts)
        starts: Iterable[int]
        if store.base:
            lead = store.base.split("/")
            starts = (len(lead),) if _begins(parts, lead) else ()
        else:
            starts = sorted(where.get(store.parts[0].names[0], []) + wild)
        for at in starts:
            rest = len(parts) - at - n
            if (rest > 0 if store.deep else rest == 0) and _run(parts, store, at):
                return store
    return None


def _folders() -> Tuple[Tuple[Tuple[str, ...], Store], ...]:
    out: Dict[Tuple[str, ...], Store] = {}
    for store in STORES:
        names = tuple(part.names[0] for part in store.parts)
        lead = tuple((store.base or HOME).split("/"))
        for cut in range(1, len(names) + (1 if store.deep else 0)):
            if names[:cut] != (".config",):
                out.setdefault(lead + names[:cut], store)
    return tuple(out.items())


#: the folders that hold a store, from the home folder: one named whole is every file in it
FOLDERS = _folders()


def folder_of(parts: Sequence[str]) -> Optional[Store]:
    """The store a folder holds, for a path that begins at the home folder and is one of
    the folders a store lies in (``~/.ssh``, ``~/.aws``, ``~/.aws/sso``). None otherwise."""
    if not parts or parts[0] != HOME:
        return None
    for names, store in FOLDERS:
        if tuple(parts) == names:
            return store
    return None


def leads(parts: Sequence[str]) -> Optional[Store]:
    """The first store a folder may lead to: a folder on the way from the home folder to
    a store, one whose last parts begin a store that may lie anywhere, or one inside a
    store that is a folder. None for a folder no name under it can make a store of
    (a ``..`` apart)."""
    if not parts:
        return None
    for store in STORES:
        lead = (store.base or HOME).split("/")
        full = [_name(name) for name in lead[1:]] + list(store.parts)
        most = len(full) - (0 if store.deep else 1)
        under = len(parts) - 1
        if parts[0] == HOME and under <= most:
            if all(_matches(parts[n + 1], full[n], n == 0) for n in range(under)):
                return store
        if store.base:
            continue
        for count in range(1, min(len(store.parts) - (0 if store.deep else 1), len(parts)) + 1):
            tail = parts[-count:]
            if all(_matches(tail[n], store.parts[n], False) for n in range(count)):
                return store
    return store_of(list(parts) + ["x"])


Roots = Sequence[Tuple[Tuple[str, ...], List[str]]]


def _roots(known: Sequence[Tuple[str, str]]) -> Roots:
    """Each folder or file of :func:`places` as the parts it is written in, with the
    parts it is read as. Written both in full and as a path below it is read when the
    folder itself is not known (one under another user's home folder: ``~`` and on)."""
    out: List[Tuple[Tuple[str, ...], List[str]]] = []
    for folder, read_as in known:
        for parts in (folder.split("/"), parts_of(folder)):
            if parts and (tuple(parts), read_as.split("/")) not in out:
                out.append((tuple(parts), read_as.split("/")))
    return out


def _above(parts: Sequence[str], roots: Roots) -> bool:
    """Whether a folder lies above one of ``roots``: a relative path read from it may go
    down into the home folder."""
    here = tuple(parts)
    return any(len(here) < len(full) and full[: len(here)] == here for full, _ in roots)


def _joined(folder: Sequence[str], parts: Sequence[str], roots: Roots = ()) -> List[str]:
    """The parts of a relative path read from a folder, a ``..`` taking the part before
    it away; a path that comes to lie under one of ``roots`` is read from it."""
    out = list(folder)
    for part in parts:
        if (
            part == ".."
            and out
            and out[-1] not in ("..", HOME, "")
            and not _DRIVE_PART.match(out[-1])
        ):
            out.pop()
        else:
            out.append(part)
    for full, read_as in roots:
        if tuple(out[: len(full)]) == full:
            return read_as + out[len(full) :]
    return out


#: a drive, as the first part of a path
_DRIVE_PART = re.compile(r"^[a-z]:$")
#: the folders of a line that are followed; past it, a line that moves on is refused
MAX_FOLDERS = 64


def key_name(word: str) -> bool:
    """Whether a bare name is a private key's, as OpenSSH and people name them."""
    low = word.lower()
    if _SSH_PUBLIC.search(low):
        return False
    if _WILD.search(low):
        pattern = low.replace("[^", "[!").replace(COMPUTED, "*")
        return any(fnmatch.fnmatchcase(name, pattern) for name in SSH_KEYS)
    return bool(_SSH_KEY_NAME.search(low))


def env_file(parts: Sequence[str]) -> bool:
    """Whether a path's last part is a project ``.env`` file: ``.env`` or ``.env.NAME``,
    the three ordinary names apart. A wildcard that begins with the dot is tried against
    :data:`ENV_NAMES`."""
    if not parts:
        return False
    last = parts[-1]
    if _WILD.search(last):
        pattern = last.replace("[^", "[!").replace(COMPUTED, "*")
        return last.startswith(".") and any(fnmatch.fnmatchcase(n, pattern) for n in ENV_NAMES)
    return bool(_ENV_FILE.match(last)) and last not in ENV_ORDINARY


class Named(NamedTuple):
    """What a call names: the store's key, what the store is, and the path as written."""

    key: str
    what: str
    path: str


#: a line whose texts spell more store names than the PowerShell reading writes
TOO_MANY = Named("unread", "more credential stores than the gate reads", "the texts of the line")


def _judge(
    parts: Sequence[str], written: str, env_files: bool, joined: bool = False
) -> Optional[Named]:
    store = store_of(parts)
    if store is not None and not (joined and store.key == "ssh" and not key_name(parts[-1])):
        return Named(store.key, store.what, written)
    if env_files and not joined and env_file(parts):
        return Named(ENV_KEY, ENV_WHAT, written)
    return None


def _rooted(parts: Sequence[str]) -> bool:
    """A path that does not depend on the folder a line runs in."""
    first = parts[0]
    return first in (HOME, "") or bool(_DRIVE_PART.match(first)) or first.startswith(COMPUTED)


def named_path(
    path: str,
    known: Sequence[Tuple[str, str]],
    cwd: str,
    env_files: bool = False,
    contents: bool = True,
) -> Optional[Named]:
    """What a path a tool is given names: read as written and, when it is relative, from
    ``cwd``. ``contents``: whether the tool gives what is in files. One that gives names
    only (a listing, a search for file names) is refused a store's file written out, and
    neither a pattern that may match one nor the folder a store lies in."""
    readings = [parts_of(path, known)]
    if readings[0] and not _rooted(readings[0]) and cwd:
        readings.append(parts_of(cwd.rstrip("\\/") + "/" + path, known))
    folders = contents
    for parts in readings:
        if not parts or (not contents and any(_WILD.search(part) for part in parts)):
            continue
        found = _judge(parts, path, env_files)
        if found is not None:
            return found
        folder = folder_of(parts) if folders else None
        if folder is not None:
            return Named(folder.key, folder.what, path)
    return None


# ==== A shell line's words ============================================================
#: programs that move into a folder: what they name is where the line's other words lie
CD_WORDS = frozenset({"cd", "pushd", "chdir", "set-location", "sl", "push-location"})
#: programs that list, make or enter a folder and show nothing of its files: a store's
#: folder named to one of these, with nothing piped from it, is not refused
FOLDER_PASS = CD_WORDS | frozenset(
    {
        "ls",
        "dir",
        "mkdir",
        "md",
        "test",
        "stat",
        "chmod",
        "chown",
        "get-childitem",
        "gci",
        "find",
        "tree",
        "du",
    }
)
#: what makes `find` do more than list
_FIND_ACTS = frozenset(
    {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
)
#: programs that pass on, cut or count the names piped to them and open no file of their
#: own accord: a listing piped only through these is still a listing
FILTERS = frozenset(
    {
        "head",
        "tail",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "sort",
        "uniq",
        "wc",
        "less",
        "more",
        "cut",
        "column",
        "nl",
        "tr",
        "findstr",
        "where-object",
        "where",
        "sort-object",
        "select-object",
        "select",
        "measure-object",
        "measure",
        "format-table",
        "ft",
        "format-list",
        "fl",
        "out-string",
        "out-host",
    }
)
#: programs whose first word is what to search for, not a file
SEARCHES = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "findstr"})
_PS_SEARCHES = frozenset({"select-string", "sls"})
#: an option that gives the pattern or the files another way: then every word is judged
_PATTERN_OPTION = re.compile(r"^(?:-[A-Za-z]*[ef][A-Za-z]*|--regexp.*|--file.*)$")
#: programs that print their words: a word given to one that is piped nowhere is no file
#: the line opens and no line to read (what stands after a redirection is judged)
PRINTS = frozenset({"echo", "printf", "write-host", "write-output"})
#: a bracket (not the brace of ``${name}``) or a backtick anywhere on a line
_RUNS_INSIDE = re.compile(r"[(`]|(?<!\$)\{")
#: a word that is one variable and nothing more
_BARE = re.compile(r"\$\{?(?:env:)?\w+\}?|%\w+%")
#: what a `+` is read as inside a word: a piece worked out when the line runs
_GLUE = "$()"
#: a quoted word that is a line or code of its own, never one path
_CODE = re.compile(r"['\"(;|`]")


def _lists(pipeline: Sequence[Sequence[str]], index: int) -> bool:
    """Whether a command only lists the folder it is given: one of :data:`FOLDER_PASS`
    (``find`` with nothing that acts on what it finds), piped to nothing but
    :data:`FILTERS`."""
    command = pipeline[index]
    program = command[0].lower() if command else ""
    if program not in FOLDER_PASS:
        return False
    if program == "find" and any(word.lower() in _FIND_ACTS for word in command):
        return False
    return all(later and later[0].lower() in FILTERS for later in pipeline[index + 1 :])


def listed(line: str, known: Sequence[Tuple[str, str]]) -> List[List[str]]:
    """The folders a line only lists, each as its parts, and as the names a listing of it
    gives (``folder/*``, ``folder/.*``): what a reading that adds a pipe's names to the
    line adds for a listing piped to nothing but :data:`FILTERS`."""
    pipelines, assigned = _lex(line)
    out: List[List[str]] = []
    for pipeline in pipelines:
        if len(pipeline) < 2 or not _lists(pipeline, 0):
            continue
        for word in pipeline[0][1:]:
            if _OPTION.match(word):
                continue
            for spelled in _spellings(_BOUND_OPTION.sub("", word), assigned):
                parts = parts_of(spelled, known)
                if parts:
                    out += [parts, parts + ["*"], parts + [".*"]]
    return out


def _pattern_at(command: Sequence[str]) -> int:
    """The place of a search program's pattern among its words, or -1: the first word
    that is no option, unless an option gives the pattern or the files another way."""
    program = command[0].lower() if command else ""
    options = [word for word in command[1:] if _OPTION.match(word)]
    if program in _PS_SEARCHES:
        if len(command) < 2 or _OPTION.match(command[1]):
            return -1
        return -1 if any(o.lower().startswith(("-p", "-l", "-i")) for o in options) else 1
    if program not in SEARCHES or any(_PATTERN_OPTION.match(o) for o in options):
        return -1
    return next((n for n in range(1, len(command)) if not _OPTION.match(command[n])), -1)


_KEYWORDS = frozenset({"do", "then", "else", "elif", "time", "!", "if", "while", "until"})
_VARIABLE = re.compile(r"\$\{(?:env:)?(\w+)\}|\$(?:env:)?(\w+)|%(\w+)%")


def _from_heads(words: Sequence[str]) -> List[str]:
    """Each word, and the word from each place inside it where the home folder's variable
    or one that moves a store stands: a name glued in front of it
    (``[IO.File]::ReadAllText$env:APPDATA\\gcloud\\credentials.db``, a method's name before
    its bracket) is no part of the path."""
    out: List[str] = []
    for word in words:
        out.append(word)
        for found in _VARIABLE.finditer(word):
            name = (found.group(1) or found.group(2) or found.group(3)).lower()
            if found.start() and (name in _HOME_NAMES or name in _MOVED):
                out.append(word[found.start() :])
        # and where no variable marks the path's start (`[IO.File]::ReadAllTexthome\.npmrc`),
        # from each letter of the name it is glued to
        method = _METHOD_GLUED.match(word)
        if method and len(method.group(1)) <= MAX_METHOD:
            out += [word[at:] for at in range(method.start(1) + 1, method.end(1) + 1)]
    return out


#: a static method's name with a path glued to it, and the longest such name read
_METHOD_GLUED = re.compile(r"^\[[\w.]+\]::(\w+)(?=[\\/.~:])")
MAX_METHOD = 64


def _join_child(
    command: Sequence[str], spell: Callable[[str], List[str]]
) -> Optional[Tuple[int, str]]:
    """Where a command holds ``Join-Path FOLDER NAME`` and no other word after it: the
    place of FOLDER and NAME, a plain name (letters, digits, ``.``, ``_``, ``-``). The
    file read is FOLDER/NAME, so FOLDER is judged with NAME under it and not as a folder
    named whole. None for any other shape: options out of order, a name with a variable,
    a wildcard or a separator in it, or a third word, but for one that is the end of
    FOLDER/NAME written again (a reading adds the names a command's texts spell)."""
    for at, word in enumerate(command):
        if word.lower() != "join-path":
            continue
        rest = list(enumerate(command[at + 1 :], at + 1))
        plain = [(n, w) for n, w in rest if not _OPTION.match(w)]
        if len(plain) < 2 or not _PLAIN_NAME.fullmatch(plain[1][1]):
            return None
        folder, name = plain[0][0], plain[1][0]
        before = [w.lower() for n, w in rest if n < folder]
        between = [w.lower() for n, w in rest if folder < n < name]
        if any(not w.startswith("-p") for w in before) or len(before) > 1:
            return None
        if any(not w.startswith("-c") for w in between) or len(between) > 1:
            return None
        made = [
            _slashes(s).rstrip("/").lower() + "/" + plain[1][1].lower() for s in spell(plain[0][1])
        ]
        for _, again in plain[2:]:
            end = _slashes(again).lower()
            if not (end.startswith("/") and any(m.endswith(end) for m in made)):
                return None
        return folder, plain[1][1]
    return None


_PLAIN_NAME = re.compile(r"(?!\.{1,2}$)[\w.-]+")


_ASSIGNED_NAME = re.compile(r"^\$?(?:(?:env|global|script|local|private):)?([A-Za-z_]\w*)$")
_OPTION = re.compile(r"^-[\w-]*$")
#: a word that may be a line of its own, and how deep such words are read
_NESTED = re.compile(r"[\s'\"(;|]")
MAX_NESTED = 3
#: PowerShell's place for an item in a format (``'{0}\.ssh\{1}' -f``)
_FORMAT_ITEM = re.compile(r"\{\d{1,3}\}")
_BOUND_OPTION = re.compile(r"^-[\w-]+:")

Command = List[str]


def _lex(line: str) -> Tuple[List[List[Command]], Dict[str, List[str]]]:
    """A line as its pipelines, each a list of commands, each a list of words with their
    quotes read (the first word the program), and the variables it sets with each value.
    Words end at a blank and at ``( ) { } < > , =``; a backslash outside quotes is kept
    for :func:`_spellings` to read both ways."""
    pipelines: List[List[Command]] = [[[]]]
    assigned: Dict[str, List[str]] = {}
    state: Dict[str, Any] = {"pending": "", "opened": False}
    buf: List[str] = []
    quoted = [False]

    def finish(glued_equals: bool = False) -> None:
        word = "".join(buf)
        had = bool(buf) or quoted[0]
        del buf[:]
        quoted[0] = False
        if not had:
            return
        command = pipelines[-1][-1]
        if state["pending"]:
            values = assigned.setdefault(state["pending"], [])
            state["pending"] = ""
            if word in values:
                return
            if len(values) < MAX_SPELLINGS:
                values.append(word)
                return  # a value is no word of a command: it is judged where it is read
            # one value too many to follow: judged as a word of the line instead
        if glued_equals:
            name = _ASSIGNED_NAME.match(word)
            if name:
                state["pending"] = name.group(1).lower()
                return
        low = word.lower()
        if state["opened"] and low in CD_WORDS and command:
            pipelines.append([[]])
            command = pipelines[-1][-1]
        state["opened"] = False
        if not command and low in _KEYWORDS:
            return
        command.append(word)

    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "'":
            end = line.find("'", i + 1)
            end = n if end < 0 else end
            buf.append(line[i + 1 : end])
            quoted[0] = True
            i = end + 1
            continue
        if ch == '"':
            i += 1
            while i < n and line[i] != '"':
                if line[i] in "\\`" and i + 1 < n and line[i + 1] in '"$`\\':
                    if line[i : i + 2] == "\\$":
                        # bash's escape, and in PowerShell a folder's end before a
                        # variable (`"~\.ssh\$x"`): kept, for `_spellings` to read both
                        buf.append("\\")
                    i += 1
                buf.append(line[i])
                i += 1
            quoted[0] = True
            i += 1
            continue
        if ch == "`":
            i += 1
            continue
        if ch == "{" and buf and buf[-1] == "$":
            end = line.find("}", i)
            end = n - 1 if end < 0 else end
            buf.append(line[i : end + 1])
            i = end + 1
            continue
        if ch in " \t\r":
            finish()
        elif ch in ";\n":
            finish()
            pipelines.append([[]])
        elif ch == "&":
            finish()
            pipelines.append([[]])
            if line[i + 1 : i + 2] == "&":
                i += 1
        elif ch == "|":
            finish()
            if line[i + 1 : i + 2] == "|":
                pipelines.append([[]])
                i += 1
            else:
                pipelines[-1].append([])
        elif ch == "=":
            rest = line[i + 1 : i + 2]
            before = line[i - 1 : i] if i else ""
            glued = bool(buf) and before not in ("=", "!", "<", ">") and rest != "="
            if not glued and not buf and rest != "=":
                # PowerShell's `$p = value`: the name is the word before the blanks
                command = pipelines[-1][-1]
                name = _ASSIGNED_NAME.match(command[-1]) if command else None
                if name and command[-1].startswith("$"):
                    state["pending"] = name.group(1).lower()
                    command.pop()
            finish(glued)
        elif ch in "(){}<>,":
            finish()
            if ch in "({":
                state["opened"] = True
            elif ch in "<>" and pipelines[-1][-1][-1:] != [ch]:
                pipelines[-1][-1].append(ch)  # kept as a word: a file follows it
        else:
            buf.append(ch)
        i += 1
    finish()
    return pipelines, assigned


def _spellings(word: str, assigned: Dict[str, List[str]]) -> List[str]:
    """``word`` as each path it may be: a backslash read as a folder's separator and as
    bash's escape, and each variable the line set read as each of its values, in every
    pairing of them. Past :data:`MAX_SPELLINGS`, and for a value that names variables
    :data:`MAX_NESTED` deep, the word is also read with those variables as pieces
    computed when the line runs: what is written beside them still names a store."""
    forms = [word]
    if "\\" in word:
        forms.append(re.sub(r"\\(.)", r"\1", word))
    out: Dict[str, None] = {}

    def name_of(m: "re.Match[str]") -> str:
        return (m.group(1) or m.group(2) or m.group(3)).lower()

    def computed(text: str) -> str:
        return _VARIABLE.sub(lambda m: _GLUE if name_of(m) in assigned else m.group(0), text)

    def read(text: str, depth: int) -> None:
        if len(out) >= MAX_SPELLINGS:
            return
        first = next((m for m in _VARIABLE.finditer(text) if name_of(m) in assigned), None)
        if first is None or depth > MAX_NESTED:
            final = text if first is None else computed(text)
            if len(final) <= MAX_WORD:
                out.setdefault(final)
            return
        name = name_of(first)
        values: Dict[str, None] = {}
        for value in assigned[name]:
            values.setdefault(value)
            if "\\" in value:  # bash's escape in a value, as in a word
                values.setdefault(re.sub(r"\\(.)", r"\1", value))
        for value in values:
            # every place the variable stands takes the same value
            read(
                _VARIABLE.sub(
                    lambda m, value=value: value if name_of(m) == name else m.group(0),  # type: ignore[misc]
                    text,
                ),
                depth + 1,
            )

    for form in forms:
        if assigned:
            read(form, 0)
        else:
            out.setdefault(form)
    if len(out) >= MAX_SPELLINGS:
        for form in forms:
            out.setdefault(computed(form))
    return list(out)


def named(
    line: str,
    known: Sequence[Tuple[str, str]],
    cwd: str,
    env_files: bool = False,
    bound: Sequence[str] = (),
    formats: bool = False,
    depth: int = 0,
) -> Optional[Named]:
    """What a shell line names: the first of its words that lands on a store, read as
    written, with the variables the line sets, and from each folder the line moves into
    and from ``cwd``. A store's folder named whole is named too, but to a program that
    only lists, makes or enters it with nothing piped on. A quoted word that holds
    blanks, quotes or brackets is read as a line of its own (``bash -c "cat ..."``,
    ``python -c "open('...')"``), :data:`MAX_NESTED` deep. ``bound``: variables a loop
    gives a value in a copy of the line read elsewhere; ``formats``: PowerShell's
    ``{0}`` is given its value in a reading made elsewhere. A word that still holds one
    of those is left to that other reading. The folder ``Join-Path`` is given is read
    with the plain name it is joined to (:func:`_join_child`)."""
    pipelines, assigned = _lex(line)
    held = re.compile(
        r"\$\{?(?:" + "|".join(re.escape(b) for b in bound) + r")(?!\w)", re.IGNORECASE
    )

    def spell(word: str) -> List[str]:
        return [
            s
            for s in _spellings(word, assigned)
            if not (bound and held.search(s)) and not (formats and _FORMAT_ITEM.search(s))
        ]

    # The folders the line may stand in. `chain`: where it stands if each move follows
    # the one before; `folders`: every folder it has stood in that may lead to a store
    # (a move in brackets, or one that fails, leaves the line where it was).
    start = parts_of(cwd, known) if cwd else []
    chain: List[List[str]] = [start] if start else []
    folders: Dict[Tuple[str, ...], None] = {}
    roots = _roots(known)
    if start and (leads(start) is not None or _above(start, roots)):
        folders[tuple(start)] = None
    for pipeline in pipelines:
        for command in pipeline:
            if not (command and command[0].lower() in CD_WORDS):
                continue
            for target in command[1:]:
                if _OPTION.match(target):
                    continue
                moved: List[List[str]] = []
                for spelled in spell(_BOUND_OPTION.sub("", target)):
                    parts = parts_of(spelled, known)
                    if not parts:
                        continue
                    if _rooted(parts):
                        reached = [parts]
                        moved.append(parts)
                    else:
                        reached = [_joined(base, parts, roots) for base in chain]
                        moved += reached
                        reached = reached + [_joined(base, parts, roots) for base in folders]
                        if not chain:
                            reached.append(parts)
                    for folder in reached:
                        store = leads(folder)
                        if store is None:
                            if _above(folder, roots) and len(folders) < MAX_FOLDERS:
                                folders[tuple(folder)] = None
                            continue
                        folders[tuple(folder)] = None
                        if len(folders) > MAX_FOLDERS:
                            return Named(store.key, store.what, spelled)
                if moved:
                    chain = moved[:MAX_VALUES]
    # a file a variable is given names it, read or not (`export KUBECONFIG=~/.kube/config`)
    for values in assigned.values():
        for value in values:
            for spelled in spell(value):
                parts = parts_of(spelled, known)
                found = _judge(parts, spelled, env_files) if parts else None
                if found is not None:
                    return found
    for pipeline in pipelines:
        for index, command in enumerate(pipeline):
            program = command[0].lower() if command else ""
            passes = _lists(pipeline, index)
            pattern = _pattern_at(command)
            # a line with a bracket or a backtick may run a command where a word stands
            printed = program in PRINTS and len(pipeline) == 1 and not _RUNS_INSIDE.search(line)
            child = _join_child(command, spell) if index == len(pipeline) - 1 else None
            for position, word in enumerate(command):
                if word in ("<", ">"):
                    printed = False  # what follows is a file the line opens
                    continue
                if _OPTION.match(word) or position == pattern:
                    continue
                if printed:
                    continue  # a word a program prints is no file the line opens
                if _NESTED.search(word) and depth < MAX_NESTED:
                    inner = named(word, known, cwd, env_files, bound, formats, depth + 1)
                    if inner is not None:
                        return inner
                if _CODE.search(word) and depth < MAX_NESTED:
                    continue
                # a `+` joins this text to another (PowerShell's `'a'+'b'`): what stands
                # on its other side is part of the name, and is read as computed
                glued = _BOUND_OPTION.sub("", word).replace("+", _GLUE)
                if position + 1 < len(command) and command[position + 1] == "+":
                    glued += _GLUE
                if position and command[position - 1] == "+":
                    glued = _GLUE + glued
                for spelled in _from_heads(spell(glued)):
                    if child is not None and position == child[0]:
                        spelled = spelled.rstrip("/\\") + "/" + child[1]
                    parts = parts_of(spelled, known)
                    if not parts:
                        continue
                    found = _judge(parts, spelled, env_files)
                    if found is not None:
                        return found
                    readings = [parts]
                    # the program's own name is no file read, but for a method's name
                    # with its path glued to it
                    if not _rooted(parts) and (position or _METHOD_GLUED.match(glued)):
                        # from each folder that may lead to a store; a path that climbs
                        # (`..`) may reach one from any folder the line stands in
                        bases: List[Sequence[str]] = list(folders)
                        if ".." in parts:
                            bases += chain
                        for stood in bases:
                            under = _joined(stood, parts, roots)
                            found = _judge(under, spelled, env_files, joined=True)
                            if found is not None:
                                return found
                            readings.append(under)
                    for reading in readings:
                        # a folder given only as its variable (`$CODEX_HOME`) is not
                        # spelled on the line: a file under it is, and is judged above
                        whole = passes or _BARE.fullmatch(spelled)
                        folder_store = None if whole else folder_of(reading)
                        if folder_store is not None:
                            return Named(folder_store.key, folder_store.what, spelled)
    return None


# ==== Lines that use a key and show none of it ========================================
_USE_PATH = r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$env:HOME)(?:[\\/][\w.-]+)+"
_USE_WORD = r"(?:" + _USE_PATH + r"|\"" + _USE_PATH + r"\")"
#: the closed list: each is the whole of a simple command, in exactly this form
KEY_USE: Tuple["re.Pattern[str]", ...] = tuple(
    re.compile(form.replace("PATH", _USE_WORD))
    for form in (
        r"ssh -i PATH (?!-)[\w.-]+(?:@(?!-)[\w.-]+)?",
        r"ssh-add PATH",
        r"chmod [0-7]{3,4} PATH",
        r"ls -l PATH",
        r"(?:kubectl|helm) --kubeconfig PATH(?: (?!--raw\b|--flatten\b)[\w.:=,-]+)*",
    )
)
_SIMPLE = re.compile(r"&&|\|\||[;\n]")
#: a line that may give one of those program names another meaning
_REDEFINES = re.compile(
    r"\balias\b|\bfunction\b|\(\s*\)|\bset-alias\b|\bnew-alias\b|\bsal\b|\bnal\b|\bdoskey\b"
    r"|\beval\b|\binvoke-expression\b|\biex\b|\bsource\b|\bpath\s*=",
    re.IGNORECASE,
)


def without_key_use(line: str) -> str:
    """``line`` without each simple command that is, whole, one of :data:`KEY_USE`: a
    key handed to ``ssh``, ``ssh-add``, ``chmod`` or ``ls -l``, a kubeconfig handed to
    ``kubectl`` or ``helm``. The rest of the line is judged as it stands. A line that
    may redefine a program's name (an alias, a function, ``eval``) is returned whole."""
    pieces: List[str] = []
    kept: List[str] = []
    at = 0
    for sep in list(_SIMPLE.finditer(line)) + [None]:
        end = sep.start() if sep else len(line)
        part = line[at:end]
        used = any(form.fullmatch(part.strip()) for form in KEY_USE)
        pieces.append("" if used else part)
        kept.append("" if used else part)
        if sep:
            pieces.append(sep.group(0))
        at = sep.end() if sep else end
    if _REDEFINES.search(" ".join(kept)):
        return line
    return "".join(pieces)
