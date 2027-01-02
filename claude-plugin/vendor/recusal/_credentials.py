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

Deterministic but for the bound on a call's time (:func:`judged_until`), which only
stops a reading; standard library only.
"""

import contextlib
import contextvars
import fnmatch
import functools
import itertools
import os
import re
import time
import urllib.parse
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

#: the longest word judged as a path. A system may open a longer one (Windows with long
#: paths turned on), so a file tool's longer path is refused (:data:`TOO_LONG`), and a
#: shell line that long is refused as too long to judge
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
#: a wildcard written on the line, never a name worked out when it runs
_GLOB = re.compile(r"[*?\[]")


class Part(NamedTuple):
    """One part of a store's path: the names it may have (what a wildcard is tried
    against) and whether a name written out is one of them."""

    names: Tuple[str, ...]
    accepts: Callable[[str], bool]


def _name(text: str) -> Part:
    return Part((text,), lambda word: word == text)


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
#: the Azure CLI's token cache and its service principals' secrets, each ``.json`` in
#: plain text and ``.bin`` encrypted (the CLI's ``auth/identity.py`` and
#: ``auth/persistence.py``), and ``accessTokens.json``, where versions before MSAL kept
#: both (Microsoft's "MSAL-based Azure CLI" page)
_AZURE_FILES: Tuple[str, ...] = (
    "msal_token_cache.json",
    "msal_token_cache.bin",
    "service_principal_entries.json",
    "service_principal_entries.bin",
    "accesstokens.json",
)
_AZURE = Part(
    _AZURE_FILES,
    lambda word: word.startswith("msal_token_cache") or word in _AZURE_FILES,
)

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
    Store(
        "azure",
        "the Azure CLI's token cache or service principal secrets",
        (_name(".azure"), _AZURE),
    ),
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
#: the name each store's first part is looked up by (:func:`store_of`)
_FIRST_NAMES = frozenset(store.parts[0].names[0] for store in STORES)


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
#: any user's home folder as bash's `~user` (`~bob`, `~root`)
_TILDE_USER = re.compile(r"^~[a-z_][a-z0-9_-]*(?=/|$)")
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
    """A path with each ``.`` part gone and each ``..`` read (:func:`_climbed`), before
    any name in it is read: a variable or a home folder that starts it (``$HOME``,
    ``%USERPROFILE%``, ``~``, ``~bob``) may be several folders, so a ``..`` after one is
    kept for the reading of the variable."""
    split = text.split("/")
    parts = [part for n, part in enumerate(split) if not (part == "." and (n or "/" in text))]
    return "/".join(_climbed([], parts, _unfolded))


def _unfolded(part: str) -> bool:
    """A written part a ``..`` cannot take back before it is read: a variable, a cmd
    variable or a home folder (:func:`_folded`)."""
    return "$" in part or "%" in part or part.startswith(HOME)


def _never(part: str) -> bool:
    return False


def _climbed(
    out: List[str], parts: Iterable[str], kept: Callable[[str], bool] = _never
) -> List[str]:
    """The one reading of a climb, for every path the gate reads: ``parts`` read on from
    the folder ``out`` (changed in place, and given back). A ``..`` takes back the name
    before it; at a root (``/``, ``c:``) it stays there, as every system keeps it, so a
    name after it is read from the root (``/../home/bob`` is ``/home/bob``,
    ``C:\\..\\..\\Users\\bob`` is ``C:\\Users\\bob``; ``/..`` alone is still written so,
    and read as the root by :func:`is_root`). After the home folder (``~``), a ``..`` or a
    part ``kept`` it is kept: a climb above a home folder is read by :func:`_homed` and
    :func:`_walked`, from where the home folder is. After a leading ``~-`` (the folder the
    line stood in before, :data:`_PREVIOUS`) a ``..`` is kept too: the climb is read from
    each folder the line stood in (:meth:`_Stands.seen_of`), never folded away with it
    (``~-/../.npmrc`` is no ``.npmrc`` where the line stands)."""
    for part in parts:
        if part == ".." and out and out[-1] == "..":
            out.append(part)  # a climb that goes on is kept, as below
            continue
        root = bool(out) and _A_ROOT.fullmatch(out[0]) is not None
        if part == "..":
            name = bool(out) and out[-1] not in ("..", HOME, "") and not kept(out[-1])
            name = name and out != ["~-"]
            if name and not (root and len(out) == 1):
                out.pop()
                continue
        elif root and len(out) > 1 and all(up == ".." for up in out[1:]):
            del out[1:]  # a name read from above a root is read from the root
        out.append(part)
    return out


#: Windows folders under the home folder, read where they are by default: what a path
#: that climbs out of one (``$env:TEMP\..\..\..\.npmrc``) reaches
WINDOWS_DEFAULTS: Tuple[Tuple[str, str], ...] = (
    ("HOMEPATH", HOME),
    ("LOCALAPPDATA", "~/appdata/local"),
    ("TEMP", "~/appdata/local/temp"),
    ("TMP", "~/appdata/local/temp"),
)
_DEFAULTS = {name.lower(): read_as for name, read_as in WINDOWS_DEFAULTS}


def _head(match: "re.Match[str]") -> str:
    name = match.group(1) or match.group(2) or match.group(3) or ""
    if not name or name in _HOME_NAMES:
        return HOME
    return _MOVED.get(name, _DEFAULTS.get(name, match.group(0)))


# ---- The spellings of the home folder: one reading of them all -----------------------
_DRIVE_AT = r"(?=[a-z]:[\\/])"
#: each spelling of a path's start that names the same file as the path without it, and
#: what it is read as. Applied in order, to a whole line or to one path.
_SPELLINGS: Tuple[Tuple["re.Pattern[str]", str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), into)
    for pattern, into in (
        # a URI of a file: `file:///C:/x`, `file://localhost/C:/x`, `file:///home/u/x`,
        # either slash (`file:\\\C:\x`)
        (r"\bfile:[\\/]{2}(?:localhost)?[\\/]" + _DRIVE_AT, ""),
        (r"\bfile:[\\/]{2}(?:localhost)?(?=[\\/])", ""),
        # a long path, a device path and a share of a drive, of this machine
        (r"[\\/]{2}[?.][\\/]unc[\\/](?:localhost|127\.0\.0\.1|\.)[\\/]([a-z])\$(?=[\\/])", r"\1:"),
        (r"[\\/]{2}[?.][\\/]" + _DRIVE_AT, ""),
        (r"[\\/]{2}(?:localhost|127\.0\.0\.1|\.)[\\/]([a-z])\$(?=[\\/])", r"\1:"),
        # PowerShell's name of the provider before a path
        (r"(?:microsoft\.powershell\.core[\\/])?filesystem::", ""),
        # a file's own stream of data, its `$` escaped too (bash's `\$`, PowerShell's `` `$ ``)
        (r":{1,2}[\\`]?\$data\b", ""),
        # PowerShell's subexpression of one variable, and .NET's names of the folders
        (r"\$\(\s*(\$\{?(?:env:)?\w+\}?)\s*\)", r"\1"),
        (
            r"\[(?:system\.)?environment\]::getfolderpath\(\s*['\"]?"
            r"(?:\[(?:system\.)?environment\+specialfolder\]::)?userprofile['\"]?\s*\)",
            "$HOME",
        ),
        (
            r"\[(?:system\.)?environment\]::getfolderpath\(\s*['\"]?"
            r"(?:\[(?:system\.)?environment\+specialfolder\]::)?applicationdata['\"]?\s*\)",
            "$env:APPDATA",
        ),
        (
            r"\[(?:system\.)?environment\]::getfolderpath\(\s*['\"]?"
            r"(?:\[(?:system\.)?environment\+specialfolder\]::)?localapplicationdata['\"]?\s*\)",
            "$env:LOCALAPPDATA",
        ),
        (
            r"\[(?:system\.)?environment\]::getenvironmentvariable\(\s*['\"](\w+)['\"]\s*\)",
            r"$env:\1",
        ),
        (r"\$\(\s*(\$\w+)\s*\)", r"\1"),
        # the drive and the path of the home folder, side by side
        (r"\$\{?(?:env:)?homedrive\}?\$\{?(?:env:)?homepath\}?", "~"),
        # bash's forms of a variable that leave the home folder as it is, or stand for it
        (r"\$\{(\w+)(?::?[-=?+]|%%?|##?|//?|:(?=\d))[^{}]*\}", r"${\1}"),
        # cmd's part of a variable (`%USERPROFILE:~0%`, `%USERPROFILE:a=b%`)
        (r"%(\w+):[^%\s]*%", r"%\1%"),
    )
)
#: PowerShell's variable of a provider's item, a path in braces (``${C:\x\.npmrc}``)
_PROVIDER_ITEM = re.compile(r"\$\{([^{}]*[\\/][^{}]*)\}")
_ESCAPED_URI = re.compile(r"%([0-9a-f]{2})", re.IGNORECASE)


def spelled_homes(text: str) -> str:
    """``text`` (a line, or one path) with each spelling of a path's start that names the
    same file written the plain way: a file URI (with its ``%xx`` escapes read), a long
    or device path (``\\\\?\\``, ``//?/``, ``\\\\.\\``), a share of a drive of this
    machine (``\\\\localhost\\c$``, ``\\\\?\\UNC\\localhost\\c$``), PowerShell's provider
    name (``FileSystem::``), a ``::$DATA`` stream,
    ``$($env:X)``, .NET's ``GetFolderPath`` and ``GetEnvironmentVariable``, ``HOMEDRIVE``
    and ``HOMEPATH`` side by side, and bash's and cmd's forms of a variable that leave it
    whole (``${HOME%/}``, ``${HOME:-x}``, ``%USERPROFILE:~0%``). One shared reading, for
    shell lines and for the paths tools are given."""
    out = text
    if "file:" in out.lower():
        out = _ESCAPED_URI.sub(lambda m: chr(int(m.group(1), 16)), out)
    for pattern, into in _SPELLINGS:
        out = pattern.sub(into, out)
    return out


#: how many answers each function that keeps its own keeps, within one judgment
#: (:func:`forget`)
_CACHE_SIZE = 4096


def parts_of(word: str, known: Sequence[Tuple[str, str]] = (), read: bool = True) -> List[str]:
    """``word`` as the parts of a path: lowercased, either slash, the home folder in any
    spelling read as ``~`` (``$HOME``, ``%USERPROFILE%``, a home folder written in full,
    each folder of ``known``), ``.`` and ``..`` folded (:func:`_climbed`), the dots and
    blanks Windows drops from the end of a name dropped, and what a shell computes inside
    a part read as :data:`COMPUTED`. An empty list for a word that is no path, or all
    computed. ``read`` off: a path written in full is kept as written (``c:/users/me``
    stays so; ``~``, a variable and ``~bob`` are still read), for a join that climbs from
    where a folder is (:func:`_walked`); :func:`_read` reads it. Raises
    :class:`TooLongToRead` for a word longer than :data:`MAX_WORD`."""
    return list(_parts_of(word, tuple(known), read, os.name == "nt"))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _parts_of(
    word: str, known: Tuple[Tuple[str, str], ...], read: bool, windows: bool
) -> List[str]:
    # its answer is kept by all it depends on: where the home folder is comes in ``known``
    # (:func:`places`, read from the environment each time it is asked), never from here
    if len(word) > MAX_WORD:
        raise TooLongToRead  # never as no path: the line, or the tool's path, is refused
    if not word or "\n" in word or COMPUTED in word:
        return []
    text = _folded(_slashes(word.strip()).lower())
    if windows:
        text = _DRIVE.sub(r"\1:", text)
    text = _HEAD.sub(_head, text, count=1)
    if read:
        for folder, read_as in known:
            if text == folder or text.startswith(folder + "/"):
                text = read_as + text[len(folder) :]
                break
        else:
            text = _ANY_HOME.sub(HOME, text, count=1)
    # bash's `~user` only where the word starts with it (`./~bob` is a file named so)
    if _TILDE_USER.match(_slashes(word.strip()).lower()):
        text = _TILDE_USER.sub(HOME, text, count=1)
    text = _COMPUTED.sub(COMPUTED, text)
    written: List[str] = []
    for n, raw in enumerate(text.split("/")):
        part = raw if raw == ".." or _WILD.search(raw) else raw.rstrip(" .")
        if raw == "." or (not part and n):
            continue
        written.append(part)
    parts = _climbed([], written)
    if all(not part.strip(COMPUTED) for part in parts):
        return []
    return _homed(parts) if read else parts


def _homed(parts: List[str]) -> List[str]:
    """A path's parts with any user's home folder read as ``~``, however the path came to
    it: ``~/../bob`` (beside the home folder), and a relative name joined to a folder of
    home folders (``cd /home && tar czf x bob``, ``tar -C /Users -czf x me``), as
    ``/home/bob`` written in full already is (:data:`_ANY_HOME`). A name read from above
    the folder that holds a home folder (``~/../../Users/bob``) is read from the root, the
    folder above a home folder in its standard place (``/home/me``, ``C:\\Users\\me``):
    where the home folder is written in full, :func:`_walked` climbs from there too."""
    if len(parts) >= 3 and parts[0] == HOME and parts[1] == ".." and parts[2] == "..":
        if any(part != ".." for part in parts[3:]):
            return _homed(_climbed([""], parts[3:]))
        return parts
    if len(parts) >= 3 and parts[0] == HOME and parts[1] == ".." and parts[2] != "":
        return [HOME, *parts[3:]]
    if parts and _DRIVE_PART.match(parts[0]):
        # `C:\Users\bob`
        if len(parts) >= 3 and parts[1] == "users" and parts[2] not in ("", ".."):
            return [HOME, *parts[3:]]
        return parts
    if parts[:1] != [""]:
        return parts
    for at in _HOME_FOLDERS_AT:
        if len(parts) > len(at) and all(
            want == got or (want == "?" and len(got) == 1 and got.isalpha())
            for want, got in zip(at, parts)
        ):
            name = parts[len(at)]
            if name not in ("", ".."):
                return [HOME, *parts[len(at) + 1 :]]
    if parts[:2] == ["", "root"]:
        return [HOME, *parts[2:]]
    return parts


#: the folders of home folders, as a path's first parts (`?`: a drive's one letter):
#: `/home`, `/users`, `/c/users`, `/mnt/c/users`, `c:/users`
_HOME_FOLDERS_AT: Tuple[Tuple[str, ...], ...] = (
    ("", "home"),
    ("", "users"),
    ("", "?", "users"),
    ("", "mnt", "?", "users"),
)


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


#: a variable at the head of a word, before a slash: ``$HOME``, ``${HOME}``, ``$env:HOME``
_HEAD_VARIABLE = re.compile(r"(?:\$\{\w+\}|\$(?:env:)?\w+)(?=[\\/])")


def joined(line: str) -> str:
    """A line with each word that is plain text and quoted plain text, side by side,
    written as one quoted text (``./'docs'/'aws'/x."md"`` as ``'./docs/aws/x.md'``):
    both shells read such a word as that one value, so its pieces are not texts a path
    is built from. A variable at the head of a word stays before the joined text
    (``${HOME}'/.ssh/id_rsa.pub'``). A word with a variable elsewhere, a wildcard, a
    bracket, an escape or an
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
        # a variable that only heads the word (`${HOME}/.ssh/id_rs"a."pub`) stays as it is;
        # the text after it is joined as any other word's
        head = _HEAD_VARIABLE.match(line, i)
        j = head.end() if head else i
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
            out.append((head.group(0) if head else "") + "'" + "".join(pieces) + "'")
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
    leading dot only where ``dots`` (directly under the home folder). A Windows short name
    (``CREDEN~1``, ``AWS~1``) is tried against each name it may stand for."""
    if not _WILD.search(word):
        return part.accepts(word) or _short_for(word, part.names)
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


#: a Windows short name: up to six characters, `~` and a number, and up to three of an
#: extension (`CREDEN~1`, `AWS~1`, `CREDEN~1.JSO`)
_SHORT_NAME = re.compile(r"([^~.\\/]{1,6})~\d+(?:\.([^.\\/]{1,3}))?", re.IGNORECASE)


def _short_for(word: str, names: Sequence[str]) -> bool:
    """Whether ``word`` is a Windows short name one of ``names`` may be given: its leading
    dots dropped, the dots and spaces of what comes before its last dot dropped, the first
    six characters of that, and the first three of what follows the last dot. Any long
    name that begins the same way may have it, so each one that does is taken."""
    m = _SHORT_NAME.fullmatch(word)
    if not m:
        return False
    head, ext = m.group(1).lower(), (m.group(2) or "").lower()
    for name in names:
        bare = name.lower().lstrip(".")
        base, _, tail = bare.rpartition(".") if "." in bare else (bare, "", "")
        base = re.sub(r"[.\s]", "", base)
        if base.startswith(head) and (not ext or tail.startswith(ext)):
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
    that is a folder. None for any other path, a store's own folder included.

    The answer depends on ``parts`` and the fixed :data:`STORES` alone, so it is kept
    (:data:`_CACHE_SIZE` answers at most, until :func:`forget`): a line's loop copies ask
    it the same parts many times."""
    return _store_of(tuple(parts))


def forget() -> None:
    """Empty every answer this module keeps (:func:`store_of`, :func:`leads`, and what a
    command writes): the deny-list calls it as each judgment ends, so no command's words
    are kept past its call."""
    _store_of.cache_clear()
    _leads.cache_clear()
    _in_a_store.cache_clear()
    _option_letters.cache_clear()
    _plain_at.cache_clear()
    _unpacked_into_words.cache_clear()
    _unread.cache_clear()
    _method_action.cache_clear()
    acts_on_nothing.cache_clear()
    _parts_of.cache_clear()
    _climbs_back.cache_clear()
    _holds_stores.cache_clear()
    _program_of.cache_clear()
    _action_of.cache_clear()
    _home_kept.cache_clear()
    _implied.cache_clear()
    _replaces_move.cache_clear()
    _runs_unread_text.cache_clear()


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _store_of(parts: Tuple[str, ...]) -> Optional[Store]:
    # where each name stands, and where a wildcard does: a store that may begin
    # anywhere is tried only there (its first part is always one written name)
    where: Dict[str, List[int]] = {}
    # `where` is asked only for a store's first name and for a wildcard's places: a path
    # none of whose names is either (`a/a/a/...`, a long line's moves) needs no index
    if not _FIRST_NAMES.isdisjoint(parts) or any(map(_unread, parts)):
        for at, word in enumerate(parts):
            where.setdefault(COMPUTED if _unread(word) else word, []).append(at)
    elif len(parts) < 2 or parts[0] != HOME or not _in_a_store(parts[1]):
        return None  # and it begins no store that lies in one place below the home folder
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


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _unread(word: str) -> bool:
    """Whether a part of a path may stand for a store's first name without being it: a
    wildcard, a name worked out when the line runs, or a Windows short name (``AWS~1``).
    Kept within one judgment: a deep folder asks it of the same parts again."""
    return bool(_WILD.search(word) or _SHORT_NAME.fullmatch(word))


def _on_the_way() -> Tuple[Part, ...]:
    out: List[Part] = []
    for store in STORES:
        full = [*map(_name, store.base.split("/")[1:]), *store.parts]
        out += full if store.deep else full[: max(1, len(full) - 1)]
    return tuple(out)


#: the parts of each store's path a folder on the way to it may end in, the names of the
#: folder the store lies in among them, and the first of each path: never a store's own
#: file below a folder (``~/.ssh/...``, where any name may be a key)
_ON_THE_WAY = _on_the_way()


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _in_a_store(word: str) -> bool:
    """Whether a part of a path, as written, can be one of :data:`_ON_THE_WAY`, wherever it
    lies. Most names of a line can be none, and a folder whose last part can be none is on
    the way to no store (:func:`_leads`): asked once for each name, never for each folder."""
    return any(_matches(word, part, True) for part in _ON_THE_WAY)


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


def _holders() -> FrozenSet[Tuple[str, ...]]:
    """The folders between the home folder and a store that are no store's folder
    (``~/.config``, ``~/appdata``, ``~/appdata/roaming``): each holds stores of more than
    one program, or a store's folder, and is worked out from :data:`STORES`."""
    out = set()
    folders = {names for names, _store in FOLDERS}
    for store in STORES:
        full = tuple((store.base or HOME).split("/")) + tuple(p.names[0] for p in store.parts)
        for cut in range(2, len(full)):
            folder = full[:cut]
            if folder not in folders and store_of(folder) is None:
                out.add(folder)
    return frozenset(out)


#: the folders under a home folder that hold a store's folder or file: every item of one
#: is taken to hold credential stores, as every item of a home folder is
HOLDERS = _holders()
#: how many parts each of :data:`HOLDERS` has: a path of any other length is none of them,
#: wildcards or not (:func:`_wild_equal`)
_HOLDER_LENGTHS = frozenset(len(holder) for holder in HOLDERS)
#: folders that hold home folders, written in full: every item of one holds every user's
#: stores (`/home`, `/Users`, `C:\Users`; WSL's `/mnt/c/Users` is read as `C:\Users`)
_HOMES_FOLDERS = re.compile(r"(?:|[a-z]:)/(?:home|users)")


def folder_of(parts: Sequence[str]) -> Optional[Store]:
    """The store a folder holds, for a path that begins at the home folder and is one of
    the folders a store lies in (``~/.ssh``, ``~/.aws``, ``~/.aws/sso``). None otherwise."""
    if not parts or parts[0] != HOME:
        return None
    # a wildcard written on the line (never a name worked out when it runs: `~/$x` is no
    # store's folder), and not one that gives every item of a folder (`~/*`, `~/.*`: the
    # finding is every item of the folder that holds stores)
    wild = any(_GLOB.search(part) for part in parts) and holds_stores(parts) is None
    for names, store in FOLDERS:
        if tuple(parts) == names or (wild and _wild_equal(parts, names)):
            return store
    return None


def _wild_equal(parts: Sequence[str], names: Sequence[str]) -> bool:
    """Whether a path whose parts may hold wildcards can be the folder ``names``: each
    part the name itself, or a wildcard that matches it (``~/.ss?``, ``~/.s*``,
    ``~/.config/g*``), tried as :func:`_matches` tries a store's own names (a leading dot
    matched by a bare wildcard only directly under the home folder)."""
    if len(parts) != len(names):
        return False
    for n, (got, want) in enumerate(zip(parts, names)):
        if got == want:
            continue
        if not _GLOB.search(got) or COMPUTED in got:
            return False
        if not _matches(got, Part((want,), lambda w, want=want: w == want), n == 1):  # type: ignore[misc]
            return False
    return True


def leads(parts: Sequence[str]) -> Optional[Store]:
    """The first store a folder may lead to: a folder on the way from the home folder to
    a store, one whose last parts begin a store that may lie anywhere, or one inside a
    store that is a folder. None for a folder no name under it can make a store of
    (a ``..`` apart). Kept as :func:`store_of` is: it depends on ``parts`` alone."""
    return _leads(tuple(parts))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _leads(parts: Tuple[str, ...]) -> Optional[Store]:
    if not parts:
        return None
    if parts != (HOME,) and not _in_a_store(parts[-1]):
        return store_of(list(parts) + ["x"])  # no store goes on through it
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
    return _holds_homes(here) or any(
        len(here) < len(full) and full[: len(here)] == here for full, _ in roots
    )


def _holds_homes(parts: Sequence[str]) -> bool:
    """Whether a folder is, or lies above, a folder of any user's home folders, wherever
    the gate's own home is: ``/``, ``/home``, ``/Users``, ``/c/Users``, ``/mnt/c/Users``,
    ``C:\\Users``, ``~/..`` and a climb above any of them (``/..``, ``~/../..``, where a
    climb stays at the root). A name read from it may be another user's home."""
    here = list(parts)
    if not here:
        return False
    if (_A_ROOT.fullmatch(here[0]) or here[0] == HOME) and all(p == ".." for p in here[1:]):
        return here != [HOME]
    if here and _DRIVE_PART.match(here[0]):
        return len(here) == 1 or here[1:] == ["users"]
    return any(
        len(here) <= len(at)
        and all(
            want == got or (want == "?" and len(got) == 1 and got.isalpha())
            for want, got in zip(at, here)
        )
        for at in _HOME_FOLDERS_AT
    )


def _joined(folder: Sequence[str], parts: Sequence[str], roots: Roots = ()) -> List[List[str]]:
    """The one join of the gate: each reading of a relative path read from a folder
    (:func:`_walked`), read as the gate reads a path (:func:`_read`). One folder and one
    path may give more than one reading: a climb above the home folder is read from each
    place the home folder may be."""
    out: List[List[str]] = []
    for walked in _walked(folder, parts, roots):
        reading = _read(walked, roots)
        if reading not in out:
            out.append(reading)
    return out


def _walked(folder: Sequence[str], parts: Sequence[str], roots: Roots = ()) -> List[List[str]]:
    """``parts`` read on from ``folder`` (:func:`_climbed`), not yet read (:func:`_read`);
    and where they climb above a folder read from one of ``roots`` (the home folder, a
    moved store's folder: ``~``, ``~/.codex``), the same climb both from where that folder
    is written in full, as the system climbs, and from the folder it is read as, as a home
    folder in its standard place is climbed (:func:`_homed`). ``~/../../../bob`` read from
    a home folder at ``C:\\Users\\me\\x\\y`` is ``C:\\Users\\bob``, never a folder named
    ``bob`` below the root; and ``../../bob`` from that home folder's ``x`` is ``~/../bob``,
    another user's home folder, as it is written so."""
    _worked(1)
    out = [_climbed(list(folder), parts)]
    if ".." not in parts:
        return out
    steps = [*folder, *parts]
    for full, read_as in roots:
        starts = [(list(full), read_as)]
        if full and _A_ROOT.fullmatch(full[0]) is not None:
            starts.append((read_as, list(full)))  # a climb starts only where it is written
        for here, there in starts:
            rest = steps[len(here) :]
            if steps[: len(here)] != here or not _climbs_above(rest):
                continue
            walked = _climbed(list(there), rest)
            if walked not in out:
                out.append(walked)
    return out


def _may_lead(folder: Sequence[str], roots: Roots) -> bool:
    """Whether a name read on from a folder may be a store or a home folder: the folder
    is on the way to a store (:func:`leads`), or lies above one of ``roots`` or a folder
    of home folders (:func:`_above`), as it is written or as it is read, or is judged a
    folder that holds stores (:func:`holds_stores`: ``C:\\home``, ``/ho*``). A name read
    from any other folder is neither."""
    read = _read(folder, roots)
    return (
        leads(read) is not None
        or _above(folder, roots)
        or _above(read, roots)
        or holds_stores(folder) is not None
        or holds_stores(read) is not None
    )


def start_folder(cwd: str, known: Sequence[Tuple[str, str]]) -> List[str]:
    """The folder a line or a tool's path is read from, as it is written: the root when
    it is ``/`` (``[""]``, as ``cd /`` is read), and no folder when there is none."""
    if not cwd:
        return []
    parts = parts_of(cwd, known, read=False)
    return [""] if not parts and _ROOT_WORD.fullmatch(cwd.strip()) else parts


#: a folder a command may stand in, as it is written (:func:`_named`), and whether it
#: stands there only on a guess: a folder the moves of a body reach, read from a command
#: the body may run again, where it leads to no store (:meth:`_Stands._unsure`); a folder a
#: function's or an alias's moves reach, read from a command that calls neither; and a
#: folder above where the line stood, after a move up that may run more often than it is
#: written. A path read from a guessed folder
#: is judged for a store it names, never for a home folder it names whole
Places = Dict[Tuple[str, ...], bool]
#: from a word of a command on, where its words are read and where a climb is: where the
#: command stands (-1), then after each of its program's own moves (:func:`_program_moves`)
Span = Tuple[int, Places, Places]
#: what a reading of a relative path reaches from each count of `..` (:func:`read_from`)
Reached = Dict[int, Optional[List[Tuple[List[str], bool]]]]
#: whether a folder may lead to a store (:func:`_may_lead`), kept for a line (:func:`_leads_in`)
Leads = Callable[[Tuple[str, ...]], bool]


class _Leading:
    """:func:`_may_lead` for ``roots``, each folder judged once, each time asked a step;
    never a mark of folders cut (:data:`_CUT`, :data:`_LOST`)."""

    def __init__(self, roots: Roots) -> None:
        self.roots = roots
        self.judged: Dict[Tuple[str, ...], bool] = {_CUT: False, _LOST: False}

    def __call__(self, folder: Tuple[str, ...]) -> bool:
        _worked(1)
        known = self.judged.get(folder)
        if known is None:
            known = self.judged[folder] = _may_lead(list(folder), self.roots)
        return known


def _leads_in(roots: Roots) -> Leads:
    """Whether a folder may lead to a store, for a line (:class:`_Leading`)."""
    return _Leading(roots)


def _to_cut(places: Places, leading: Leads) -> List[Tuple[str, ...]]:
    """The folders of ``places`` that lead to no store, no mark of a cut among them
    (:data:`_CUT`, :data:`_LOST`)."""
    if not isinstance(leading, _Leading):
        return [f for f in places if f not in (_CUT, _LOST) and not leading(f)]
    # those known to lead to one are looked up in one pass, each the step it is counted as
    leads_on = leading.judged.get
    rest = [f for f in places if not leads_on(f)]
    _worked(len(places) - len(rest))
    return [f for f in rest if f not in (_CUT, _LOST) and not leading(f)]


#: where a climb goes from a folder (:func:`_walked`), kept for a line (:func:`_climbs_in`)
Climbs = Callable[[Tuple[str, ...], Tuple[str, ...]], List[Tuple[str, ...]]]


def _climbs_in(roots: Roots) -> Climbs:
    """:func:`_walked` for ``roots``, each climb from each folder worked out once: a line of
    moves climbs from the same folders again at each. The answer depends on the folder, the
    parts read on from it and ``roots`` alone, which stay as they are while the line is read:
    what a line changes as it runs (where it stands, ``HOME``, the folder before) changes
    which folders are asked, never an answer. Made for one reading of one line by one reader
    and dropped with it. Each time asked counts the one step :func:`_walked` counts, so no
    more answers are kept than steps counted (:data:`WORK_BUDGET`); a path with no ``..`` is
    not kept."""
    gone: Dict[Tuple[Tuple[str, ...], Tuple[str, ...]], List[Tuple[str, ...]]] = {}

    def climb(folder: Tuple[str, ...], parts: Tuple[str, ...]) -> List[Tuple[str, ...]]:
        went = gone.get((folder, parts))
        if went is not None:
            _worked(1)
            return went
        went = [tuple(walked) for walked in _walked(folder, parts, roots)]
        if ".." in parts:
            gone[folder, parts] = went
        return went

    return climb


def read_from(
    places: Places,
    parts: Sequence[str],
    roots: Roots,
    reached: Reached,
    leading: Optional[Leads] = None,
    climb_from: Optional[Climbs] = None,
) -> Optional[List[Tuple[List[str], bool]]]:
    """The one reading of where a relative path is read from, for a shell line's word (the
    folder a move or a program's own move is given among them, judged as a word), a nested
    line's word, a variable's value and a tool's path: from each folder its own command may
    stand in (``places``, :class:`_Stands`; the folder the gate runs in for a tool's path),
    after its climb, each reading with whether it is a guess (:data:`Places`). Where a move
    takes the line is :func:`_named`'s ``reach``, which climbs by the same :func:`_walked`.
    Its ``..`` are climbed from each place (:func:`_walked`), and the rest is read on from
    each folder they reach that may lead to a store
    (:func:`_may_lead`): a name read from any other folder is neither a store nor a home
    folder. None where the folders are too many to follow: more than :data:`MAX_FOLDERS`
    places, or places cut that lead to no store (:data:`_CUT`), for a path that climbs;
    more than that many folders that may lead to a store for one that does not; and places
    cut that may lead to one, or a line lost, for any (:data:`_LOST`). ``reached`` keeps
    what each count of ``..`` reaches from ``places``, the same for every word read from
    them."""
    _worked(len(places))
    ups = 0
    while ups < len(parts) and parts[ups] == "..":
        ups += 1
    if ups not in reached:
        reached[ups] = _reached(
            places, ups, leading or _leads_in(roots), climb_from or _climbs_in(roots)
        )
    found = reached[ups]
    if found is None:
        return None
    rest = parts[ups:]
    out: Dict[Tuple[str, ...], bool] = {}
    for folder, guess in found:
        for under in _joined(folder, rest, roots):
            out[tuple(under)] = guess and out.get(tuple(under), True)
    return [(list(under), guess) for under, guess in out.items()]


def _reached(
    places: Places, ups: int, leading: Leads, climb_from: Climbs
) -> Optional[List[Tuple[List[str], bool]]]:
    """The folders ``ups`` climbs reach from ``places`` that may lead to a store, each a
    guess only where every place it is reached from is one; None past the folders
    :func:`read_from` follows."""
    if _LOST in places or (ups and (_CUT in places or len(places) > MAX_FOLDERS)):
        return None
    found: Dict[Tuple[str, ...], bool] = {}
    passed = set()
    climb = ("..",) * ups
    for place, guess in places.items():
        if place == _CUT:
            continue
        for key in climb_from(place, climb):
            if key in found:
                found[key] = found[key] and guess
            elif key not in passed:
                if leading(key):
                    found[key] = guess
                else:
                    passed.add(key)
    if len(found) > MAX_FOLDERS:
        return None
    return [(list(folder), guess) for folder, guess in found.items()]


def _climbs_past_computed(parts: Sequence[str]) -> bool:
    """Whether a path climbs past a folder worked out when the line runs (`$d/..`): how
    deep it lies is not known."""
    folders: List[str] = []
    for part in parts:
        if part != "..":
            folders.append(part)
        elif folders:
            folder = folders.pop()
            if COMPUTED in folder or _COMPUTED.search(folder):
                return True
    return False


def _climbs_above(parts: Sequence[str]) -> bool:
    """Whether a path read from a folder goes above that folder on its way."""
    depth = 0
    for part in parts:
        depth += -1 if part == ".." else 1
        if depth < 0:
            return True
    return False


def _read(parts: Sequence[str], roots: Roots = ()) -> List[str]:
    """A path's parts as the gate reads them: one that lies under one of ``roots`` read
    from it, and any user's home folder read as ``~`` (:func:`_homed`), also where the
    path comes to it from a root (``~/../bob``)."""
    for full, read_as in roots:
        if tuple(parts[: len(full)]) == full:
            return _homed([*read_as, *parts[len(full) :]])
    return _homed(list(parts))


def climbs(word: str, known: Sequence[Tuple[str, str]], roots: Roots) -> List[List[str]]:
    """The readings a written path adds to :func:`parts_of`'s where it climbs above a
    folder read from one of ``roots``: ``~/../../../bob`` and ``$HOME\\..\\..\\Users\\bob``
    climbed from where the home folder is written in full (:func:`_walked`)."""
    if ".." not in word:
        return []
    parts = parts_of(word, known, read=False)
    return [_read(walked, roots) for walked in _walked([], parts, roots)[1:]] if parts else []


#: a drive, as the first part of a path
_DRIVE_PART = re.compile(r"^[a-z]:$")
#: the folders a relative path is read from at most: past it the path is refused, never
#: read in part (:func:`read_from`); the folders leading to a store a line's moves may
#: reach that are followed, past which the line is lost (:func:`_named`); and 0.23.0's
#: count of them, past which the line is refused (:func:`_past_most_folders`)
MAX_FOLDERS = 64
#: stand for the folders a command may stand in past the most that are kept (:func:`_kept`):
#: past them a path that climbs is refused (`_CUT`: those cut lead to no store), and any
#: relative path (`_LOST`: one of them may lead to a store) (:func:`read_from`)
_CUT: Tuple[str, ...] = ("\x00",)
_LOST: Tuple[str, ...] = ("\x00", "\x00")
#: the most work reading one shell line may take, over every reading of it (each other
#: spelling, each copy a loop makes), in steps: each folder judged for whether it may lead
#: to a store (:func:`_leads_in`), each folder of each set of folders merged
#: (:func:`_merged`), each folder a move or a climb is followed from (:func:`_walked`) and
#: each a path is read from (:func:`read_from`) (:func:`counted_work`). Past it the line is
#: refused as too much work, never read in part. Set at more than ten times the most any
#: line of the corpora it was measured on reached (525,426 steps, brackets into 26 home
#: folders at the caps), and each line the tests time stays under it, counted.
#: The note that explains a refusal is worked out with a budget of its own (`noted`, in
#: :func:`_named`) and is not counted here: a refused line may take up to as much again for
#: each note. It has one, and more only where the reading goes on past a nested line that is
#: refused (`cd ~/proj; bash -c '...'; bash -c '...'`, from another folder)
WORK_BUDGET = 6_000_000
#: what :func:`_nested_named` keeps of a nested line: what it names, whether that was worked
#: out when the line runs, and the steps reading it took
Answer = Tuple[Optional["Named"], bool, int]
#: the work of the line being read (:func:`counted_work`), one count for each thread or
#: task that reads one
_WORK: "contextvars.ContextVar[Optional[List[int]]]" = contextvars.ContextVar(
    "recusal_line_work", default=None
)
#: the answers kept while one line is read (:func:`_nested_named`), one table for each
#: count of its work: made and dropped with it (:func:`counted_work`)
_ANSWERS: "contextvars.ContextVar[Optional[Dict[Tuple[Any, ...], Answer]]]" = (
    contextvars.ContextVar("recusal_line_answers", default=None)
)
#: the most answers kept while one line is read: past it a nested line is read again
MAX_ANSWERS = 1024
#: the readings made of a line's words past the first of each (:func:`_read_on`), over every
#: reading of the line: counted with its work
_READ_ON: "contextvars.ContextVar[Optional[List[int]]]" = contextvars.ContextVar(
    "recusal_line_readings", default=None
)
#: when the call being judged must be done, on ``time.monotonic()``: the deny-list sets it
#: for each line it reads (:func:`judged_until`). None is set outside one
_JUDGED_BY: "contextvars.ContextVar[float]" = contextvars.ContextVar(
    "recusal_judged_by", default=float("inf")
)


class TooMuchWork(Exception):
    """Reading a line took more than :data:`WORK_BUDGET` steps (:func:`counted_work`)."""


class TooLongToRead(Exception):
    """A word of more than :data:`MAX_WORD` letters stood where a path is read
    (:func:`parts_of`), or was made of a variable's values (:func:`_spellings`): a reading of
    the line made it longer than the line itself may be."""


class TooManyValues(Exception):
    """A word's variables have more values, or values further away, than are read
    (:func:`_read_on`)."""


class TooSlowToJudge(Exception):
    """The call being judged ran past the time it may take (:func:`judged_until`): seen at
    a step of the work (:func:`_worked`), or by the deny-list between pieces of its own."""


@contextlib.contextmanager
def judged_until(when: float) -> Iterator[None]:
    """The work counted while within (:func:`counted_work`) stops with
    :class:`TooSlowToJudge` at its first step past ``when``, on ``time.monotonic()``."""
    token = _JUDGED_BY.set(when)
    try:
        yield
    finally:
        _JUDGED_BY.reset(token)


@contextlib.contextmanager
def counted_work() -> Iterator[List[int]]:
    """Count the work of reading one line, every reading of it within: past
    :data:`WORK_BUDGET` steps the reading stops with :class:`TooMuchWork`. The answers
    :func:`_nested_named` keeps are kept for as long, and no longer."""
    work = [0]
    token = _WORK.set(work)
    answers = _ANSWERS.set({})
    readings = _READ_ON.set([0])
    try:
        yield work
    finally:
        _READ_ON.reset(readings)
        _ANSWERS.reset(answers)
        _WORK.reset(token)


def _worked(steps: int) -> None:
    """``steps`` more of the work of the line being read, where one is counted, and a look
    at the clock of the call it is read for (:func:`judged_until`)."""
    work = _WORK.get()
    if work is not None:
        work[0] += steps
        if work[0] > WORK_BUDGET:
            raise TooMuchWork(work[0])
        if time.monotonic() > _JUDGED_BY.get():
            raise TooSlowToJudge


def _kept(places: Places, leading: Leads) -> Places:
    """``places`` cut: each move of a line may add folders it may stand in. Past
    :data:`MAX_FOLDERS`, or once a cut is marked, each folder that leads to no store is
    cut, whether the line stands there for certain or on a guess (a path that climbs from
    past the most is refused, :func:`read_from`, and none read on from such a folder names
    a store); past four times
    :data:`MAX_FOLDERS`, those that may lead to a store are kept first, then the rest in
    order (where the line stands if each move happened first). A cut is marked
    (:data:`_CUT`, :data:`_LOST`)."""
    if len(places) > MAX_FOLDERS or _CUT in places:
        # each folder that leads to no store, for certain or on a guess
        cut = set(_to_cut(places, leading))
        if cut:
            places = {f: g for f, g in places.items() if f not in cut}
            places[_CUT] = False
    most = 4 * MAX_FOLDERS
    if len(places) <= most:
        return places
    first = {f: g for f, g in places.items() if f in (_CUT, _LOST) or leading(f)}
    kept = dict(itertools.islice(first.items(), most))
    if len(kept) < len(first):
        kept[_LOST] = False
    rest = [(f, g) for f, g in places.items() if f not in first]
    room = max(most - len(kept), 0)
    kept.update(rest[:room])
    if len(rest) > room:
        kept[_CUT] = False
    return kept


def _merged(*sets: Places) -> Places:
    """Every folder of ``sets``, a guess only where it is a guess in each set it is in."""
    _worked(sum(map(len, sets)))
    out: Places = {}
    for places in sets:
        for folder, guess in places.items():
            out[folder] = guess and out.get(folder, True)
    return out


def _at_root(folder: Tuple[str, ...]) -> Tuple[str, ...]:
    """A folder written as a climb above a root (``/..``, ``C:\\..\\..``) as the root: the
    folder a system stands in there."""
    if folder and _A_ROOT.fullmatch(folder[0]) and folder.count("..") == len(folder) - 1:
        return folder[:1]
    return folder


def _upward(places: Places, roots: Roots, leading: Leads) -> Places:
    """``places``, and each folder above each of them up to the root as a guess: where a
    line may stand after a move up that runs more often than it is written (in a loop, a
    function or an alias)."""
    out = dict(places)
    for place in places:
        if place in (_CUT, _LOST) or place[-1:] == ("..",):
            continue  # a folder above a root or a home folder is above every folder
        for ups in range(1, len(place) + 2):
            for walked in _walked(list(place), [".."] * ups, roots):
                folder = _at_root(tuple(walked))
                if folder.count("..") <= 2 and folder not in out:
                    out[folder] = True
    return _kept(out, leading)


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
    """What a call names: the store's key, what the store is, the path as written, and
    what the call does to it (:func:`action_of`; "" where nothing says)."""

    key: str
    what: str
    path: str
    action: str = ""
    #: where the refusal comes only from a folder the line stands in if an earlier move
    #: did not happen: that folder, the move, and how to read only where it goes
    #: (:func:`_stayed_note`), said after the refusal
    note: str = ""


#: what each program does to a file it is given, as a refusal names it: a program not
#: here is said to "use" the file
_ACTIONS = {
    "read": (
        "cat", "type", "gc", "get-content", "less", "more", "head", "tail", "bat", "nl",
        "od", "xxd", "hexdump", "format-hex", "fhx", "strings", "base64", "sed", "awk", "grep", "egrep",
        "fgrep", "rg", "findstr", "select-string", "sls", "source", ".", "diff", "cmp",
        "md5sum", "sha256sum", "sha1sum", "get-filehash", "certutil", "openssl",
        "jq", "yq", "import-csv", "sort", "uniq", "wc", "cut", "paste", "iconv",
    ),
    "copy": (
        "cp", "copy", "copy-item", "cpi", "scp", "rsync", "robocopy", "xcopy", "ditto",
        "install", "pscp",
    ),
    "move": ("mv", "move", "move-item", "mi", "ren", "rename", "rename-item", "rni"),
    "remove": (
        "rm", "del", "erase", "remove-item", "ri", "rmdir", "rd", "shred", "unlink",
        "srm", "clear-content", "clc", "clear-item", "cli", "truncate",
    ),
    "archive": (
        "tar", "zip", "7z", "7za", "rar", "gzip", "bzip2", "xz", "zstd",
        "compress-archive",
    ),
    "write": (
        "set-content", "sc", "add-content", "ac", "out-file", "tee", "tee-object",
        "new-item", "ni", "set-item", "si", "touch", "dd",
    ),
    "send": (
        "curl", "wget", "nc", "ncat", "netcat", "invoke-webrequest", "iwr",
        "invoke-restmethod", "irm", "ftp", "sftp", "mail", "sendmail",
        "send-mailmessage",
    ),
    "edit": ("vi", "vim", "nvim", "nano", "emacs", "ed", "code", "notepad", "notepad.exe"),
}  # fmt: skip
_ACTION_OF = {program: action for action, names in _ACTIONS.items() for program in names}


def _acted(found: Optional[Named], action: str) -> Optional[Named]:
    """``found`` with the action of the command that names it, where it has none of
    its own (a line read inside it names its own), or only says it uses it (a path
    built inside the word a command reads: ``gc ([IO.Path]::Combine(...))``)."""
    if found is None or found.action not in ("", "use") or not action:
        return found
    if found.action == "use" and action == "use":
        return found
    return found._replace(action=action)


#: a .NET method a line calls on a path, by the start of its name, and what it does
_DOTNET_ACTIONS = (
    ("readall", "read"),
    ("readlines", "read"),
    ("opentext", "read"),
    ("openread", "read"),
    ("writeall", "write"),
    ("appendall", "write"),
    ("appendtext", "write"),
    ("openwrite", "write"),
    ("create", "write"),
    ("copy", "copy"),
    ("move", "move"),
    ("replace", "overwrite"),
    ("delete", "remove"),
    ("encrypt", "write"),
    ("decrypt", "write"),
)
#: what holds a store for a later command to act on: a loop over it, a move into it
_HANDS_ON = frozenset({"for", "foreach", "in"}) | frozenset(
    {"cd", "pushd", "chdir", "set-location", "sl", "push-location"}
)


#: a command that is a value, not a program: a bracket, a variable, a quoted text
_HOLDS = re.compile(r"""[($\[{"']""")


def later_action(commands: Sequence[Sequence[str]]) -> str:
    """What the first command of ``commands`` that acts does: a loop's body, or the
    commands after a move into a folder or a variable given a store, act on what
    the line named before them; "use" where none says."""
    for command in commands:
        # the first word that is an acting program, a body in braces among them
        for n, word in enumerate(command):
            low = word.lower().lstrip("{(&")
            if low in _ACTION_OF or "::" in low:
                action = action_of([low, *command[n + 1 :]], 1)
                if action != "use":
                    return action
    return "use"


#: a method a PowerShell line calls on what it lists, and what it does to the item
_METHOD_ACTIONS = {
    "delete": "remove",
    "copyto": "copy",
    "moveto": "move",
    "replace": "overwrite",
    "opentext": "read",
    "openread": "read",
    "openwrite": "write",
    "create": "write",
}
_METHOD_NAMED = re.compile(r"(?<![\w-])(" + "|".join(_METHOD_ACTIONS) + r")\b", re.IGNORECASE)


#: what makes `find` hand each item it finds to a program, the program named after it
_FIND_RUNS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
#: `xargs`'s options that take the word after them
_XARGS_VALUED = frozenset({"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"})


def _after_xargs(command: Sequence[str]) -> Sequence[str]:
    """The command ``xargs`` runs with the names piped to it: what follows its options."""
    n = 1
    while n < len(command) and command[n].startswith("-"):
        n += 2 if command[n] in _XARGS_VALUED else 1
    return command[n:]


def hands_items(pipeline: Sequence[Sequence[str]], index: int) -> bool:
    """Whether the items a listing at ``index`` finds are handed to a program, whatever
    that program does: ``find``'s ``-exec`` and its kin or ``-delete``, or a later
    ``xargs``. The root folder listed is then no listing (:func:`named`)."""
    command = pipeline[index]
    if command and command[0].lower() == "find":
        if any(word.lower() in _FIND_RUNS or word.lower() == "-delete" for word in command):
            return True
    return any(later and later[0].lower() == "xargs" for later in pipeline[index + 1 :])


def listing_action(pipeline: Sequence[Sequence[str]], index: int, line: str) -> str:
    """What a line does to the items a listing at ``index`` gives: what ``find`` does to
    them itself (``-delete``, the program its ``-exec`` names), what the first command
    after it that acts does to them (the one ``xargs`` runs, for ``xargs``), or a method
    it calls on them (``.Delete()``, ``% CopyTo``); "use" where nothing says."""
    command = pipeline[index]
    if command and command[0].lower() == "find":
        for n, word in enumerate(command):
            if word.lower() == "-delete":
                return "remove"
            if word.lower() in _FIND_RUNS and n + 1 < len(command):
                action = action_of(command[n + 1 :], 0)
                if action != "use":
                    return action
    for later in pipeline[index + 1 :]:
        if not later or later[0].lower() in _ACTS_ON_NO_ITEM:
            continue  # nothing after a `|`, or it selects, sorts or shows them
        if later[0].lower() == "xargs":
            later = _after_xargs(later)
            if not later:
                continue
            action = action_of(later, 0)
        else:
            action = action_of(later, 1)
        if action != "use":
            return action
    return _method_action(line)


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _method_action(line: str) -> str:
    """What a method a line calls on the items it lists does to them (``.Delete()``, ``%
    CopyTo``), "use" where none: worked out once per line, as each word asks it."""
    method = _METHOD_NAMED.search(line)
    return _METHOD_ACTIONS[method.group(1).lower()] if method else "use"


def action_of(
    command: Sequence[str],
    position: int,
    into: FrozenSet[int] = frozenset(),
    unpacks: Optional[bool] = None,
) -> str:
    """What the command does to the file at ``position``, as a refusal names it: the file a
    ``>`` writes or a ``<`` reads, the destination a copier writes over (``into``), or what
    its program does to what it is given (:data:`_ACTIONS`); "use" where nothing says.
    ``unpacks`` is :func:`extracts` of ``command``, given by a caller that asks every word
    of one command: it is asked here where none is given."""
    return _action_of(tuple(command), position, into, unpacks)


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _action_of(
    command: Tuple[str, ...], position: int, into: FrozenSet[int], unpacks: Optional[bool]
) -> str:
    program = os.path.basename((command[0] if command else "").lower().replace("\\", "/"))
    program = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", program)
    if position:
        before = command[position - 1]
        if before in (">", ">>"):
            return "write"
        if before == "<":
            return "read"
        if before == "-i" and program in ("scp", "sftp"):
            return "use"  # the key it signs in with, never a file it copies or sends
        # the file a download is written to (`curl -o STORE`, `wget -O STORE`; the
        # lexer splits `--output-document=STORE` in two)
        if before in _WRITES_TO.get(program, ()) or before in (_UNCOMPRESSED, _SAVED_AS):
            return "overwrite"
        # the same option last in a cluster (`curl -sSo STORE`, `wget -qO STORE`)
        letters = _WRITES_TO_LETTERS.get(program, "")
        if letters and re.fullmatch(r"-[A-Za-z]+", before) and before[-1] in letters:
            return "overwrite"
        # PowerShell's downloads (`Invoke-WebRequest -OutFile STORE`, `Start-BitsTransfer
        # -Destination STORE`), an option written as any start of its name
        low = before.lower()
        if any(
            len(low) >= shortest and name.startswith(low)
            for name, shortest in _PS_WRITES_TO.get(program, ())
        ):
            return "overwrite"
        if unpacks is None:
            unpacks = extracts(command)
        if unpacks and position != _archive_at(command):
            return "overwrite"  # a member an unpacking writes (`tar -xf x -C ~ .aws/x`)
        if _copies_into(command, position):
            return "overwrite"
    if _downloads_by_name(command, position):
        return "overwrite"  # `wget -P ~ URL`, `curl -O URL`: a file named as the URL ends
    action = _ACTION_OF.get(program, "use")
    if "::" in program:
        # each .NET method the command calls, the one inside another's brackets too
        for method in re.findall(r"::(\w+)", " ".join(command).lower()):
            found = next((a for start, a in _DOTNET_ACTIONS if method.startswith(start)), None)
            if found:
                action = found
                break
    if position in into and (action in ("copy", "move") or program == "ln"):
        return "overwrite"  # a link put where a store is (`ln -sf x STORE`) replaces it
    # `empties` is true of rsync and robocopy alone, whose place is the same to each shell: so
    # this answer is not kept by :data:`_SHELL`
    if position and action == "copy" and empties(command) and position in copied_to(command):
        return "remove"  # what it holds and is not given is removed
    return action


#: the options of a downloader whose value is a file it writes
_WRITES_TO: Dict[str, Tuple[str, ...]] = {
    "curl": ("-o", "--output", "-D", "--dump-header", "-c", "--cookie-jar", "--stderr",
             "--trace", "--trace-ascii"),
    "wget": ("-O", "--output-document", "-o", "--output-file", "-a", "--append-output"),
    "zstd": ("-o",),
    "unzstd": ("-o",),
}  # fmt: skip
#: of those, the short options, by letter: the last of a cluster takes the next word
_WRITES_TO_LETTERS: Dict[str, str] = {"curl": "oDc", "wget": "Ooa"}
#: PowerShell's options whose value is a file a download writes, and the fewest letters
#: that name each (`-OutF`; `-Out` alone may be `-OutVariable`)
_PS_WRITES_TO: Dict[str, Tuple[Tuple[str, int], ...]] = {
    "invoke-webrequest": (("-outfile", 5),),
    "iwr": (("-outfile", 5),),
    "invoke-restmethod": (("-outfile", 5),),
    "irm": (("-outfile", 5),),
    "start-bitstransfer": (("-destination", 5),),
}


def _downloads_by_name(command: Sequence[str], position: int) -> bool:
    """Whether the word at ``position`` is an address a downloader saves under the name it
    ends with (``wget URL``, ``wget -P DIR URL``, ``curl -O URL``, ``curl -sO URL``), or
    the second plain word of ``Start-BitsTransfer`` (its destination)."""
    if not 0 < position < len(command):
        return False
    program = _program(command)
    word = command[position]
    if program == "start-bitstransfer":
        return _plain_at(tuple(command))[1:2] == (position,)
    if "://" not in word:
        return False
    if program == "wget":
        return not any(w in ("-O", "--output-document", "--spider") for w in command)
    if program == "curl":
        return any(
            w in ("--remote-name", "--remote-name-all")
            or (re.fullmatch(r"-[A-Za-z]+", w) is not None and "O" in w)
            for w in command[1:]
        )
    return False


#: what marks a file a download is saved as, joined to the folder it is saved in
_SAVED_AS = "--recusal-saves-as"
#: a downloader's option naming the folder it saves in (`wget -P DIR`, `curl
#: --output-dir DIR`), and its options that save elsewhere than one file in that folder
_SAVES_IN = {"wget": ("-P", "--directory-prefix"), "curl": ("--output-dir",)}
_SAVES_ELSEWHERE = {
    "wget": frozenset(
        {"-r", "--recursive", "-m", "--mirror", "-x", "--force-directories", "-O",
         "--output-document", "--spider", "-i", "--input-file"}
    ),
    "curl": frozenset({"--create-dirs"}),
}  # fmt: skip
#: a name the server gives (`curl -J`, `wget --content-disposition`): worked out when the
#: line runs, so any file of the folder it is saved in
_SERVER_NAMED = {
    "wget": frozenset({"--content-disposition", "--trust-server-names"}),
    "curl": frozenset({"-J", "--remote-header-name"}),
}
_UNKNOWN_NAME = "$recusal_saved_name"


def _saved_as(command: Sequence[str]) -> Optional[Tuple[List[str], List[str]]]:
    """For ``wget`` and ``curl -O`` saving under the address's own name: the command
    without the folder it saves in, and each file it saves, joined to that folder (``.``
    where none is given): ``cd ~/.aws && curl -O URL/credentials`` writes
    ``./credentials`` there, and ``wget -P ~/.kube URL/config`` writes ``~/.kube/config``.
    ``None`` where the command saves no file by its address's name."""
    program = _program(command)
    if program not in _SAVES_IN:
        return None
    words = list(command)
    if any(w in _SAVES_ELSEWHERE[program] for w in words[1:]):
        return None
    folder = "."
    kept: List[str] = []
    n = 0
    while n < len(words):
        word = words[n]
        if n and word in _SAVES_IN[program] and n + 1 < len(words):
            folder = words[n + 1]
            n += 2
            continue
        if n and program == "wget" and word.startswith("-P") and len(word) > 2:
            folder = word[2:]  # `-P~/.aws`
            n += 1
            continue
        kept.append(word)
        n += 1
    unknown = any(
        w in _SERVER_NAMED[program]
        or (program == "curl" and re.fullmatch(r"-[A-Za-z]+", w) is not None and "J" in w)
        for w in words[1:]
    )
    saved: List[str] = []
    for position, word in enumerate(kept):
        if not _downloads_by_name(kept, position):
            continue
        if unknown:
            name = _UNKNOWN_NAME
        else:
            path = re.sub(r"[?#].*$", "", word.split("://", 1)[1])
            name = path.rsplit("/", 1)[1] if "/" in path else ""
            if not name:
                if program == "curl":
                    continue  # curl saves no file it cannot name
                name = "index.html"  # wget's name for an address that ends in `/`
        for spelled in dict.fromkeys((name, urllib.parse.unquote(name))):
            saved.append(folder.rstrip("/\\") + "/" + spelled if folder else spelled)
    return (kept, saved) if saved else None


_REDIRECTS = frozenset({"<", ">", ">>"})


def _copies_into(command: Sequence[str], position: int) -> bool:
    """Whether ``position`` is the folder ``cpio -p`` (pass-through) or ``pax -rw`` copies
    into: its last plain word."""
    program = _program(command)
    if program not in ("cpio", "pax"):
        return False
    words = tuple(command)
    letters = _option_letters(words)
    if not ("p" in letters if program == "cpio" else "r" in letters and "w" in letters):
        return False
    plain = _plain_at(words)  # never a redirection's file (`cpio -p ~ < list`)
    return bool(plain) and plain[-1] == position


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _option_letters(words: Tuple[str, ...]) -> str:
    """The letters of every short option cluster of a command (`-rv -f` gives `rvf`)."""
    return "".join(w[1:] for w in words[1:] if re.fullmatch(r"-[A-Za-z]+", w))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _plain_at(words: Tuple[str, ...]) -> Tuple[int, ...]:
    """Where a command's plain words stand: no option, no redirection or its file."""
    return tuple(
        n
        for n, w in enumerate(words[1:], 1)
        if not w.startswith("-") and w not in _REDIRECTS and words[n - 1] not in _REDIRECTS
    )


def _archive_at(command: Sequence[str]) -> int:
    """Where an unpacking names its archive: tar's ``-f`` value (``-xf X``, ``xzf X``,
    ``--file X``, ``--file=X``), otherwise its first word that is no option; 0 where none."""
    program = _program(command)
    # 7-Zip, unrar, ar and jar are given a command first (`7z x X`, `jar xf X`); Python's
    # `-m tarfile -e X` names it after `-e`
    skip = 1 if program in _SEVEN_ZIP or program in ("unrar", "ar") else 0
    if program == "git":
        return 0  # `git pull` is given no archive: every word is where it writes
    if _PYTHONS.fullmatch(program):
        for flag in ("-e", "--extract"):
            if flag in command:
                at = list(command).index(flag) + 1
                return at if at < len(command) else 0
        return 0
    for n, word in enumerate(command[1:], 1):
        if program in ("tar", "bsdtar", "gtar", "jar"):
            if word.startswith("--file="):
                return n
            if word == "--file" or (
                re.fullmatch(r"-?[A-Za-z]*f[A-Za-z]*", word) and (n == 1 or word.startswith("-"))
            ):
                return n + 1 if n + 1 < len(command) else 0
            continue
        if not word.startswith("-"):
            if command[n - 1] in _UNPACK_INTO.get(program, ()) or command[n - 1] == _INTO:
                continue  # the folder it unpacks into (`unzip -d ~ x.zip`)
            if skip:
                skip -= 1
                continue
            return n
    return 0


#: a line whose texts spell more store names than the PowerShell reading writes
TOO_MANY = Named("unread", "more credential stores than the gate reads", "the texts of the line")
#: a file tool's path longer than the gate reads, even with its `.` and `x/..` parts out:
#: it may name a store, so it fails closed
TOO_LONG = Named(
    "unread", "a path longer than the gate reads", f"a path of more than {MAX_WORD} characters"
)
#: a relative path whose command may stand in more folders than the gate reads it from
#: (:data:`MAX_FOLDERS`, :func:`read_from`): from one of the others it may reach a store,
#: so it fails closed
TOO_MANY_FOLDERS = Named(
    "unread",
    f"a relative path read from more than {MAX_FOLDERS} folders",
    "the folders the line may stand in",
)
#: how deep a quoted word that may be a line of its own is read (``bash -c "cat ..."``)
MAX_TEXT_DEPTH = 8
#: a line in a text in a text, deeper than :data:`MAX_TEXT_DEPTH`: it was not read, and may
#: name a store, so it fails closed
TOO_DEEP = Named(
    "unread",
    "a line inside more texts than the gate reads",
    f"a text inside more than {MAX_TEXT_DEPTH} others",
)
#: how many names a word's value is followed through, each given the one before it (``b=$a;
#: c=$b``), and how many readings a word's variables make together (:func:`_read_on`)
MAX_CHAIN = 8
MAX_READINGS = 1024
#: how many such readings are made of all the words of a line, each word once
MAX_LINE_READINGS = 4096
#: a word whose variables hold more than that: a reading that was not made may name a store,
#: so it fails closed
TOO_MANY_VALUES = Named(
    "unread",
    "more values of a line's variables than the gate reads",
    f"a word of more than {MAX_READINGS} readings, words of more than {MAX_LINE_READINGS} "
    f"together, or a value more than {MAX_CHAIN} names away",
)


#: what a call names that acts on every item of a home folder: any home folder is taken to
#: hold credential stores, whatever is in it when the gate looks (the gate never looks)
HOME_KEY = "home"
HOME_WHAT = "every item of a home folder, which holds credential stores"
#: what a call names that acts on every item of another folder that holds stores: one
#: between a home folder and a store (`~/.config`), or one that holds home folders
HOLDS_KEY = "holds"
HOLDS_WHAT = "every item of a folder that holds credential stores"
#: the keys of a call named for every item of a folder, not for one store: a store the
#: line names is the finding before one of these
WHOLE_KEYS = frozenset({HOME_KEY, HOLDS_KEY})
#: a part that matches any name: only wildcards and dots (`*`, `.*`, `**`, `*.*`)
_EVERY_NAME = re.compile(r"[*?.]*\*[*?.]*")
#: the first part of a drive's root (`c:`; WSL's `/mnt/c` is read as `c:`) and of the
#: root folder (``)
_A_ROOT = re.compile(r"[a-z]:|")
#: a drive's letter, as a part of a path
_LETTER = re.compile(r"[a-z]")


def _whole_folder(parts: Sequence[str]) -> List[str]:
    """The folder a path gives every item of: the path without the wildcards that end it
    (``~/.config/*`` and ``~/.config/**/*`` are ``~/.config``)."""
    core = list(parts)
    while len(core) > 1 and _EVERY_NAME.fullmatch(core[-1]):
        core.pop()
    # a drive as WSL writes it (`/mnt/c`) on every system: on Windows `parts_of` has
    # already read it, and under WSL, a system that is not Windows, it is the drive.
    # Git Bash's `/c/` is a drive only on Windows, where `parts_of` reads it: elsewhere
    # `/c` is a folder like any other (`cd /; cd c`)
    if core[:2] == ["", "mnt"] and len(core) > 2 and _LETTER.fullmatch(core[2]):
        core = [core[2] + ":", *core[3:]]
    return core


def _any_wild(parts: Sequence[str]) -> bool:
    """Whether a part of a path holds a wildcard."""
    return any(_GLOB.search(part) for part in parts)


def holds_stores(parts: Sequence[str]) -> Optional[Tuple[str, str]]:
    """The key and the words for a folder that holds credential stores, given whole or as
    every item in it (wildcards after it: ``~/*``, ``~/.config/*``): a home folder; a
    folder between one and a store (:data:`HOLDERS`); and a folder above one: ``~/..``,
    a folder that holds home folders, a drive's root, the root folder. None otherwise.
    The gate never looks inside: a folder is judged by what it is."""
    return _holds_stores(tuple(parts))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _holds_stores(parts: Tuple[str, ...]) -> Optional[Tuple[str, str]]:
    core = _whole_folder(parts)
    if not core:
        return None
    if core == [HOME]:
        return HOME_KEY, HOME_WHAT
    # a wildcard matters only where the path has as many parts as a folder it may name:
    # each part is looked at only then, never for each folder of a long walk down
    if core[0] == HOME:
        above = len(core) > 1 and all(part == ".." for part in core[1:])
        held = tuple(core) in HOLDERS or (
            len(core) in _HOLDER_LENGTHS
            and _any_wild(core)
            and any(_wild_equal(core, holder) for holder in HOLDERS)
        )
        return (HOLDS_KEY, HOLDS_WHAT) if above or held else None
    if is_root(core):
        return HOLDS_KEY, HOLDS_WHAT  # also a climb above a root (`/..`): the root
    written = "/".join(core)
    if _HOMES_FOLDERS.fullmatch(written):
        return HOLDS_KEY, HOLDS_WHAT
    if len(core) == 2 and _any_wild(core) and (core[0] == "" or _DRIVE_PART.match(core[0])):
        # a wildcard that names a folder of home folders (`/ho*`, `C:\U*`)
        if any(_wild_equal(core[1:], (name,)) for name in ("home", "users")):
            return HOLDS_KEY, HOLDS_WHAT
    return None


def is_root(parts: Sequence[str]) -> bool:
    """Whether a path is a drive's root or the root folder: a word that is no more than
    `/` or `c:` may be no path at all (`expr 4 / 2`), so it stands for every item there
    only where the line does something named with it. A climb above a root (`/..`,
    `c:/..`) stays at the root, and every item of one (`/*`) is the root's."""
    core = _whole_folder(parts)
    return (
        bool(core)
        and _A_ROOT.fullmatch(core[0]) is not None
        and all(part == ".." for part in core[1:])
    )


def every_item(parts: Sequence[str]) -> bool:
    """Whether a path is every item of a folder that holds stores: the folder, then only
    parts that match any name (``~/*``, ``~/.*``, ``~/**/*``, ``~/.config/*``)."""
    return (
        len(parts) > 1
        and _EVERY_NAME.fullmatch(parts[-1]) is not None
        and holds_stores(parts) is not None
    )


def _judge(
    parts: Sequence[str], written: str, env_files: bool, joined: bool = False
) -> Optional[Named]:
    store = store_of(parts)
    if store is not None and not (joined and store.key == "ssh" and not key_name(parts[-1])):
        whole = holds_stores(parts) if every_item(parts) else None
        if whole is not None:
            # the wildcard names every item of the folder, not the store it matched
            # first: the call is named for what it covers
            return Named(whole[0], whole[1], written)
        return Named(store.key, store.what, written)
    if env_files and not joined and env_file(parts):
        return Named(ENV_KEY, ENV_WHAT, written)
    return None


def _drive_of(folder: Sequence[str], known: Sequence[Tuple[str, str]]) -> Optional[str]:
    """The drive a folder the line stands in is on (``c:``), where it is known: written on
    one, or under the home folder (``~``) where that is on one."""
    if folder and _DRIVE_PART.match(folder[0]):
        return folder[0]
    if folder and folder[0] == HOME:
        for full, read_as in known:
            first = full.split("/")[0]
            if read_as == HOME and _DRIVE_PART.match(first):
                return first
    return None


def _rooted(parts: Sequence[str]) -> bool:
    """A path that does not depend on the folder a line runs in."""
    first = parts[0]
    return first in (HOME, "") or bool(_DRIVE_PART.match(first)) or first.startswith(COMPUTED)


#: how many folders deep a search that goes down is followed for a name it is filtered to
MAX_DEPTH = 3


def filtered(folder: Sequence[str], patterns: Sequence[str], deep: bool) -> Optional[Store]:
    """The store a listing or a search of ``folder`` reaches when only the names of
    ``patterns`` are taken (``Get-ChildItem -Filter``, ``Grep``'s ``glob``): each pattern
    read below the folder, with its brace groups written out, and ``MAX_DEPTH`` folders
    further down where the search goes down. A pattern that matches a store's file, or a
    store's folder, reaches it; one that takes only ordinary names (``*.pub``,
    ``known_hosts``) reaches none. A search that goes down from a folder that holds stores
    is also read below each folder on its way to a store (:func:`_below_holder`)."""
    for written in patterns:
        for pattern in braced(written).split(" "):
            below = [p for p in _slashes(pattern.lower()).split("/") if p not in ("", ".")]
            if not below:
                continue
            for depth in range(MAX_DEPTH + 1 if deep else 1):
                path = list(folder) + ["*"] * depth + below
                store = store_of(path) or folder_of(path)
                if store is not None:
                    return store
            store = _below_holder(folder, below) if deep else None
            if store is not None:
                return store
    return None


def _below_holder(folder: Sequence[str], below: Sequence[str]) -> Optional[Store]:
    """The store a search down from ``folder``, a folder that holds stores, reaches by
    the names ``below``: read under each folder on the way from it to a store, written
    out. A wildcard standing for those folders names no store (:func:`_run`), so from a
    folder above a home folder (`/home`, `/`, `C:\\Users`) or between one and a store
    (`~/AppData`) the names are tried where the search arrives: in a home folder, then in
    each folder that leads from it to a store (:data:`FOLDERS`)."""
    if holds_stores(folder) is None:
        return None
    core = [part.lower() for part in _whole_folder(folder)]
    base = core if core[:1] == [HOME] and ".." not in core else [HOME]
    for leading in [(HOME,), *(lead for lead, _ in FOLDERS)]:
        if list(leading[: len(base)]) != base:
            continue
        path = list(leading) + list(below)
        store = store_of(path) or folder_of(path)
        if store is not None:
            return store
    return None


def plainly_named(patterns: Sequence[str], store: Store) -> bool:
    """Whether the names a listing or a search is filtered to name ``store``: written out,
    with no wildcard, and one of them is a name of the store's own (``credentials``, not
    ``known_hosts``, which a folder that takes any name may hold). Otherwise the call is
    named for the folder it searches: a refusal never names a store the call did not."""
    if any(_WILD.search(braced(pattern)) for pattern in patterns):
        return False
    own = {name for part in store.parts for name in part.names}
    return any(
        _slashes(pattern.lower()).rstrip("/").split("/")[-1] in own
        for written in patterns
        for pattern in braced(written).split(" ")
    )


def named_path(
    path: str,
    known: Sequence[Tuple[str, str]],
    cwd: str,
    env_files: bool = False,
    contents: bool = True,
    within: Sequence[str] = (),
    deep: bool = False,
) -> Optional[Named]:
    """What a path a tool is given names: read as written and with the home folder's
    other spellings read (:func:`spelled_homes`), and, when it is relative, from ``cwd``.
    ``contents``: whether the tool gives what is in files. One that gives names only (a
    listing, a search for file names) is refused a store's file written out, and neither
    a pattern that may match one nor the folder a store lies in. ``within``: the patterns
    a search of a folder is filtered to (``Grep``'s ``glob``), read below the folder
    (:func:`filtered`, down the folders where ``deep``) in place of the folder whole."""
    texts = list(dict.fromkeys([path, spelled_homes(path), _DRIVE_RELATIVE.sub("", path)]))
    roots = _roots(known)
    for text in texts:
        readings = [parts_of(text, known)]
        if not readings[0] and (_ROOT_WORD.fullmatch(text) or _CLIMBS_TO_ROOT.match(text)):
            readings = [[""]]  # a tool's path is a path: `/` is the root folder
        start = start_folder(cwd, known)
        if readings[0] and not _rooted(readings[0]) and start:
            # from the folder the gate runs in, as a shell line's path is read
            readings += [
                r for r, _guess in read_from({tuple(start): False}, readings[0], roots, {}) or []
            ]
        # a climb above the home folder written out, from where the home folder is
        readings += [r for r in climbs(text, known, roots) if r not in readings]
        for parts in readings:
            if not parts or (not contents and any(_WILD.search(part) for part in parts)):
                continue
            found = _judge(parts, path, env_files)
            if found is not None:
                return found
            if within:
                reached = filtered(parts, within, deep)
                if reached is not None:
                    whole = holds_stores(parts)
                    if whole is not None and not plainly_named(within, reached):
                        return Named(whole[0], whole[1], path)
                    return Named(reached.key, reached.what, path)
                continue
            folder = folder_of(parts) if contents else None
            if folder is not None:
                return Named(folder.key, folder.what, path)
            # a folder that holds stores (a home folder, `~/.config`, one above a home
            # folder), given to a tool that reads what is in its files or moves it, as a
            # store's folder is; a tool that gives names only passes it
            whole = holds_stores(parts) if contents else None
            if whole is not None:
                return Named(whole[0], whole[1], path)
    return None


# ==== Other readings of a shell line ==================================================
#: one word of a line, quotes and all
_TOKEN = r"(?:'[^']*'|\"[^\"]*\"|[^\s;&|'\"<>()])+"
_TOKENS = re.compile(_TOKEN)
#: the folder a line stands in, as bash and PowerShell name it: read as `.`, the folder
#: the line moved into (it is joined to each folder the line stands in)
_HERE = re.compile(
    r"\$\{?(?:env:)?(?:old)?pwd\}?(?:\.path)?(?!\w)"
    r"|\$\(\s*(?:pwd|get-location|gl)\s*\)(?:\.path)?"
    r"|`\s*pwd\s*`"
    r"|\(\s*(?:get-location|gl|pwd)\s*\)(?:\.path)?"
    # bash's `~-` and `~+`, `$OLDPWD` and `$PWD` as a word's start (`cat ~-/credentials`)
    r"|(?<![^\s'\"=(])~[-+](?=[\\/\s'\";|&)]|$)"
    # cmd's `%CD%`
    r"|%cd%",
    re.IGNORECASE,
)
#: the folder a line stood in before its last move (`$OLDPWD`, `~-`): read as `~-`, each
#: folder the line has stood in (:meth:`_Stands.seen_of`)
_PREVIOUS = re.compile(r"\$\{?(?:env:)?oldpwd|~-", re.IGNORECASE)
#: that folder as the first part of a word (`$OLDPWD/..`, `${OLDPWD}`, `~-/x`)
_PREVIOUS_LEAD = re.compile(r"(?:\$\{?(?:env:)?oldpwd\}?|~-)(?=[\\/]|$)", re.IGNORECASE)
#: a word's first part that a shell may keep as written, so a folder of that name where
#: the command stands: bash's `~bob` for a user it does not know, `~-` with no
#: `$OLDPWD`, `~1` past the folders `pushd` keeps; cmd's `%USERPROFILE%` in bash or
#: PowerShell
_KEPT_AS_WRITTEN = re.compile(r"~[^/]+|%[^%/]+%")


def _as_written(spelled: str) -> Optional[List[str]]:
    """The parts of a path whose first part a shell may keep as written
    (:data:`_KEPT_AS_WRITTEN`) and whose next part, a ``..``, climbs back out of it: the
    rest, read from the folder the command stands in (``~bob/../.aws/credentials`` is
    ``.aws/credentials`` there, as well as beside a home folder; ``[]`` for the folder
    itself). None for any other word."""
    kept = _climbs_back(spelled, os.name == "nt")
    return None if kept is None else list(kept)


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _climbs_back(spelled: str, windows: bool) -> Optional[List[str]]:
    split = _slashes(spelled.strip()).split("/")
    if len(split) < 2 or split[1] != ".." or not _KEPT_AS_WRITTEN.fullmatch(split[0]):
        return None
    rest = split[2:]
    if all(part in ("", ".") for part in rest):
        return []
    return _parts_of("/".join(rest), (), True, windows) or None


#: a drive with a relative path after it, at a word's start, after an option's `:` or a
#: list's `,` (`C:..\x`, `C:x`, `-Path:C:..\x`, `a,C:..\x`): the path is read from the
#: folder the line stands in on that drive, as a relative path is
_DRIVE_RELATIVE = re.compile(r"(?<![^\s'\"=(;|&:,])[a-z]:(?=[^\s/\\'\";|&),])", re.IGNORECASE)
#: PowerShell's `. + 'text'`, the folder the line stands in (`(Get-Location).Path`, read as
#: `.`) and a text: one path. A variable's sum is the reader's own (a piece it works out)
_PLUS = re.compile(r"(?<![\w$])(\.)\s*\+\s*(['\"])([^'\"\s]*)\2")
#: bash's `printf -v NAME FORMAT ARG...`: an assignment, not a print
_PRINTF_V = re.compile(r"\bprintf\s+-v\s*(\w+)\s+(" + _TOKEN + r")((?:[ \t]+" + _TOKEN + r")*)")


def _unquoted(token: str) -> str:
    return re.sub(r"'([^']*)'|\"([^\"]*)\"", lambda m: m.group(1) or m.group(2) or "", token)


def _printf_value(m: "re.Match[str]") -> str:
    """``printf -v NAME FORMAT ARG...`` as ``NAME=VALUE``: each ``%s`` of the format
    given the next argument, and the arguments that are left after it."""
    args = [_unquoted(t) for t in _TOKENS.findall(m.group(3))]
    given = iter(args)
    value = re.sub(r"%[-\d.]*[sbq]", lambda _: next(given, ""), _unquoted(m.group(2)))
    value = " ".join([value] + list(given))
    return m.group(1) + "=" + (f'"{value}"' if " " in value else value)


#: what code (``python -c``, ``node -e``) names the home folder by, read as ``~``
_CODE_HOMES = re.compile(
    r"(?:os\.path\.)?expanduser\(\s*['\"]~['\"]\s*\)"
    r"|(?:require\(\s*['\"]os['\"]\s*\)|\bos)\.homedir\(\s*\)"
    r"|(?:pathlib\.)?\bPath\.home\(\s*\)"
    r"|(?:__import__\(\s*['\"]os['\"]\s*\)|\bos)\.(?:environ\[\s*['\"](?:HOME|USERPROFILE)['\"]\s*\]"
    r"|environ\.get\(\s*['\"](?:HOME|USERPROFILE)['\"][^()]*\)"
    r"|getenv\(\s*['\"](?:HOME|USERPROFILE)['\"][^()]*\))"
    r"|process\.env(?:\.(?:HOME|USERPROFILE)\b|\[\s*['\"](?:HOME|USERPROFILE)['\"]\s*\])",
    re.IGNORECASE,
)
_CODE_EXPAND = re.compile(r"(?:os\.path\.)?expanduser\(\s*['\"](~[^'\"]*)['\"]\s*\)")
_ARG = r"(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|~)"
_CODE_JOIN = re.compile(
    r"(?:(?:os\.)?path\.join|path\.resolve|\bjoin|require\(\s*['\"]path['\"]\s*\)\.(?:join|resolve))"
    r"\(\s*(" + _ARG + r"(?:\s*,\s*" + _ARG + r")*)\s*\)"
)
_CODE_PLUS = re.compile(r"(" + _ARG + r")\s*\+\s*(" + _ARG + r")")
#: `Path.home() / 'x'`, read as `~ / 'x'`: brackets are taken only where they close
#: round the `~` itself (`(~) / 'x'`), never a call's own (`open(~ / 'x')`)
_CODE_SLASH = re.compile(r"(?:\(\s*~\s*\)|~)((?:\s*/\s*(?:'[^']*'|\"[^\"]*\"))+)")
_CODE_CHDIR = re.compile(r"\b(?:os|process)\.chdir\(\s*(" + _ARG + r")\s*\)")


def _code_text(piece: str) -> str:
    return piece if piece == "~" else piece[1:-1]


def code_paths(line: str) -> str:
    """``line`` with the paths code builds from separate texts written as the one path
    they make, unquoted: the home folder by ``expanduser``, ``os.homedir()``,
    ``Path.home()`` or the home's variable, joined by ``os.path.join``, ``path.join``,
    ``+`` and pathlib's ``/``; and ``os.chdir`` / ``process.chdir`` as a ``cd``."""
    out = _CODE_EXPAND.sub(lambda m: m.group(1), _CODE_HOMES.sub("~", line))
    for _ in range(MAX_NESTED + 1):
        before = out
        out = _CODE_JOIN.sub(
            lambda m: "/".join(_code_text(p.strip()) for p in re.findall(_ARG, m.group(1))), out
        )
        out = _CODE_PLUS.sub(lambda m: _code_text(m.group(1)) + _code_text(m.group(2)), out)
        out = _CODE_SLASH.sub(
            lambda m: "~/" + "/".join(_code_text(p) for p in re.findall(_ARG, m.group(1))), out
        )
        if out == before:
            break
    return _CODE_CHDIR.sub(lambda m: ";cd " + _code_text(m.group(1)) + ";", out)


#: a drive, a junction or a link a line makes of a folder, and a folder a container is
#: given: the name it is then reached by, and the folder it stands for
_PSDRIVE = re.compile(r"\bnew-psdrive\b([^;|&\n]*)", re.IGNORECASE)
_SUBST = re.compile(r"\bsubst(?:\.exe)?\s+([a-z]:)\s+(" + _TOKEN + ")", re.IGNORECASE)
_MKLINK = re.compile(
    r"\bmklink(?:\.exe)?((?:\s+/[dhj])*)\s+(" + _TOKEN + r")\s+(" + _TOKEN + ")", re.IGNORECASE
)
_LN = re.compile(r"\bln((?:\s+-[\w-]+)*)\s+(" + _TOKEN + r")\s+(" + _TOKEN + ")")
_NEW_ITEM = re.compile(r"\b(?:new-item|ni)\b([^;|&\n]*)", re.IGNORECASE)
_CONTAINERS = re.compile(r"\b(?:docker|podman|nerdctl)(?:\.exe)?\b", re.IGNORECASE)
_VOLUME = re.compile(r"(?:^|\s)(?:-v|--volume)(?:\s+|=)(" + _TOKEN + ")")
_MOUNT = re.compile(r"(?:^|\s)--mount(?:\s+|=)(" + _TOKEN + ")")
#: the folder of a bind mount's ``SRC:DST``: a drive's colon, and PowerShell's ``$env:``,
#: are part of it
_BIND = re.compile(r"^((?:[a-z]:[\\/]|\$\{?env:)?[^:]*):([^:]+)(?::[\w,]*)?$", re.IGNORECASE)
#: a program a mount's folder is named to on a reading of its own: one that only lists
MOUNTED = "mount-source"


def _named_args(text: str, names: Dict[str, str], order: Sequence[str]) -> Dict[str, str]:
    """A command's parameters: ``-Name value`` by any prefix that is one name's only, and
    the rest by place in ``order``."""
    out: Dict[str, str] = {}
    taking = ""
    placed = 0
    for token in _TOKENS.findall(text):
        if token.startswith("-") and len(token) > 1:
            low = token[1:].lower().split(":", 1)[0]
            hits = [full for prefix, full in names.items() if prefix.startswith(low)]
            taking = hits[0] if len(set(hits)) == 1 else "?"
            continue
        if not taking:
            while placed < len(order) and order[placed] in out:
                placed += 1
            taking = order[placed] if placed < len(order) else "?"
        out.setdefault(taking, _unquoted(token))
        taking = ""
    return out


def aliases(line: str) -> List[Tuple[str, str]]:
    """Each name a line gives a folder or file it names, and that folder or file:
    ``New-PSDrive``, ``subst``, ``mklink``, ``ln``, ``New-Item`` of a link or a junction,
    and a container's bind mount (``-v SRC:DST``, ``--volume``, ``--mount src=,dst=``)."""
    found: List[Tuple[str, str]] = []
    for m in _PSDRIVE.finditer(line):
        args = _named_args(
            m.group(1),
            {"name": "name", "psprovider": "psprovider", "root": "root"},
            ("name", "psprovider", "root"),
        )
        if args.get("name") and args.get("root"):
            found.append((args["name"].rstrip(":") + ":", args["root"]))
    found += [(m.group(1), _unquoted(m.group(2))) for m in _SUBST.finditer(line)]
    found += [(_unquoted(m.group(2)), _unquoted(m.group(3))) for m in _MKLINK.finditer(line)]
    found += [(_unquoted(m.group(3)), _unquoted(m.group(2))) for m in _LN.finditer(line)]
    for m in _NEW_ITEM.finditer(line):
        args = _named_args(
            m.group(1),
            {
                "path": "path",
                "name": "path",
                "itemtype": "type",
                "type": "type",
                "target": "target",
                "value": "target",
            },
            ("path",),
        )
        if args.get("type", "").lower() in ("symboliclink", "junction", "hardlink"):
            if args.get("path") and args.get("target"):
                found.append((args["path"], args["target"]))
    found += mounts(line)
    return [(name, target) for name, target in found if name.strip(". ") and target]


def mounts(line: str) -> List[Tuple[str, str]]:
    """Each folder a container is given on a line that starts one (``docker``,
    ``podman``, ``nerdctl``): the path inside the container, and the folder or file it
    is (``-v SRC:DST``, ``--volume``, ``--mount type=bind,src=,dst=``)."""
    found: List[Tuple[str, str]] = []
    if not _CONTAINERS.search(line):
        return found
    for m in _VOLUME.finditer(line):
        bind = _BIND.match(_unquoted(m.group(1)))
        if bind:
            found.append((bind.group(2), bind.group(1)))
    for m in _MOUNT.finditer(line):
        fields = dict(
            item.split("=", 1) for item in _unquoted(m.group(1)).split(",") if "=" in item
        )
        source = fields.get("src") or fields.get("source")
        target = fields.get("dst") or fields.get("destination") or fields.get("target")
        if source and target:
            found.append((target, source))
    return found


def _aliased(line: str) -> str:
    """``line`` with each name :func:`aliases` finds written as what it stands for where
    it begins a word, and each folder a container is given named again to a program of
    its own (:data:`MOUNTED`), as a folder named whole."""
    out = line
    for name, target in aliases(line):
        if re.fullmatch(r"[a-z]:", name, re.IGNORECASE):
            at = r"(?<![\w$:])" + re.escape(name) + r"(?=[\\/\s'\"]|$)"
        else:
            at = r"(?<![\w.$~\\/:-])" + re.escape(name.rstrip("\\/")) + r"(?=[\\/\s'\"]|$)"
        out = re.sub(at, lambda _, t=target: t.rstrip("\\/"), out, flags=re.IGNORECASE)  # type: ignore[misc]
    out += "".join(f"\n{MOUNTED} '{source}'" for _name, source in mounts(line))
    return out


#: a command's output given as words: bash's `$(...)` and backticks, PowerShell's `(...)`
_OUTPUT_GIVEN = re.compile(r"\$\(([^()`]*)\)|`([^`\n]*)`|(?<![\w$@])\(([^()`]*)\)")


def _here_written(line: str) -> str:
    """A listing or a search whose output a line hands on, with the folder it lists
    written in where it names none (``cat $(ls)`` as ``cat $(ls .)``, PowerShell's ``gc
    (gci)`` as ``gc (gci .)``): ``.`` is the folder the line stands in, and the program
    given the names acts on that folder's items."""

    def written(m: "re.Match[str]") -> str:
        inner = next(g for g in m.groups() if g is not None)
        pipelines, _ = _lex(inner)
        command = pipelines[0][0] if len(pipelines) == 1 and pipelines[0] else []
        if not command or not _searches_here(command, True):
            return m.group(0)
        open_, close = (
            ("`", "`") if m.group(2) is not None else (m.group(0)[: -len(inner) - 1], ")")
        )
        if _program(command) == "find":
            return open_ + command[0] + " ." + inner.strip()[len(command[0]) :] + close
        return open_ + inner + " ." + close

    return _OUTPUT_GIVEN.sub(written, line)


def line_readings(line: str) -> List[str]:
    """The other reading of a shell line, when it differs: the home folder's other
    spellings read (:func:`spelled_homes`), the folder the line stands in (``$PWD``,
    ``$(pwd)``, ``(Get-Location)``, cmd's ``%CD%``) read as ``.`` and the one before
    (``$OLDPWD``, ``~-``) as ``~-`` (:data:`_PREVIOUS`), a drive's
    relative path (``C:..\\x``) read as the relative path, PowerShell's ``X +
    'text'`` and ``printf -v`` read as the path and the assignment they make, the paths
    code builds (:func:`code_paths`), and the names a line gives folders
    (:func:`aliases`). It only adds: the line as written is read too."""
    out = _PROVIDER_ITEM.sub(lambda m: "(Get-Content " + m.group(1) + ")", spelled_homes(line))
    out = _HERE.sub(lambda m: "~-" if _PREVIOUS.match(m.group()) else ".", out)
    out = _DRIVE_RELATIVE.sub("", out)
    out = _here_written(out)
    out = _PLUS.sub(lambda m: m.group(1) + m.group(3), out)
    out = _PRINTF_V.sub(_printf_value, out)
    out = code_paths(out)
    out = _aliased(out)
    return [out] if out != line else []


#: what a PowerShell line that lists folders may do with the items and act on none of
#: them: list, move into a folder, select, sort, count, show and make a name into text.
#: The names a listing gives such a line are names, never an item it reads, takes,
#: replaces or destroys. Removing, emptying, overwriting or expanding an item is acting
#: on it (decided 2026-12-07): those lines are judged by the items listed.
_ACTS_ON_NO_ITEM = frozenset(
    {
        "gci", "get-childitem", "gi", "get-item", "dir", "ls", "resolve-path", "rvpa",
        "convert-path", "cvpa", "cd", "sl", "set-location", "pushd", "push-location",
        "chdir", "foreach-object", "%", "foreach", "in", "=",
        "select-object", "select", "where-object", "where", "?", "sort-object", "sort",
        "measure-object", "measure", "format-table", "ft", "format-list", "fl",
        "out-string", "out-host", "write-output", "write-host", "echo",
    }
)  # fmt: skip
#: what gets the folder itself, never what it holds (`gi ~ | gci -Force`): given a home
#: folder on a line that acts on none of its items, it passes as a listing does
_GETS_THE_FOLDER = frozenset({"gi", "get-item"})
#: of those, the commands whose bare words are property names
_TAKES_PROPERTIES = frozenset(
    {
        "select-object", "select", "where-object", "where", "?", "sort-object", "sort",
        "measure-object", "measure", "format-table", "ft", "format-list", "fl",
    }
)  # fmt: skip
_NAME_TEXT = re.compile(
    r"(\.(?:name|fullname|basename|extension|directoryname|length))(?:\.\w+\s*\([^()]*\))+",
    re.IGNORECASE,
)
_METHOD_CALL = re.compile(r"\.(\w+)\s*\(")
_SEGMENTS = re.compile(r"[;|(){}\n]+")


@functools.lru_cache(maxsize=_CACHE_SIZE)
def acts_on_nothing(line: str) -> bool:
    """Whether a PowerShell line hands what it lists only to commands that act on none
    of it: each command and each bare word given to one is in a closed list
    (:data:`_ACTS_ON_NO_ITEM`), it calls no method but on a name made into text
    (``$_.Name.Replace(...)``), and nothing runs code another way (``$(``, a backtick,
    ``&``, ``::``). Worked out once per line within a judgment: each word of it asks."""
    if re.search(r"\$\(|`|&|::|@\{|\binvoke-|\biex\b", line, re.IGNORECASE):
        return False
    # what a name is made into is text, never a file's contents (`$_.Name.Replace(...)`)
    line = _NAME_TEXT.sub(r"\1", line)
    if _METHOD_CALL.search(line):
        return False
    for segment in _SEGMENTS.split(line):
        words = re.findall(r"'[^']*'|\"[^\"]*\"|[^\s'\"]+", segment)
        skip = False
        for n, word in enumerate(words):
            if skip:
                skip = False
                continue
            if word.startswith("-") and len(word) > 1:
                if "-membername".startswith(word.lower()):
                    return False  # `ForEach-Object -MemberName Delete` calls a method
                skip = n + 1 < len(words) and not words[n + 1].startswith("-")
                continue
            if word[0] in "$'\"~./\\,0123456789" or ":" in word[:3]:
                continue
            if n and words[0].lower() in _TAKES_PROPERTIES:
                continue  # `Select-Object Name`: a property, never an item acted on
            if (
                n == 1
                and words[0].lower() in ("%", "foreach-object")
                and (word.lower() in _NAME_PROPERTIES)
            ):
                continue  # `% FullName` gives the name; `% Delete` would call a method
            if word.lower() not in _ACTS_ON_NO_ITEM:
                return False
    return True


#: what an existence or metadata check is given: one plain path, a variable at its start
_CHECKED = r"(?:'[^'`$()]*'|\"[^\"`()]*\"|[^\s'\"`()|;&{}@]+)"
_CHECK = r"(?:test-path|get-item|gi)\s+" + _CHECKED + r"(?:\s+-pathtype\s+(?:leaf|container|any))?"
#: plain words a reading may add after what a command spells (its store's name)
_PLAIN_WORDS = r"(?:\s+" + _CHECKED + r")*"
#: what may take a check's answer and give no more than it: nothing (`Out-Null`), or one
#: property of the item that holds its name, place, size or times
_DISCARDS = (
    r"\|\s*(?:out-null|(?:%|foreach-object|select-object|select)\s+(?:-(?:membername|property)\s+)?"
    r"(?:name|fullname|basename|extension|length|exists|lastwritetime))"
)
#: whole PowerShell lines that only check a file is there or read one of its metadata:
#: `$x = CHECK`, `(CHECK)`, `CHECK | Out-Null`, `CHECK | % Name`, `if (CHECK) { 'text' }`,
#: `[IO.File]::Exists(PATH)` (also `Directory`), and a property of `(Get-Item PATH)`
#: compared with a number. Each is read as the plain check (group `check`), so nothing
#: in brackets is taken to run a command and no word after a pipe is taken as a file the
#: line opens. The plain words a reading adds inside the check's brackets or before its
#: pipe are left out: in a line PowerShell runs, nothing can stand there
_CHECK_LINES = [
    re.compile(r"\$\w+\s*=\s*(?P<check>" + _CHECK + r")", re.IGNORECASE),
    re.compile(r"\(\s*(?P<check>" + _CHECK + r")\s*\)", re.IGNORECASE),
    re.compile(
        r"(?P<check>" + _CHECK + r")" + _PLAIN_WORDS + r"\s*" + _DISCARDS,
        re.IGNORECASE,
    ),
    re.compile(
        r"if\s*\(\s*\(?\s*(?P<check>" + _CHECK + r")\s*\)?(?:\.(?:length|exists|count))?"
        r"(?:\s+-(?:gt|ge|lt|le|eq|ne)\s+\d+)?" + _PLAIN_WORDS + r"\s*\)"
        r"\s*\{\s*(?:(?:write-output|write-host|echo)\s+)?"
        r"(?:'[^'{}`$()]*'|\"[^\"{}`$()]*\")?\s*\}",
        re.IGNORECASE,
    ),
    re.compile(
        r"\[(?:system\.)?io\.(?:file|directory)\]::exists\(\s*(?P<path>" + _CHECKED + r")\s*\)",
        re.IGNORECASE,
    ),
]


_PRINTS_EACH = re.compile(
    r"((?:ls|find|stat)\s[^|;&`$(){}<>]*)\|\s*while\s+read\s+(?:-r\s+)?(\w+)\s*;\s*do\s+"
    r"(?:echo|printf\s+'%s\\n')\s+(\"?)\$(?:(\w+)|\{(\w+)\})\3\s*;\s*done",
)


def _written_again(word: str, check: str) -> bool:
    """Whether ``word``, after a check, is only a path the check names written again, as
    a reading adds it: the same path, or its end from a separator (``\\.aws\\credentials``
    after ``"$HOME\\.aws\\credentials"``). Never a word PowerShell would run as a command."""
    parts = parts_of(word.strip("'\""))
    if not parts:
        return False
    for given in check.split()[1:]:
        whole = parts_of(given.strip("'\""))
        if parts == whole:
            return True
        tail = parts[1:] if word[:1] in ("\\", "/") and parts[0] == "" else []
        if tail and whole[-len(tail) :] == tail:
            return True
    return False


def checks_only(line: str) -> str:
    """``line`` as the plain check it is where the whole line is one of :data:`_CHECK_LINES`
    (``Test-Path PATH``, ``Get-Item PATH``), otherwise ``line`` unchanged. After the line
    may stand only the check's own path, as a reading writes it again
    (:func:`_written_again`); any other word leaves the line unchanged."""
    text = line.strip()
    # bash: a listing piped to a loop that only prints each name it reads gives what the
    # listing gives (`ls ~/.ssh | while read f; do echo "$f"; done`)
    looped = _PRINTS_EACH.fullmatch(text)
    if looped and looped.group(2) == (looped.group(4) or looped.group(5)):
        return looped.group(1)
    for pattern in _CHECK_LINES:
        found = pattern.match(text)
        rest = text[found.end() :] if found else ""
        if found is None or not re.fullmatch(_PLAIN_WORDS + r"\s*", rest):
            continue
        groups = found.groupdict()
        check = groups.get("check") or "Test-Path " + groups["path"]
        # a word after the line is only the check's own path a reading wrote again: any
        # other word is a command PowerShell runs (`if (Test-Path X) { 'yes' } gc X`)
        if not all(_written_again(word, check) for word in rest.split()):
            continue
        return check  # the words after it are its own path again: nothing to add
    return line


#: a names-only cmdlet in brackets and one property of what it gives, its name or its
#: metadata (`(Get-Item STORE).Length`), read as the cmdlet alone: nothing in it runs
#: code or opens the file (a method, `.OpenText()`, is no property and is not taken)
_METADATA_OF = re.compile(
    r"\(\s*((?:get-item|gi|get-childitem|gci|get-itemproperty|gp|get-acl)\s+[^()$`;|&@{}]+)\)"
    r"\.(?:name|fullname|basename|extension|directoryname|length|count|exists|mode"
    r"|attributes|isreadonly|linktype|lastwritetime|lastwritetimeutc|creationtime"
    r"|creationtimeutc|lastaccesstime|lastaccesstimeutc)(?![\w(.])",
    re.IGNORECASE,
)
#: the properties of a listed item that are its name, made into text by `% FullName`
_NAME_PROPERTIES = frozenset(
    {"name", "fullname", "basename", "extension", "directoryname", "length"}
)


# ==== A shell line's words ============================================================
#: programs that move into a folder: what they name is where the line's other words lie
CD_WORDS = frozenset({"cd", "pushd", "chdir", "set-location", "sl", "push-location"})
#: a shell's positional or special parameter alone (`$2`, `${1}`, `$@`, `$#`): never taken
#: for a file's name worked out when the line runs. Its value, where the line gives one,
#: is written on the line (`f id_rsa`, `set -- id_rsa`, `sh -c '...' x id_rsa`) and is
#: read there; in a program's own text (awk's `{print $2}`) it is that program's
_POSITIONAL = re.compile(r"\$(?:\{[0-9@*#?$!-]\}|[0-9@*#?$!-])")
#: the loops whose header names its own variable before `in` (`foreach ($f in $list)`,
#: `for f in $list`, bash's `select f in $list`): the variable is given each item, it
#: names no file of its own
_LOOP_WORDS = frozenset({"for", "foreach", "select"})
#: a loop's variable: bash's name (`f`), PowerShell's (`$f`)
_LOOP_VARIABLE = re.compile(r"\$?[a-z_][a-z0-9_]*", re.IGNORECASE)
#: PowerShell's variable, of a loop read in another's braces as one command
_PS_LOOP_VARIABLE = re.compile(r"\$[a-z_][a-z0-9_]*", re.IGNORECASE)


def _loop_own(command: Sequence[str], position: int) -> bool:
    """Whether a word is a loop header's own, in a command a loop starts: the variable
    after ``for``, ``foreach`` or ``select`` and the ``in`` after it (``for f in a b``,
    ``foreach ($f in $list)``), and a PowerShell loop's in another's braces, which is read
    as the same command (``foreach ($g in $x)``). Neither is a path: the variable is
    given each item, and the items after ``in`` are read as the line's words are. Only
    a variable's name at the header's place: any other word between a loop's word and an
    ``in`` is read as a path (``for f in for ~/.npmrc in``)."""
    if not command or command[0].lower() not in _LOOP_WORDS:
        return False

    def at(n: int) -> str:
        return command[n].lower() if 0 <= n < len(command) else ""

    def variable(n: int) -> bool:
        if at(n - 1) not in _LOOP_WORDS or at(n + 1) != "in":
            return False
        if n == 1:
            return _LOOP_VARIABLE.fullmatch(command[n]) is not None
        return at(n - 1) == "foreach" and _PS_LOOP_VARIABLE.fullmatch(command[n]) is not None

    return variable(position) or (at(position) == "in" and variable(position - 1))


#: programs that list, make or enter a folder and show nothing of its files: a store's
#: folder named to one of these, with nothing piped from it, is not refused
FOLDER_PASS = CD_WORDS | frozenset(
    {
        "ls",
        "dir",
        "mkdir",
        "md",
        "test",
        "[",
        "[[",
        "stat",
        "chmod",
        "chown",
        "get-childitem",
        "gci",
        "find",
        "tree",
        "du",
        "test-path",
        "get-item",
        "gi",
        "get-itemproperty",
        "gp",
        "get-acl",
    }
)
#: of those, the programs that list names or check that a file is there or what its
#: metadata is (section 2: existence and metadata checks pass): a store's file named to
#: one, with nothing piped from it but :data:`FILTERS`, is not refused either
NAMES_ONLY = frozenset(
    {
        "ls", "dir", "get-childitem", "gci", "find", "tree", "du", "stat", "test", "[", "[[",
        "test-path", "get-item", "gi", "get-itemproperty", "gp", "get-acl",
    }
)  # fmt: skip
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
        "out-null",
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


def _rg_files(command: Sequence[str]) -> bool:
    """``rg --files``: the names of the files ripgrep would search, never what is in them."""
    return _program(command) == "rg" and "--files" in command


def _lists(pipeline: Sequence[Sequence[str]], index: int) -> bool:
    """Whether a command only lists the folder it is given: one of :data:`FOLDER_PASS`
    (``find`` with nothing that acts on what it finds), piped to nothing but
    :data:`FILTERS`."""
    command = pipeline[index]
    program = _program(command)  # `/usr/bin/test` is `test`
    if program not in FOLDER_PASS and not _rg_files(command):
        return False
    if program == "find" and any(word.lower() in _FIND_ACTS for word in command):
        return False
    return all(
        later and (later[0].lower() in FILTERS or _picks_a_name(later))
        for later in pipeline[index + 1 :]
    )


#: a property of what a listing gives that holds only its name, place, size or times
_NAME_PROPERTY = re.compile(
    r"(?:name|fullname|basename|extension|directoryname|length|exists|mode|attributes"
    r"|(?:creation|lastwrite|lastaccess)time(?:utc)?|pschildname|pspath)",
    re.IGNORECASE,
)


def _picks_a_name(command: Sequence[str]) -> bool:
    """``% Name`` (``ForEach-Object -MemberName Name``): one property of each item, of
    :data:`_NAME_PROPERTY`, never what is in a file."""
    if command and command[0] == "xargs":
        # `xargs echo`, `xargs ls -l`: each name printed or listed, never opened
        words = list(command)
        run = _unwrapped_any(words)
        return (
            run is not words
            and (run[0] in PRINTS or run[0] in ("ls", "stat", "basename", "dirname"))
            and not any(word.startswith(("$", "`")) or "{" in word for word in run)
        )
    if not command or command[0].lower() not in ("%", "foreach-object", "foreach"):
        return False
    rest = [word for word in command[1:] if word.lower() not in ("-membername", "-mem")]
    return len(rest) == 1 and bool(_NAME_PROPERTY.fullmatch(rest[0]))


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
#: a variable a line reads: `$x`, `${x}`, an array's items (`${x[@]}`, `${x[*]}`,
#: `${x[0]}`: each is one of the values the line gave it), `$env:x` and `%x%`
_VARIABLE = re.compile(r"\$\{(?:env:)?(\w+)(?:\[[^\]\s}]*\])?\}|\$(?:env:)?(\w+)|%(\w+)%")
#: the separators alone between two parts of a path
_SEPARATORS = re.compile(r"[\\/]+")
#: an array's item written by its number (`${f[1]}`)
_INDEX = re.compile(r"\[(\d+)\]\}\Z")
#: an array's every item (`${a[@]}`, `${a[*]}`)
_ALL_ITEMS = re.compile(r"\$\{(\w+)\[[@*]\]\}")


def _with_items(command: List[str], assigned: Dict[str, List[str]]) -> List[str]:
    """``command`` with each word that is an array's every item (``${a[@]}``) written as
    those items, where the line gave the array its items."""
    out: List[str] = []
    for word in command:
        whole = _ALL_ITEMS.fullmatch(word)
        items = _values_of(whole.group(1).lower(), assigned) if whole else None
        out += items if items else [word]
    return out


def _from_heads(words: Sequence[str]) -> List[str]:
    """Each word, and the word from each place inside it where the home folder's variable
    or one that moves a store stands: a name glued in front of it
    (``[IO.File]::ReadAllText$env:APPDATA\\gcloud\\credentials.db``, a method's name before
    its bracket) is no part of the path."""
    out: List[str] = []
    for word in words:
        method = _METHOD_GLUED.match(word)
        out.append(word)
        found_all = list(_VARIABLE.finditer(word))
        for n, found in enumerate(found_all):
            name = (found.group(1) or found.group(2) or found.group(3)).lower()
            if not found.start() or not (name in _HOME_NAMES or name in _MOVED):
                continue
            # a home folder followed at once by another (`$HOME/$HOME/...`) begins no store:
            # none is under a home folder's home folder, and the word from the next one is
            # read too (a word of 681 `$HOME/` parts is read from its last, not from each)
            after = found_all[n + 1] if n + 1 < len(found_all) else None
            if (
                name in _HOME_NAMES
                and after is not None
                and _SEPARATORS.fullmatch(word[found.end() : after.start()])
                and (after.group(1) or after.group(2) or after.group(3)).lower() in _HOME_NAMES
            ):
                continue
            out.append(word[found.start() :])
        # and where no variable marks the path's start (`[IO.File]::ReadAllTexthome\.npmrc`),
        # from each letter of the name it is glued to
        if method and len(method.group(1)) <= MAX_METHOD:
            out += [word[at:] for at in range(method.start(1) + 1, method.end(1) + 1)]
    return out


#: a static method's name with a path glued to it, and the longest such name read
_METHOD_GLUED = re.compile(r"^\[[\w.]+\]::(\w+)(?=[\\/.~:])")
MAX_METHOD = 64
#: a static method's name with a variable glued to it (`[IO.File]::OpenText$HOME\...`)
_METHOD_BEFORE_VARIABLE = re.compile(r"^\[[\w.]+\]::\w+(?=[$%])")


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
#: a word that may be a line of its own, read :data:`MAX_TEXT_DEPTH` deep
_NESTED = re.compile(r"[\s'\"(;|]")
#: how deep a value that names variables is read (:func:`_spellings`), and how often paths
#: joined by code are (:func:`code_paths`)
MAX_NESTED = 3
#: programs whose quoted word is a prompt an agent reads, never a line it runs: the
#: commands the agent then runs come to the gate themselves
_TAKES_A_PROMPT = frozenset({"codex", "claude", "gemini", "aider", "llm"})
_AWKS = frozenset({"awk", "gawk", "mawk", "nawk"})
#: long options whose value is a message, for any program that does not act on folders: only
#: `-m` and `-p` are other options too, and are read with their program (:func:`_is_prose`)
_MESSAGES = frozenset({"--message", "--title", "--body", "--prompt"})
_COMMITS = frozenset({"git", "hg", "svn", "jj", "alembic"})
#: the same with one command of theirs (`docker commit -m`, `npm version -m`)
_COMMITS_WITH = {"docker": "commit", "npm": "version"}
#: each option whose value is no folder a program acts on, by the programs it is one of: a
#: file's place it prints, a file or folder of settings it reads. The same letters given to
#: any other program say nothing of the word after them (`cp -r -f ~ x`)
_NO_FOLDER: Dict[str, FrozenSet[str]] = {
    "-f": frozenset({"readlink", "kubectl", "docker", "docker-compose"}),
}
#: the same for a separator (`cut -d /`, `awk -F /`). Its program may stand anywhere before
#: it: the words of a bare `$( )` are read as the outer command's (`cp $(cut -d / -f1 f) x`)
_SEPARATOR_OF: Dict[str, FrozenSet[str]] = {
    "-F": _AWKS,
    "--field-separator": _AWKS | {"sort"},
    "-d": frozenset({"cut", "paste", "tr"}),
    "--delimiter": frozenset({"cut"}),
    "-t": frozenset({"sort", "join"}),
    "-s": frozenset({"column", "nl"}),
    "--separator": frozenset({"column"}),
}
#: what a bare `$( )` is given to that only sets a name or prints: the program before the
#: option is then the one asked (`export H=$(readlink -f ~)`)
_SETS_OR_PRINTS = PRINTS | {"export", "local", "declare", "readonly", "typeset"}
#: PowerShell's operators and option whose value is a separator
_SPLITS = frozenset({"-join", "-split", "-delimiter"})


def _given_no_folder(command: Sequence[str], position: int) -> bool:
    """Whether the option before ``position`` is one of its program's whose value is no
    folder the program acts on (:data:`_NO_FOLDER`, :data:`_SEPARATOR_OF`): a pair of program
    and option, never an option alone. A program behind a wrapper (``sudo git``) is read."""
    option = command[position - 1]
    programs = _SEPARATOR_OF.get(option)
    if programs is not None:
        return not programs.isdisjoint(map(_program_of, command[: position - 1]))
    programs = _NO_FOLDER.get(option)
    if programs is None:
        return False
    program = _program(_unwrapped_any(list(command)))
    if program in _SETS_OR_PRINTS and position > 1:
        program = _program_of(command[position - 2])
    return program in programs


def _is_prose(command: Sequence[str], position: int) -> bool:
    """Whether the quoted word at ``position`` is text a person or an agent reads: a
    prompt given to an agent's own program, or the value of a message option. Every item
    of a home folder spelled in it is no folder given to a program; a store spelled in it
    is still named. The program is read behind a wrapper (``sudo git commit -m``), and is
    asked: ``cp -p`` and ``rsync -m`` take no message."""
    words = _unwrapped_any(list(command))
    program = _program(words)
    if program in _TAKES_A_PROMPT:
        return True
    option = command[position - 1] if position else ""
    if option in _MESSAGES:
        acts = _ACTION_OF.get(program) in ("copy", "move", "remove", "archive", "send")
        return not (acts or program in _COPIERS or program in _NO_SWITCH)
    if option == "-m":
        # its command stands anywhere among the words (`docker container commit`, `npm --prefix
        # x version`): an option's value of that name is taken for it (`docker run --name
        # commit -m X`), and docker's and npm's `-m` takes no folder in any command
        return program in _COMMITS or (program in _COMMITS_WITH and _COMMITS_WITH[program] in words)
    return option == "-p" and program == "read"


#: PowerShell's place for an item in a format (``'{0}\.ssh\{1}' -f``)
_FORMAT_ITEM = re.compile(r"\{\d{1,3}\}")
_BOUND_OPTION = re.compile(r"^-[\w-]+:")

Command = List[str]
#: how a line joins its commands, in order (:func:`_lex`): ("cmd", how) where a command
#: begins after the one before (``;`` for a line's end too, ``&&``, ``||``, ``&``, ``|``,
#: and "open" for a move right after a bracket), ("open", bracket, words) and ("close",
#: bracket, words) with the words the command had by then, ("kw", keyword, 0) for a
#: keyword that begins a command (``while``), ("set", name, 0) for a value a variable is
#: given
Shape = List[Tuple[str, str, int]]


class _Assigned(Dict[str, List[str]]):
    """The variables a line sets, each with its first :data:`MAX_SPELLINGS` values. ``more``
    holds the values after those, each judged as a word of the line too; ``read`` the words
    read on, once the line is whole (:func:`_every_spelling`)."""

    def __init__(self) -> None:
        super().__init__()
        self.more: Dict[str, List[str]] = {}
        self.read: Dict[str, List[str]] = {}

    def add_more(self, name: str, value: str) -> None:
        self.more.setdefault(name, []).append(value)


def _values_of(name: str, assigned: Dict[str, List[str]]) -> List[str]:
    """Every value the line gives ``name``."""
    more = assigned.more.get(name, []) if isinstance(assigned, _Assigned) else []
    return assigned.get(name, []) + more


def _lex(
    line: str, shape: Optional[Shape] = None
) -> Tuple[List[List[Command]], Dict[str, List[str]]]:
    """A line as its pipelines, each a list of commands, each a list of words with their
    quotes read (the first word the program), and the variables it sets with each value.
    Words end at a blank and at ``( ) { } < > , =``; a backslash outside quotes is kept
    for :func:`_spellings` to read both ways. ``shape``, where given, is filled with how
    the line joins its commands (:data:`Shape`)."""
    pipelines: List[List[Command]] = [[[]]]
    assigned = _Assigned()
    joins: Shape = [] if shape is None else shape
    # "array": the variable whose items `name=( ... )` is giving, till its `)`
    # `bash_name`: the pending assignment is bash's `name=`, the only one an array follows
    state: Dict[str, Any] = {"pending": "", "opened": False, "array": "", "bash_name": False}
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
        if state["array"]:
            # each item of an array is one of its values (`f=(/tmp ~)`; `${f[@]}`)
            items = assigned.setdefault(state["array"], [])
            if word not in items and len(items) < MAX_SPELLINGS:
                items.append(word)
                joins.append(("set", state["array"], 0))
                return
            if word in items:
                return
            # past the first: judged as a word of the line, and kept for :func:`_read_on`
            assigned.add_more(state["array"], word)
        if state["pending"]:
            name_given = state["pending"]
            values = assigned.setdefault(name_given, [])
            state["pending"] = ""
            if line[i:].lstrip(" \t").startswith("+"):
                # the first piece of a sum (`$p = ($HOME + '\x')`) is not the value: what
                # it adds up to is worked out by PowerShell's reading and judged there
                return
            if word in values:
                return
            if len(values) < MAX_SPELLINGS:
                values.append(word)
                joins.append(("set", name_given, 0))
                return  # a value is no word of a command: it is judged where it is read
            # past the first: judged as a word of the line, and kept for :func:`_read_on`
            assigned.add_more(name_given, word)
        if glued_equals:
            name = _ASSIGNED_NAME.match(word)
            if name:
                state["pending"] = name.group(1).lower()
                state["bash_name"] = not word.startswith("$")
                return
        low = word.lower()
        if state["opened"] and low in CD_WORDS and command:
            pipelines.append([[]])
            joins.append(("cmd", "open", 0))
            command = pipelines[-1][-1]
        state["opened"] = False
        if not command and low in _KEYWORDS:
            joins.append(("kw", low, 0))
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
            joins.append(("cmd", ";", 0))
        elif ch == "&":
            finish()
            pipelines.append([[]])
            if line[i + 1 : i + 2] == "&":
                joins.append(("cmd", "&&", 0))
                i += 1
            else:
                joins.append(("cmd", "&", 0))
        elif ch == "|":
            finish()
            if line[i + 1 : i + 2] == "|":
                pipelines.append([[]])
                joins.append(("cmd", "||", 0))
                i += 1
            else:
                pipelines[-1].append([])
                joins.append(("cmd", "|", 0))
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
                    state["bash_name"] = False
                    command.pop()
            if glued and rest == "(" and len(buf) > 1 and buf[-1] == "+":
                # bash's `name+=(a b)`: the items go on the end of the array `name`
                # holds (`f=(.ssh); f+=(.aws)`: `${f[1]}` is `.aws`)
                buf.pop()
            finish(glued)
        elif (
            ch == "("
            and state["pending"]
            and state["bash_name"]
            and line[i - 1 : i] == "="
            and not buf
            and not state["array"]
        ):
            # bash's array, `name=(a b c)`, the bracket right after the `=`: every item is
            # a value of `name`. PowerShell's `$p = (...)` is one value in brackets
            state["array"], state["pending"] = state["pending"], ""
        elif ch == ")" and state["array"]:
            finish()
            state["array"] = ""
        elif ch in "(){}<>,":
            if ch == "(" and buf == ["$"] and not quoted[0] and state["array"]:
                # an array's item that is a command's output (`f=($(echo ~)/.ssh)`): the
                # array holds a value worked out when the line runs, the command in the
                # brackets is a command of the line, and the array is followed no further
                # (its brackets would close at the command's)
                finish()
                state["array"] = ""
            elif ch == "(" and buf == ["$"] and not quoted[0] and not state["pending"]:
                # `$(ls)`: the `$` opens a command's output, no word of its own (else it
                # is read as the program, and `ls` as a word it is given). After `name=`
                # the `$` stays: it is the name's value, the output, and the command in
                # the brackets keeps its program (`key=$(cat id_rsa)` runs `cat`)
                del buf[:]
            finish()
            if ch in "({":
                state["opened"] = True
                joins.append(("open", ch, len(pipelines[-1][-1])))
            elif ch in ")}":
                joins.append(("close", ch, len(pipelines[-1][-1])))
            elif ch in "<>" and pipelines[-1][-1][-1:] != [ch]:
                pipelines[-1][-1].append(ch)  # kept as a word: a file follows it
        else:
            buf.append(ch)
        i += 1
    finish()
    return pipelines, assigned


def _unescaped(word: str) -> str:
    """``word`` with each backslash read as bash's escape."""
    unescaped = re.sub(r"\\(.)", r"\1", word)
    # bash expands no `~` whose name holds an escaped letter (`~\proj` is the file
    # `~proj` here, never user proj's home folder)
    if word.startswith("~\\") and unescaped[1:2] not in ("", "/", "\\", "+"):
        return "./" + unescaped
    return unescaped


def _as_one_shell(spellings: Sequence[str], shell: str) -> List[str]:
    """Those of ``spellings`` (:func:`_spellings`) one shell reads: a backslash parts
    folders in PowerShell and is an escape in bash, never one here and the other there."""
    if shell == "bash":
        return [spelled for spelled in spellings if _unescaped(spelled) == spelled]
    escapes = {_unescaped(spelled) for spelled in spellings if "\\" in spelled}
    return [spelled for spelled in spellings if "\\" in spelled or spelled not in escapes]


def _spellings(word: str, assigned: Dict[str, List[str]]) -> List[str]:
    """``word`` as each path it may be: a backslash read as a folder's separator and as
    bash's escape, and each variable the line set read as each of its values, in every
    pairing of them. Past :data:`MAX_SPELLINGS`, and for a value that names variables
    :data:`MAX_NESTED` deep, the word is also read with those variables as pieces
    computed when the line runs: what is written beside them still names a store. Raises
    :class:`TooLongToRead` for a word its values make longer than :data:`MAX_WORD`."""
    return _first_spellings(word, assigned)[0]


def _every_spelling(word: str, assigned: Dict[str, List[str]]) -> List[str]:
    """:func:`_spellings`, and where it did not follow every value, those that it left
    (:func:`_read_on`)."""
    kept = assigned.read if isinstance(assigned, _Assigned) else {}
    if word in kept:
        return kept[word]
    first, cut = _first_spellings(word, assigned)
    if not cut:
        return first
    kept[word] = list(dict.fromkeys(itertools.chain(first, _read_on(word, assigned))))
    return kept[word]


def _name_read(m: "re.Match[str]") -> str:
    """The name of the variable :data:`_VARIABLE` found."""
    return (m.group(1) or m.group(2) or m.group(3)).lower()


def _names_away(word: str, assigned: Dict[str, List[str]]) -> int:
    """How many names, each given the one before it, ``word`` is read through at most; -1
    where one of them is given a value that names itself, by itself or through others, so
    that no number of steps ends it."""
    leads: Dict[str, Set[str]] = {}
    todo = [_name_read(m) for m in _VARIABLE.finditer(word) if _name_read(m) in assigned]
    while todo:
        name = todo.pop()
        if name in leads:
            continue
        leads[name] = {
            _name_read(m) for value in _values_of(name, assigned) for m in _VARIABLE.finditer(value)
        } & assigned.keys()
        todo += leads[name]
    # names whose values are read, a layer at a time, till none is left or none can be
    away = 0
    while leads:
        done = {name for name, to in leads.items() if not to}
        if not done:
            return -1
        away += 1
        leads = {name: to - done for name, to in leads.items() if name not in done}
    return away


def _read_on(word: str, assigned: Dict[str, List[str]]) -> List[str]:
    """``word`` with each variable the line set read as each of its values, every value and
    every pairing of them, where :func:`_first_spellings` stopped before the last. A word
    read through a name that is given itself (``p=$p/x``) has no last one and is left as it
    is. Raises :class:`TooManyValues` past :data:`MAX_CHAIN` names, one given the next, or
    :data:`MAX_READINGS` readings, and :class:`TooLongToRead` as :func:`_spellings` does."""
    away = _names_away(word, assigned)
    if away < 0:
        return []
    if away > MAX_CHAIN + 1:
        raise TooManyValues
    values: Dict[str, List[str]] = {}

    def values_of(name: str) -> List[str]:
        if name not in values:
            given = _values_of(name, assigned)
            # bash's escape in a value, as in a word
            unescaped = [re.sub(r"\\(.)", r"\1", value) for value in given if "\\" in value]
            values[name] = list(dict.fromkeys(given + unescaped))
        return values[name]

    out: Dict[str, None] = {}
    todo = [word] if "\\" not in word else [_unescaped(word), word]
    steps = readings = 0
    line_readings = _READ_ON.get() or [0]
    while todo:
        text = todo.pop()
        steps += 1
        _worked(1 + len(text) // 64)
        first = next((m for m in _VARIABLE.finditer(text) if _name_read(m) in assigned), None)
        if first is None:
            readings += 1
            line_readings[0] += 1
            if line_readings[0] > MAX_LINE_READINGS:
                raise TooManyValues
            if len(text) > MAX_WORD:
                raise TooLongToRead
            out.setdefault(text)
        if readings > MAX_READINGS or steps > 4 * MAX_READINGS:
            raise TooManyValues
        if first is None:
            continue
        name = _name_read(first)
        places = sum(_name_read(m) == name for m in _VARIABLE.finditer(text))
        for value in reversed(values_of(name)):
            if places * len(value) > 4 * MAX_WORD:
                raise TooLongToRead  # before it is made: the next value would multiply it
            todo.append(
                _VARIABLE.sub(
                    lambda m, value=value: value if _name_read(m) == name else m.group(0),  # type: ignore[misc]
                    text,
                )
            )
    return list(out)


def _first_spellings(word: str, assigned: Dict[str, List[str]]) -> Tuple[List[str], bool]:
    """:func:`_spellings`, and whether a value or a pairing of them was left unread."""
    forms = [word]
    if "\\" in word:
        forms.append(_unescaped(word))
    out: Dict[str, None] = {}
    cut = [False]
    name_of = _name_read

    def computed(text: str) -> str:
        return _VARIABLE.sub(lambda m: _GLUE if name_of(m) in assigned else m.group(0), text)

    def read(text: str, depth: int) -> None:
        if len(out) >= MAX_SPELLINGS:
            return
        first = next((m for m in _VARIABLE.finditer(text) if name_of(m) in assigned), None)
        if first is None or depth > MAX_NESTED:
            cut[0] = cut[0] or first is not None
            final = text if first is None else computed(text)
            if len(final) > MAX_WORD:
                raise TooLongToRead  # never left out: the word may name a store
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

    def positional(text: str) -> str:
        # each `${f[N]}` given the array's item N, as bash gives it: read first, so a
        # record names the store the item lands on (every value is still read after)
        def item(m: "re.Match[str]") -> str:
            at = _INDEX.search(m.group(0))
            values = assigned.get(name_of(m), [])
            if at is None or int(at.group(1)) >= len(values):
                return m.group(0)
            return values[int(at.group(1))]

        return _VARIABLE.sub(item, text)

    for form in forms:
        if assigned:
            at_items = positional(form)
            if at_items != form:
                read(at_items, 0)
            read(form, 0)
        else:
            out.setdefault(form)
    if len(out) >= MAX_SPELLINGS:
        cut[0] = True
        for form in forms:
            out.setdefault(computed(form))
    return list(out), cut[0]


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
    ``python -c "open('...')"``), :data:`MAX_TEXT_DEPTH` deep, and one deeper is named
    itself (:data:`TOO_DEEP`). ``bound``: variables a loop
    gives a value in a copy of the line read elsewhere; ``formats``: PowerShell's
    ``{0}`` is given its value in a reading made elsewhere. A word that still holds one
    of those is left to that other reading. The folder ``Join-Path`` is given is read
    with the plain name it is joined to (:func:`_join_child`)."""
    return named_as_written(line, known, cwd, env_files, bound, formats, depth)[0]


def named_as_written(
    line: str,
    known: Sequence[Tuple[str, str]],
    cwd: str,
    env_files: bool = False,
    bound: Sequence[str] = (),
    formats: bool = False,
    depth: int = 0,
) -> Tuple[Optional[Named], bool]:
    """:func:`named`, and whether the finding was reached only through a name worked out
    when the line runs: a caller that reads a line several ways keeps such a finding
    until every reading is read, so a written path names the store where one does.

    A line may stand in a folder only because an earlier move did not happen, a folder's
    name was empty (`cd $d`), or a folder named when it runs lies no deeper than one below
    (`cd $d; cd ..`). A store named from there is refused. A home folder, or a folder that
    holds stores, named whole is not: a line whose finding is one is read again with each
    such folder a guess (:data:`_IF_FAILED`), and that reading is its answer."""
    try:
        found, worked_out = _named(line, known, cwd, env_files, bound, formats, depth)
    except TooManyValues:
        return TOO_MANY_VALUES, False
    if found is None or found.key not in WHOLE_KEYS:
        return found, worked_out
    again = _IF_FAILED.set(frozenset())
    try:
        return _named(line, known, cwd, env_files, bound, formats, depth)
    except TooManyValues:
        return TOO_MANY_VALUES, False
    finally:
        _IF_FAILED.reset(again)


#: the most of a move's words a refusal's note gives
_NOTE_MOVE = 60


def _stayed_note(
    stands: "_Stands",
    moving: Sequence["_Stands"],
    origin: Tuple[int, Places, Sequence[str], "Refuses"],
    under: Sequence[str],
    commands: Sequence[Command],
    from_places: Callable[[Places, Sequence[str]], Optional[List[Tuple[List[str], bool]]]],
) -> str:
    """Where a refusal's path ``under`` was read only from a folder the line stands in if an
    earlier move did not happen (one joined by `;`, or in a body that may not run): that
    folder, named from where the line starts, the move, and, where each move before the
    read is a plain one (:func:`_plain_move`), that joining the moves and the read with
    `&&` reads only where the moves go. ``origin``: the command, the folders it may stand
    in, the relative path it read, and whether that path is refused from a folder;
    ``moving``: where each command stands if every move moves, in each shell
    (:attr:`_Stands.shell`). "" where the path is refused from a folder the moves
    reach too, or no such folder and move are found."""
    k, read_in, read_parts, refuses = origin
    went = _merged(*(on.of(k) for on in moving))
    reached = from_places(went, read_parts)
    if reached is None or any(tuple(u) == tuple(under) or refuses(u) for u, _ in reached):
        return ""
    for folder, guess in read_in.items():
        if folder in went or folder in (_CUT, _LOST):
            continue
        read = from_places({folder: guess}, read_parts) or []
        if not any(tuple(u) == tuple(under) for u, _ in read):
            continue
        earlier = [j for j, _stood in stands.moved_from if j < k]
        before = [j for j, stood in stands.moved_from if j < k and folder in stood]
        if not before:
            # a read in a function's body runs where the body is called, after a move
            # written after it (`f() { cat ../x; }; cd src; f`)
            earlier = [j for j, _stood in stands.moved_from if j != k]
            before = [j for j, stood in stands.moved_from if j > k and folder in stood]
        if not before:
            continue
        move = " ".join(commands[before[-1]])
        if len(move) > _NOTE_MOVE:
            move = move[: _NOTE_MOVE - 3] + "..."
        note = f"it would run from {_from_start(folder, stands.seen[0])} if `{move}` failed or did not run"
        # `&&` narrows only after a plain move: after a call, an alias, `!`, a folder worked
        # out when the line runs, or a move command that may be replaced, it does not
        if not all(j in stands.plain_at for j in earlier):
            return note
        if len(earlier) > 1:
            return note + "; join each move and the read with `&&` to read only where the moves go"
        return note + "; join the move and the read with `&&` to read only where the move goes"
    return ""


#: whether a path is refused from a folder (:func:`_refusing`)
Refuses = Callable[[Sequence[str]], bool]


def _refusing(spelled: str, env_files: bool) -> Refuses:
    """Whether the path written ``spelled``, read from a folder, is refused there: it names
    a store, or a folder that holds stores (for a refusal's note, :func:`_stayed_note`,
    judged so that wherever it may be refused, it is)."""

    def refuses(under: Sequence[str]) -> bool:
        if holds_stores(under) is not None:
            return True
        return _judge(under, spelled, env_files, joined=True) is not None

    return refuses


def _from_start(folder: Tuple[str, ...], begin: Places) -> str:
    """``folder`` named from where the line starts (``begin``), never written in full."""
    for start in begin:
        if start in (_CUT, _LOST):
            continue
        if folder == start:
            return "the folder the line starts in"
        if folder[: len(start)] == start:
            return "`" + "/".join(folder[len(start) :]) + "` below the folder the line starts in"
        if start[: len(folder)] == folder:
            ups = "/".join([".."] * (len(start) - len(folder)))
            return "`" + ups + "` from the folder the line starts in"
    return "the folder the line stood in before it"


def _in_full(folder: Sequence[str], roots: Roots) -> Tuple[str, ...]:
    """``folder`` as one key however it is written: where it begins with a folder of
    ``roots`` read as another (the home folder, ``~``), from where that folder is written
    in full, its ``..`` climbed (:func:`_climbed`). For a home folder at ``/home/me``,
    ``~/../bob`` and ``/home/bob`` are one folder, counted once."""
    for full, read_as in sorted(roots, key=lambda root: -len(root[1])):
        if full and full[0] != HOME and list(folder[: len(read_as)]) == list(read_as):
            return tuple(_climbed(list(full), folder[len(read_as) :]))
    return tuple(folder)


def _above_as_counted(parts: Sequence[str], roots: Roots) -> bool:
    """Whether 0.23.0's count took a folder that leads to no store as one above the home
    folder (:func:`_above`). It never took a climb above a root (``/..``, ``c:/..``), the
    root however many climbs write it, nor one above ``~/..`` (``~/../..``), which it read
    as written: counting each would count one folder once for each way a line writes it,
    and refuse a line 0.23.0 let through (``cd ~/..``, 62 of ``cd ..``, then three moves
    into ``~/.azure``)."""
    here = list(parts)
    if len(here) > 1 and all(part == ".." for part in here[1:]):
        if _A_ROOT.fullmatch(here[0]) or (here[0] == HOME and len(here) > 2):
            return False
    return _above(here, roots)


def _joined_as_counted(folder: Sequence[str], parts: Sequence[str], roots: Roots) -> List[str]:
    """The one reading 0.23.0's count gave a relative path read from a folder
    (:func:`_climbed`, :func:`_read`): a climb above the home folder read from ``~`` as it
    is written, never also from where the home folder is written in full (:func:`_walked`).
    Read both ways, one folder would count twice (``~/..`` and ``/home``)."""
    _worked(1)
    return _read(_climbed(list(folder), parts), roots)


def _past_most_folders(
    commands: Sequence[Command],
    spell: Callable[[str], List[str]],
    known: Sequence[Tuple[str, str]],
    roots: Roots,
    cwd: str,
) -> Optional[Named]:
    """0.23.0's count of the folders a line's moves reach that may lead to a store, kept
    as a count of its own with a cap of its own, so that each line 0.23.0 refused for it
    is refused still: each move is followed, as 0.23.0 followed it, from where the line
    stands if every move before it happened and from each folder counted. A folder is
    counted as 0.23.0 read it (:func:`parts_of`, :func:`_joined_as_counted`: another
    user's home folder as the home folder, so all of them count once) where it may lead to
    a store (:func:`leads`), as the folder the line starts in is, and up to
    :data:`MAX_FOLDERS` folders above the home folder are counted too, as 0.23.0 counted
    them (:func:`_above_as_counted`). Past :data:`MAX_FOLDERS` of them, the line is
    refused for the store the last leads to. Where the line stands for each command
    (:class:`_Stands`), and the folders it cuts or loses, change none of it."""
    start = parts_of(cwd, known) if cwd else []
    chain: List[List[str]] = [start] if start else []
    counted: Dict[Tuple[str, ...], None] = {}
    written: Dict[str, List[str]] = {}  # each folder a move may go to, read once
    # the parts of the deepest folder that may lie above a home folder, however it is
    # written, but for one of `..` alone (:func:`_above_as_counted`)
    deepest = max(len(full) for full in [*_HOME_FOLDERS_AT, *(full for full, _ in roots)])
    if start and (leads(start) is not None or _above_as_counted(start, roots)):
        counted[tuple(start)] = None
    for command in commands:
        for target in moves_of(command):
            moved: List[List[str]] = []
            for spelled in spell(_BOUND_OPTION.sub("", target)):
                if spelled not in written:
                    written[spelled] = parts_of(spelled, known)
                parts = written[spelled]
                if not parts and (_ROOT_WORD.fullmatch(spelled) or _CLIMBS_TO_ROOT.match(spelled)):
                    parts = [""]  # `cd /`: the root folder, as a word given it is read
                if not parts:
                    continue
                if _rooted(parts):
                    reached = [parts]
                    moved.append(parts)
                else:
                    on = [_joined_as_counted(base, parts, roots) for base in chain]
                    moved += on
                    reached = on + [_joined_as_counted(base, parts, roots) for base in counted]
                    if not chain:
                        reached.append(parts)
                for folder in reached:
                    _worked(1)
                    store = leads(folder)
                    if store is None:
                        if len(folder) > deepest and folder[1] != "..":
                            continue
                        if _above_as_counted(folder, roots) and len(counted) < MAX_FOLDERS:
                            counted[tuple(folder)] = None
                        continue
                    counted[tuple(folder)] = None
                    if len(counted) > MAX_FOLDERS:
                        return Named(store.key, store.what, spelled)
            if moved:
                chain = moved[:MAX_VALUES]
    return None


def _named(
    line: str,
    known: Sequence[Tuple[str, str]],
    cwd: str,
    env_files: bool,
    bound: Sequence[str],
    formats: bool,
    depth: int,
    starts: Optional[Places] = None,
) -> Tuple[Optional[Named], bool]:
    """:func:`named`, and whether its finding was reached only through a name worked out
    when the line runs (``$x`` in a store's folder, a listing's output): such a finding
    is kept until the whole line is read, so a word written out that names a store is
    the one a record names (``sl ($HOME + '\\.ssh'); gc .\\id_ecdsa`` names ``.\\id_ecdsa``,
    never the worked-out ``$()``). ``starts``: the folders a nested line begins in (those
    its command may stand in), in place of ``cwd``."""
    line = checks_only(line)
    shape: Shape = []
    pipelines, assigned = _lex(line, shape)
    # how many of the first commands are written as plain text (:func:`_plain_commands`)
    plain = _plain_commands(line, [command for pipeline in pipelines for command in pipeline])
    # an array's every item, written as words of a command (`a=(cat id_rsa); "${a[@]}"`),
    # is those words: the first is the program, the rest what it is given
    pipelines = [
        [_with_items(_split_moves(command), assigned) for command in pipeline]
        for pipeline in pipelines
    ]
    every_command = [command for pipeline in pipelines for command in pipeline]
    held = re.compile(
        r"\$\{?(?:" + "|".join(re.escape(b) for b in bound) + r")(?!\w)", re.IGNORECASE
    )

    def spell(word: str) -> List[str]:
        return [
            s
            for s in _every_spelling(word, assigned)
            if not (bound and held.search(s)) and not (formats and _FORMAT_ITEM.search(s))
        ]

    # The folders each command may stand in (:class:`_Stands`), each kept as it is written
    # (`c:/users/me/x`, `~/x`), never as it is read (`~/x` for both): a climb from one goes
    # from where it is (:func:`_walked`), and each use reads it (:func:`_read`). Each word,
    # value and nested line is read from its own command's (:func:`read_from`)
    roots = _roots(known)
    # 0.23.0's count of the folders a line's moves reach that may lead to a store, apart
    # from where the line stands: past its most, the line is refused for that store
    past = _past_most_folders(every_command, spell, known, roots, cwd)
    if past is not None:
        return past, False
    if starts is None:
        start = start_folder(cwd, known)
        starts = {tuple(start): False} if start else {}
    may_lead = _leads_in(roots)  # whether a folder may lead to a store, judged once
    climb_from = _climbs_in(roots)  # where a climb goes from a folder, worked out once
    judged: Dict[Tuple[str, ...], None] = {}  # each folder a move reaches is judged once
    # those that lead to a store, each once however it is written (:func:`_in_full`)
    leading: Dict[Tuple[str, ...], None] = {}
    fulls: Dict[Tuple[str, ...], Tuple[str, ...]] = {}  # each folder in full, read once
    # each folder reached only by a move from a folder the line stands in only on a guess:
    # a guess is followed by one move, never from there again
    settled: Set[Tuple[str, ...]] = set()
    beyond: Set[Tuple[str, ...]] = set()  # folders past that cap, never followed
    # each folder a move is given, as it is read (:func:`spelled_homes`, `$PWD` as `.`)
    given_as: Dict[str, str] = {}

    def reach(here: Places, targets: Sequence[str], shell: str = "") -> Tuple[Places, bool]:
        """The folders ``targets`` take the line to, one after another, from each folder
        of ``here``, and whether one of them climbs. Past :data:`MAX_FOLDERS` folders
        that lead to a store (each once, however it is written: :func:`_in_full`), the
        line is lost where its moves go on (:data:`_LOST`), and a relative move of a lost
        line is not followed: a relative path read wherever it goes is refused
        (:func:`read_from`). 0.23.0's count of the folders, which refuses the line for a
        store, is kept apart (:func:`_past_most_folders`). A
        folder is read as :func:`line_readings` reads a line: in another spelling of its
        start (`file:///`, `\\\\?\\`) as the plain one, the folder the line stands in
        (`$PWD`, `%CD%`, `(Get-Location)`) as `.`, where the move begins, and a drive's
        relative path (`C:..\\x`) as the relative path. ``shell``: where every move moves,
        as that shell reads it (:attr:`_Stands.shell`)."""

        def climb(base: Tuple[str, ...], parts: Sequence[str]) -> List[Tuple[str, ...]]:
            if shell and _climbs_past_computed([*base, *parts]):
                return [(COMPUTED,)]  # `cd $d; cd ..`: no folder is known from there
            return climb_from(base, tuple(parts))

        climbing = False
        for target in targets:
            moved: Places = {}
            written = _BOUND_OPTION.sub("", target)
            if written not in given_as:
                here_as = _HERE.sub(
                    lambda m: m.group() if _PREVIOUS.match(m.group()) else ".", written
                )
                given_as[written] = _DRIVE_RELATIVE.sub("", spelled_homes(here_as))
            written = given_as[written]
            spellings = spell(written)
            if not spellings and bound and held.search(written):
                # a loop's variable (`for d in a b; do cd $d`), read with each value on
                # its own: in the whole line a folder worked out when the line runs
                spellings = [written]
            # and, a folder that starts with the one the line stood in before (`$OLDPWD`,
            # `~-`), from where the move begins, as 0.23.0 read it; one whose first part a
            # shell may keep as written (:func:`_as_written`), so
            if _PREVIOUS_LEAD.match(written):
                spellings = [*spellings, *spell(_PREVIOUS_LEAD.sub(".", written, count=1))]
            if os.name == "nt" and _LETTER_ROOT.match(written):
                # on Windows `/c/x` is drive C's `x` in Git Bash and `\c\x` on the current
                # drive in PowerShell and cmd: both, the second on the drive of each folder
                # the line stands in; where that drive is not known, the line may stay
                drives: Dict[str, None] = {}
                for base, guess in here.items():
                    drive = _drive_of(base, known)
                    if drive is None:
                        moved[base] = guess and moved.get(base, True)
                    else:
                        drives[drive] = None
                for drive in drives:
                    spellings = [*spellings, *spell(drive + written)]
            kept_as_written = _as_written(_BOUND_OPTION.sub("", target))
            if kept_as_written:
                spellings = [*spellings, "/".join([".", *kept_as_written])]
            elif kept_as_written is not None:
                # written, the folder is where the move begins (`~bob/..`)
                for base, guess in here.items():
                    moved[base] = guess and moved.get(base, True)
            if shell:
                spellings = _as_one_shell(spellings, shell)
            for spelled in spellings:
                parts = parts_of(spelled, known, read=False)
                below = False
                if not parts and (_ROOT_WORD.fullmatch(spelled) or _CLIMBS_TO_ROOT.match(spelled)):
                    parts = [""]  # `cd /`: the root folder, as a word given it is read
                elif not parts and _COMPUTED.search(spelled):
                    # a folder worked out when the line runs (`cd $d`): one below where
                    # the line stands, or (`$d` empty, `.`) where it stands, as it stood
                    # there, never as a guess: no move, where every move moves
                    parts, below = [COMPUTED], True
                    if not shell:
                        for base, guess in here.items():
                            moved[base] = guess and moved.get(base, True)
                if not parts:
                    continue
                climbing = climbing or ".." in parts
                if _rooted(parts) and not below:
                    pairs = [(tuple(walked), False) for walked in _walked([], parts, roots)]
                elif _LOST in here:
                    moved[_LOST] = False  # wherever the move takes it, the line stays lost
                    continue
                elif here:
                    # from a folder the line stands in only on a guess, a move is followed
                    # where it reaches a folder that may lead to a store: the guessed
                    # folder stays where the line may be (a failed move), so a line of
                    # moves stands in as many folders as it moves into, never each mix of
                    # the moves that may fail
                    pairs = [
                        (walked, guess)
                        for base, guess in here.items()
                        if base not in (_CUT, _LOST) and not (guess and base in settled)
                        for walked in map(_at_root, climb(base, parts))
                        if not guess or (walked.count("..") <= 2 and may_lead(walked))
                    ]
                    for base, guess in here.items():
                        if guess and base in settled:
                            moved[base] = moved.get(base, True)  # it stays where it is
                    if _CUT in here and ".." in parts:
                        # a climb from a folder cut may reach any folder: lost
                        moved[_LOST] = False
                    elif _CUT in here:
                        moved[_CUT] = False
                else:
                    pairs = [(tuple(parts), False)]
                for key, guess in pairs:
                    whole = fulls.get(key)
                    if whole is None:
                        whole = fulls[key] = _in_full(key, roots)
                    if beyond and whole in beyond:
                        moved[_LOST] = False
                        continue
                    moved[key] = guess and moved.get(key, True)
                    if guess:
                        settled.add(key)
                        continue  # a guess counts toward no cap of folders
                    if settled:
                        settled.discard(key)
                    if key in judged:
                        continue
                    judged[key] = None
                    if whole in leading or leads(_read(key, roots)) is None:
                        continue
                    if len(leading) >= MAX_FOLDERS:
                        # past the most folders leading to a store that are followed, the
                        # line is lost there: a relative path read from it is refused
                        # (:func:`read_from`), a line that reads none is not. 0.23.0's
                        # count refuses apart (:func:`_past_most_folders`)
                        beyond.add(whole)
                        del moved[key]
                        moved[_LOST] = False
                        continue
                    leading[whole] = None
            if moved:
                here = _kept(moved, may_lead)
        return here, climbing

    stands = _Stands(every_command, shape, starts, roots, may_lead, reach, assigned, plain)
    # where each command stands if every move moves, in each shell (:attr:`_Stands.shell`)
    moving: List[_Stands] = []

    def every_move() -> List[_Stands]:
        """``moving``, made when it is first asked for."""
        if not moving:
            begin = {f: guess for f, guess in starts.items() if f not in (if_failed or ())}
            for shell in ("bash", "powershell"):
                go = functools.partial(reach, shell=shell)
                moving.append(
                    _Stands(
                        every_command, shape, begin, roots, may_lead, go, assigned, plain, shell
                    )
                )
        return moving

    if_failed = _IF_FAILED.get()
    if if_failed is not None:
        every_move()

    def surely(places: Places, moved: Iterable[Places]) -> Places:
        """``places``, where the line is read for a home folder named whole: each folder a
        guess but those of ``moved``, where the line stands if every move moves."""
        if if_failed is None:
            return places
        _worked(len(places))
        sure = {f for there in moved for f, guess in there.items() if not guess}
        return {f: guess or f not in sure for f, guess in places.items()}

    # what each count of `..` reaches from each set of folders (:func:`read_from`)
    # (each set is kept with its cache, so no other set is given its number)
    reached_from: Dict[int, Tuple[Places, Reached]] = {}

    def from_places(places: Places, parts: Sequence[str]) -> Optional[List[Tuple[List[str], bool]]]:
        held = reached_from.get(id(places))
        if held is None or held[0] is not places:
            held = reached_from[id(places)] = (places, {})
        return read_from(places, parts, roots, held[1], may_lead, climb_from)

    # each path read from the folders a command stands in: the command, those folders and
    # the relative path, for a refusal that may come only from a folder the line stands
    # in if an earlier move did not happen (:func:`_stayed_note`)
    came_from: Dict[Tuple[str, ...], Tuple[int, Places, Sequence[str], Refuses]] = {}

    def noted(found: Named, under: Sequence[str]) -> Named:
        """``found`` with :func:`_stayed_note`'s note where its path was read from a
        folder the line stands in only if an earlier move did not happen. Worked out once
        the line's reading is done, with a budget of its own: past it, or where working it
        out fails, the refusal stands as it is, with no note. A call past its time
        (:class:`TooSlowToJudge`) stops here as it does anywhere."""
        origin = came_from.get(tuple(under))
        if origin is None or found.note or not stands.moved_from:
            return found
        work = _WORK.get()
        spent = 0 if work is None else work[0]
        try:
            if work is not None:
                work[0] = 0
            note = _stayed_note(stands, every_move(), origin, under, every_command, from_places)
        except TooSlowToJudge:
            raise
        except Exception:  # the note only explains a refusal: it never turns one away
            note = ""
        finally:
            if work is not None:
                work[0] = spent
        return found._replace(note=note) if note else found

    # the folders a variable's value is read from: where it is given and every command after
    every_after: Dict[int, Places] = {}

    def after_given(name: str) -> Places:
        first = stands.given_at.get(name, 0)
        if first not in every_after:
            later = range(first, len(every_command))
            every_after[first] = surely(
                _kept(_merged(*(stands.of(k) for k in later)), may_lead),
                (on.of(k) for on in moving for k in later),
            )
        return every_after[first]

    # a file a variable is given names it, read or not (`export KUBECONFIG=~/.kube/config`)
    # and each path of a list of them (`KUBECONFIG=~/.kube/config:/x`). A store a
    # command's word names is the record's before it: `f=(~/.ssh/id_rsa
    # ~/.aws/credentials); cat ${f[1]}` names the file `cat` reads
    def variable_store() -> Optional[Named]:
        for name, values in assigned.items():
            for value in values:
                for spelled in spell(value):
                    for piece in dict.fromkeys([spelled] + list_pieces(spelled)):
                        written = parts_of(piece, known)
                        for parts in [written, *climbs(piece, known, roots)]:
                            found = _judge(parts, piece, env_files) if parts else None
                            if found is not None:
                                return _acted(found, later_action(every_command))
                        if written and not _rooted(written) and not _WILD.search(written[0]):
                            # a relative value names the file from where the line stands
                            # (`NPM_CONFIG_USERCONFIG=../../bob/.npmrc npm whoami`). One
                            # that still begins with a wildcard or a part the line works out
                            # is a pattern or a text far more often than a file here
                            # (`a='*'`, `jsonpath='{.items[0]}'`, a slice in a program's
                            # text), and would name any store where it stands. A climb has
                            # taken such a part away before this (`*/../../bob/.npmrc` is
                            # `../bob/.npmrc`), so a value that climbs past it is read
                            readings = from_places(after_given(name), written)
                            if readings is None:
                                return TOO_MANY_FOLDERS
                            for parts, guess in readings:
                                found = _judge(parts, piece, env_files, joined=True)
                                if found is not None and not (guess and found.key in WHOLE_KEYS):
                                    return _acted(found, later_action(every_command))
        return None

    given = variable_store()
    # every item of a home folder, named: the finding where the line names no store
    home: Optional[Named] = None
    # a store reached only by a name worked out when the line runs: the finding where no
    # written word of the line names one, so a record names the path as written
    # (`sl ($HOME + '\.ssh'); gc .\id_ecdsa` names `.\id_ecdsa`)
    worked_out: Optional[Named] = None
    counted = 0
    for pipeline in pipelines:
        for index, command in enumerate(pipeline):
            counted += 1
            after = every_command[counted:]
            # the words the command is written with: those after are the gate's own (`.`
            # for what `git -C DIR grep` searches, :func:`_with_implied`)
            own = len(_unglued(_unwrapped(command)))
            command = _with_implied(command, first=index == 0)
            program = command[0].lower() if command else ""

            # where the command may stand, and after a program's own move (`git -C src`)
            # where its words after it are read, the line staying where it is: where the
            # program works, and, as 0.22.1 read them, where the command stands and each
            # folder the program moved through. A climb (`git -C src diff ../../x`) and a
            # word the gate adds are read only where the program works, robocopy's but
            # where the line stands too (its second folder is where it copies to)
            def spans_of(on: _Stands) -> List[Span]:
                stood = every = works = on.of(counted - 1)
                spans = [(-1, every, works)]
                for at, target in _program_moves(command):
                    works, _climbing = reach(works, [target], on.shell)
                    every = _merged(every, works)
                    if _program(command) in _FROM_FOLDER:
                        spans.append((at, every, _merged(works, stood)))
                    else:
                        spans.append((at, every, works))
                return spans

            stood_in = spans_of(stands)
            moved_in = [spans_of(on) for on in moving]
            spans = [
                (
                    at,
                    surely(every, (moved[n][1] for moved in moved_in)),
                    surely(works, (moved[n][2] for moved in moved_in)),
                )
                for n, (at, every, works) in enumerate(stood_in)
            ]

            def places_at(
                position: int, climbs: bool = False, among: Sequence[Span] = spans
            ) -> Places:
                _at, places, works = next(span for span in reversed(among) if position > span[0])
                return works if climbs or position >= own else places

            passes = _lists(pipeline, index)
            pattern = _pattern_at(command)
            only, deep = _filters(command)
            # a line with a bracket or a backtick may run a command where a word stands;
            # a print that keeps what it makes (`printf -v`, `-OutVariable`), or whose
            # last word bash's `$_` gives the next command, is no print
            printed = (
                program in PRINTS
                and len(pipeline) == 1
                and not _RUNS_INSIDE.search(line)
                and not any(_KEEPS.fullmatch(word) for word in command[1:])
                and not _LAST_WORD.search(line)
            )
            child = _join_child(command, spell) if index == len(pipeline) - 1 else None
            # a listing piped to nothing but filters gives names, never what is in a file
            names_only = (
                passes
                and (_program(command) in NAMES_ONLY or _rg_files(command))
                and not _RUNS_INSIDE.search(_METADATA_OF.sub(r"\1", line))
                and not _REDEFINES.search(line)
            )
            # where the home folder may stand without the command acting on its items
            into = home_kept(command)
            # whether it unpacks, asked once for the command: each of its words would ask
            # it again, and each ask reads every word (`tar czf x.tgz ~/.a* ~/.b* ...`)
            unpacks = extracts(command)
            for position, word in enumerate(command):
                if word in ("<", ">"):
                    printed = names_only = False  # what follows is a file the line opens
                    continue
                if _OPTION.match(word) or position == pattern or _loop_own(command, position):
                    continue
                if printed or names_only:
                    continue  # a word a program prints or lists is no file the line opens
                # a prompt or a message: a store spelled in it is named, every item of a
                # home folder is not given to a program by it
                prose = bool(_NESTED.search(word)) and _is_prose(command, position)
                acted = action_of(command, position, into, unpacks)
                if program in FOLDER_PASS or program in _GETS_THE_FOLDER:
                    acted = listing_action(pipeline, index, line)  # what its items get
                # a loop, a move, a print or a value that hands it on: what the next
                # acting program does, in the braces after it or later. Worked out only
                # where a word names something: the rest of the line is read for it, and
                # a long line's every word would read it again
                hands_on = acted == "use" and (
                    program in _HANDS_ON or program in PRINTS or _HOLDS.match(program)
                )
                later: List[str] = []

                def acting() -> str:
                    if not hands_on:
                        return acted
                    if not later:
                        later.append(later_action([command[position + 1 :], *after]))
                    return later[0]

                # a word that is the whole of its line (`${f#a b}`) is that line again at every
                # depth: past the last one it holds no text that was not read
                deeper = depth >= MAX_TEXT_DEPTH
                if _NESTED.search(word) and not (deeper and word.strip() == line.strip()):
                    if deeper:
                        return TOO_DEEP, False  # never passed over: it may name a store
                    # a line of its own (`bash -c '...'`, `iex '...'`) begins where its
                    # command may stand: from where the line began, then from each folder
                    # a move took it to, a folder the line works out when it runs
                    # (`cd ~/.ssh; cat "$(ls)"` lists `~/.ssh`). The line bash's `trap`
                    # is given runs later: where each command after it stands, and at the
                    # line's end
                    if program == "trap":
                        places = stands.from_on(counted - 1)
                        sure = surely(places, (on.from_on(counted - 1) for on in moving))
                    else:
                        places, sure = places_at(position, among=stood_in), places_at(position)
                    # it begins where the line began, for certain
                    begun = {f: False for f in places if f in starts}
                    moved_to = {f: guess for f, guess in places.items() if f not in starts}
                    inner, inner_worked = None, False
                    # a line run by cmd, or after text the gate does not read, may
                    # run a move command that is not the shell's own (:func:`_plain_move`)
                    unsure = _MOVES_UNSURE.set(
                        _MOVES_UNSURE.get()
                        or stands.unsure(counted - 1)
                        or any(_program([w]) == "cmd" for w in command)
                    )
                    nested = _NESTED_LINE.set(True)
                    doubted = _IF_FAILED.set(
                        None if if_failed is None else frozenset(f for f in sure if sure[f])
                    )
                    try:
                        if begun or not places:
                            inner, inner_worked = _nested_named(
                                word, known, cwd, env_files, bound, formats, depth + 1, begun
                            )
                        if moved_to and (inner is None or inner.key in WHOLE_KEYS):
                            there, _there_worked = _nested_named(
                                word, known, cwd, env_files, bound, formats, depth + 1, moved_to
                            )
                            if there is not None:
                                inner, inner_worked = there, True
                    finally:
                        _IF_FAILED.reset(doubted)
                        _NESTED_LINE.reset(nested)
                        _MOVES_UNSURE.reset(unsure)
                    inner = None if inner is None else _acted(inner, acting())
                    if inner is not None and inner.key not in WHOLE_KEYS:
                        if not inner_worked:
                            return inner, False
                        worked_out = worked_out or inner
                    elif not prose:
                        home = home or inner
                if _CODE.search(word) and depth < MAX_TEXT_DEPTH:
                    continue
                # a `+` joins this text to another (PowerShell's `'a'+'b'`): what stands
                # on its other side is part of the name, and is read as computed
                # bash's `~+` is the folder the line stands in (`$PWD`), no `+` join
                glued = _BOUND_OPTION.sub("", word).replace("+", _GLUE)
                if position + 1 < len(command) and command[position + 1] == "+":
                    glued += _GLUE
                if position and command[position - 1] == "+":
                    glued = _GLUE + glued
                # a static method's name glued to a variable (`[IO.File]::ReadAllText$f`):
                # the record names the path the variable gives, without the method's name
                method_written = _METHOD_BEFORE_VARIABLE.match(word)

                def shown(found: Named, spelled: str) -> Named:
                    lead = method_written.group(0) if method_written else ""
                    if lead and spelled.startswith(lead) and len(spelled) > len(lead):
                        return found._replace(path=spelled[len(lead) :])
                    return found

                for spelled in _from_heads(spell(glued)):
                    if child is not None and position == child[0]:
                        spelled = spelled.rstrip("/\\") + "/" + child[1]
                    parts = parts_of(spelled, known)
                    readings: List[Sequence[str]]
                    # a reading made only from folders the command stands in on a guess
                    # (:data:`Places`): a home folder it names whole is no finding
                    guessed: Dict[Tuple[str, ...], bool] = {}
                    if not parts:
                        if (
                            position
                            and (_ROOT_WORD.fullmatch(spelled) or _CLIMBS_TO_ROOT.match(spelled))
                            and not _given_no_folder(command, position)
                            # rsync reads `-split` as five options of its own
                            and (program == "rsync" or command[position - 1].lower() not in _SPLITS)
                        ):
                            readings = [[""]]  # the root folder, given whole or every item
                        elif (
                            position
                            and _COMPUTED.search(spelled)
                            and program not in CD_WORDS
                            and not _POSITIONAL.fullmatch(spelled)
                            and word != "+"
                        ):
                            # a name worked out when the line runs, in a folder the command
                            # may stand in: judged as that folder's `$x` written out is
                            # (`cd ~/.aws && cat $x` as `cat ~/.aws/$x`). Never the folder a
                            # move goes to (`sl ($HOME + '\.ssh')` names no file in it), a
                            # positional parameter (:data:`_POSITIONAL`), nor the `+` that
                            # joins two texts (PowerShell's `$a + 'x'`); a loop's own
                            # variable is no word read at all (:func:`_loop_own`)
                            unders = from_places(places_at(position), [COMPUTED])
                            if unders is None:
                                return TOO_MANY_FOLDERS, False
                            readings = []
                            for under, guess in unders:
                                found = _judge(under, spelled, env_files)
                                found = None if found is None else _acted(found, acting())
                                if found is not None and found.key not in WHOLE_KEYS:
                                    worked_out = worked_out or found
                                elif not guess:
                                    home = home or found
                                readings.append(under)
                                guessed[tuple(under)] = guess and guessed.get(tuple(under), True)
                        elif (
                            not position
                            or not _THIS_FOLDER.fullmatch(spelled)
                            or _NAMES_A_PATTERN.fullmatch(command[position - 1])
                        ):
                            continue
                        else:
                            # `.` is the folder the line stands in: each it may stand in
                            unders = from_places(places_at(position), [])
                            if unders is None:
                                return TOO_MANY_FOLDERS, False
                            readings = [under for under, _guess in unders]
                            guessed.update((tuple(under), guess) for under, guess in unders)
                    else:
                        # and a climb above the home folder written out (`~/../../x`) from
                        # where the home folder is (:func:`climbs`)
                        readings = [parts, *climbs(spelled, known, roots)]
                        # and the path a shell that keeps its first part as written reads
                        # (:func:`_as_written`), by its own name too
                        readings += [part for part in [_as_written(spelled)] if part]
                        for reading in readings:
                            found = _judge(reading, spelled, env_files)
                            found = None if found is None else _acted(found, acting())
                            if found is not None and found.key not in WHOLE_KEYS:
                                return shown(found, spelled), False
                            home = home or found
                    # the program's own name is no file read, but for a method's name
                    # with its path glued to it
                    sources: List[Tuple[Places, List[str]]] = []
                    if parts and not _rooted(parts) and (position or _METHOD_GLUED.match(glued)):
                        # from each folder the command may stand in (:func:`read_from`),
                        # or the line stood in before (`~-`, :data:`_PREVIOUS`)
                        if parts[0] == "~-":
                            before = (on.seen_of(counted - 1) for on in moving)
                            sources.append((surely(stands.seen_of(counted - 1), before), parts[1:]))
                        else:
                            sources.append((places_at(position, ".." in parts), parts))
                    as_written = _as_written(spelled)
                    if as_written is not None and (position or _METHOD_GLUED.match(glued)):
                        # and a first part a shell may keep as written, read as a folder
                        # of that name where the command stands (:func:`_as_written`)
                        sources.append((places_at(position, True), as_written))
                    for read_in, read_parts in sources:
                        unders = from_places(read_in, read_parts)
                        if unders is None and program in CD_WORDS:
                            # a move's folder is followed (:class:`_Stands`), never read: from
                            # past the folders followed it reads nothing (a later read from
                            # there is refused, :func:`read_from`)
                            continue
                        if unders is None:
                            return TOO_MANY_FOLDERS, False
                        for under, guess in unders:
                            if tuple(under) not in came_from:
                                came_from[tuple(under)] = (
                                    counted - 1,
                                    read_in,
                                    read_parts,
                                    _refusing(spelled, env_files),
                                )
                            found = _judge(under, spelled, env_files, joined=True)
                            found = None if found is None else _acted(found, acting())
                            if found is not None and found.key not in WHOLE_KEYS:
                                return noted(shown(found, spelled), under), False
                            if not guess:
                                home = home or found
                            readings.append(under)
                            guessed[tuple(under)] = guess and guessed.get(tuple(under), True)
                    for reading in readings:
                        holds = holds_stores(reading)
                        if (
                            home is None
                            and holds is not None
                            and not guessed.get(tuple(reading), False)
                            and not (
                                is_root(reading)
                                and (
                                    # the root listed, entered or given to a program that
                                    # says nothing of it; its items handed on are not
                                    (acting() in ("", "use") and not hands_items(pipeline, index))
                                    or (
                                        _SWITCH.fullmatch(spelled)
                                        and (position in into or program not in _NO_SWITCH)
                                    )
                                    or _BACKSLASH_LETTER.match(spelled)
                                )
                            )
                            and not (
                                holds[0] == HOLDS_KEY and _ONE_BACKSLASH_PART.fullmatch(spelled)
                            )
                            and position
                            and not passes
                            and not prose
                            and not (
                                position in into and not lands_store(command, position, reading)
                            )
                            and not _builds_path(command, position, into)
                            and not (
                                (program in FOLDER_PASS or program in _GETS_THE_FOLDER)
                                and acts_on_nothing(line)
                            )
                        ):
                            # a folder that holds stores (a home folder, `~/.config`, one
                            # above a home folder) given to a program that acts on what it
                            # holds (copies, moves, archives, removes or reads it), not one
                            # that only lists, makes or enters it, is given it as a
                            # destination or builds a path of it. A store the line names is
                            # the finding before this one: the call is named for that store.
                            home = Named(holds[0], holds[1], spelled, acting())
                        # a folder given only as its variable (`$CODEX_HOME`) is not
                        # spelled on the line: a file under it is, and is judged above
                        # a store's folder listed and handed only to what acts on none of
                        # its items (`gci ~\.ssh | % Name`) passes, as a folder that
                        # holds stores does (design section 2: names pass on every surface)
                        named_only = (
                            (program in FOLDER_PASS or program in _GETS_THE_FOLDER)
                            and all(pipeline)  # `gci ~\.aws |`: a stage left empty
                            and acts_on_nothing(line)
                        )
                        whole = passes or _BARE.fullmatch(spelled) or named_only
                        folder_store = None if whole else folder_of(reading)
                        if only and (folder_store is not None or (deep and not whole)):
                            # a listing filtered to some names gives only those, also
                            # from a folder above a store when it goes down the folders
                            folder_store = filtered(reading, only, deep)
                            holder = holds_stores(reading)
                            if (
                                folder_store is not None
                                and holder is not None
                                and not plainly_named(only, folder_store)
                            ):
                                if given is not None:
                                    return given, False  # a store a variable is given
                                return Named(holder[0], holder[1], spelled, acting()), False
                        if (
                            folder_store is not None
                            and position in into
                            and _copies_files(command)
                            and not lands_store(command, position, reading)
                        ):
                            # files copied into a store's folder, each named and none a
                            # store (`cp id.pub ~/.ssh/`): what lands is judged by its name
                            folder_store = None
                        if folder_store is not None:
                            return noted(
                                Named(folder_store.key, folder_store.what, spelled, acting()),
                                reading,
                            ), False
    if given is not None:
        return given, False  # no command's word named a store: the variable's does
    if worked_out is not None:
        return worked_out, True
    return home, False


def _nested_named(
    line: str,
    known: Sequence[Tuple[str, str]],
    cwd: str,
    env_files: bool,
    bound: Sequence[str],
    formats: bool,
    depth: int,
    starts: Places,
) -> Tuple[Optional[Named], bool]:
    """:func:`_named` of a line nested in another (``"$(...)"``, ``bash -c '...'``), read once
    while one line is read (:func:`counted_work`): a line of loops is read as a copy for each
    item (``for a in ...; do for b in ...; do echo "$(x)"``), and nearly every copy holds
    the same nested lines. An answer is kept by everything the reading asks: the text, each
    of the arguments, the folders the line begins in with their order and which of them are
    a guess, :data:`_IF_FAILED`, :data:`_MOVES_UNSURE`, :data:`_NESTED_LINE`, the shell the
    line is for (:data:`_SHELL`) and the gate's own ``CDPATH`` (:func:`_plain_move`). The steps the reading took are counted again each time it is
    given, so a line is refused as too much work exactly where reading it again would
    refuse it. A reading that stops on the way (:class:`TooMuchWork`) leaves no answer.
    What is kept cannot be changed by who is given it: a :class:`Named` and a bool.

    The module's one clock (:func:`judged_until`) keeps no answer cut short by time: past
    it the work stops at a step (:class:`TooSlowToJudge`), before the answer it was making
    is kept, and the call is refused with every answer of the line dropped. A clock put
    here later must do the same, or be one of the arguments kept. And the environment
    is taken as fixed while a line is read: the answers are dropped when its reading ends
    (:func:`counted_work`), so none outlives a change to it."""
    answers, work = _ANSWERS.get(), _WORK.get()
    if answers is None or work is None:
        return _named(line, known, cwd, env_files, bound, formats, depth, starts)
    key = (
        line,
        tuple(known),
        cwd,
        env_files,
        tuple(bound),
        formats,
        depth,
        tuple(starts.items()),
        _IF_FAILED.get(),
        _MOVES_UNSURE.get(),
        _NESTED_LINE.get(),
        _SHELL.get(),
        os.environ.get("CDPATH"),
    )
    kept = answers.get(key)
    if kept is not None:
        found, worked_out, steps = kept
        _worked(steps)
        return found, worked_out
    before = work[0]
    found, worked_out = _named(line, known, cwd, env_files, bound, formats, depth, starts)
    if len(answers) < MAX_ANSWERS:
        answers[key] = (found, worked_out, work[0] - before)
    return found, worked_out


#: a copier's options whose value is the next word, never a name that lands
#: (`install -m 600 x DIR`, `cp -S .bak x DIR`)
_COPY_VALUED: Dict[str, FrozenSet[str]] = {
    "install": frozenset({"-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix"}),
    "cp": frozenset({"-S", "--suffix"}),
    "mv": frozenset({"-S", "--suffix"}),
}
#: copiers of files that never copy a folder's tree unless told to
_FILE_COPIERS = frozenset({"cp", "install", "copy", "copy-item", "cpi"})


def _copies_files(command: Sequence[str]) -> bool:
    """Whether a command copies files and no folder's tree: ``cp`` or ``install`` with no
    ``-r``, ``-R``, ``-a`` (``--recursive``, ``--archive``, in a cluster too), cmd's
    ``copy``, and ``Copy-Item`` with no ``-Recurse`` (any prefix from ``-r``). A tree, or
    a move, put where a store's folder is not yet would make that folder of what it
    holds, so only these pass into one."""
    program = _program(command)
    if program not in _FILE_COPIERS:
        return False
    for word in command[1:]:
        low = word.lower()
        if program in ("copy-item", "cpi"):
            if low.startswith("-r"):
                return False
            continue
        if program == "copy":
            continue
        if low in ("--recursive", "--archive") or "--recursive".startswith(low) and len(low) > 3:
            return False
        if re.fullmatch(r"-[A-Za-z]*[rRa][A-Za-z]*", word):
            return False
    return True


#: programs with an option that moves them into a folder before they act, and that
#: option's names: a relative name they are given is read from there
CHDIR_OPTIONS: Dict[str, Tuple[str, ...]] = {
    "tar": ("-C", "--directory"),
    "bsdtar": ("-C", "--directory"),
    "gtar": ("-C", "--directory"),
    "git": ("-C",),
    "make": ("-C", "--directory"),
    "env": ("-C", "--chdir"),
    "sudo": ("-D", "--chdir"),
}
#: programs whose first folder is where the names after it are read from
_FROM_FOLDER = frozenset({"robocopy", "robocopy.exe"})

#: `/`, `\`: the root folder, a word with no parts of its own
_ROOT_WORD = re.compile(r"[/\\]+")
#: a rooted path with a `..` in it that has no parts left: it climbs to the root
#: (`/home/me/../..`)
_CLIMBS_TO_ROOT = re.compile(r"[/\\].*\.\.")
#: a cmd.exe switch (`robocopy src x /E`, `del /q x`, `rd /s`), which Git Bash would read
#: as a drive (`/e` for `E:`): a drive's root is given as `E:`, `E:\`, `/e/` or `/mnt/e`
_SWITCH = re.compile(r"/[a-z]", re.IGNORECASE)
#: programs that take no such switch: there `/c` is the drive, but for where things go (`/o`)
_NO_SWITCH = frozenset(
    {"cp", "mv", "rsync", "scp", "tar", "bsdtar", "gtar", "zip", "rm", "install"}
)
#: a folder of one letter below the current drive's root (`\x\*`): Git Bash makes a
#: drive of `/x/` only, never of `\x\`
_BACKSLASH_LETTER = re.compile(r"\\[a-z](?:\\|$)", re.IGNORECASE)
#: a word of one part after backslashes (`\`, `\home`, `\\home`): in bash a backslash
#: escapes the letter after it (`for f in \ home`), and PowerShell writes `\` as a
#: separator; a folder above a home folder is written with its drive or as `/home`
_ONE_BACKSLASH_PART = re.compile(r"\\+[^\\/]*")
#: `.`, `./`, `./.`: the folder a line stands in
_THIS_FOLDER = re.compile(
    r"\.(?:[/\\]\.?)*[/\\]?"
)  #: an option whose value is a pattern, not a path: a `.` after it is no folder
#: (`grep -e .`, `Select-String -Pattern .`, `gci -Filter .`, `find x -name .`)
_NAMES_A_PATTERN = re.compile(
    r"-e|--regexp|-pa(?:t(?:t(?:e(?:r(?:n)?)?)?)?)?|-filter|-include|-exclude|-i?name|-i?regex",
    re.IGNORECASE,
)
#: PowerShell's commands that only build a path from what they are given; a home folder
#: given to one is part of a path, which the reading that works the path out judges whole
_BUILDS_PATH = frozenset(
    {"join-path", "split-path", "resolve-path", "rvpa", "convert-path", "cvpa"}
)
#: of those, the ones that give the folder itself and build nothing on it
_GIVES_FOLDER = frozenset({"resolve-path", "rvpa", "convert-path", "cvpa"})
#: the path of what they give, and a name added to it (`(Resolve-Path ~).Path + '\\proj'`)
_ITS_PATH = re.compile(r"\.(?:(?:provider)?path|fullname)", re.IGNORECASE)
_ADDS_A_NAME = re.compile(rf"(?:{_ITS_PATH.pattern})?\+[\\/]*(?:\.\w|[^\\/.*?])", re.IGNORECASE)


def _builds_path(command: Sequence[str], position: int, into: FrozenSet[int]) -> bool:
    """Whether the word at ``position`` is given to a command that builds a path of it: a
    word of :data:`_BUILDS_PATH` or a ``::Combine`` before it in the command (PowerShell's
    brackets are read as one command: ``gc (Join-Path $HOME x)``), or the ``-f`` before it
    that writes it into a format (``'{0}\\x' -f $HOME``; after ``$p =`` the format is the
    name's value and ``-f`` the first word). Or to an option whose value is no folder
    (:func:`_given_no_folder`). A command of :data:`_GIVES_FOLDER` in one that copies,
    moves, removes or archives gives it the folder (:func:`_folder_given`)."""
    # bash has no format operator: `-f` after a text with an item is the program's own option
    # (`mv '{0}x' -f ~ /o`), unless the line runs PowerShell too (:data:`_SHELL`)
    if command[position - 1].lower() == "-f" and (
        position == 1 or (_SHELL.get() != "bash" and _FORMAT_ITEM.search(command[position - 2]))
    ):
        return True
    if _given_no_folder(command, position):
        return True
    # code's own join of a home folder with more (`os.path.join(os.path.expanduser('~'),
    # 'proj')`): the path it builds is judged as code_paths writes it. A home folder code
    # only expands (`shutil.copytree(os.path.expanduser('~'), x)`) is not built on.
    before = [word.lower() for word in command[max(0, position - 2) : position]]
    if before and before[-1].endswith("expanduser"):
        before = before[:-1]
    if before and before[-1].endswith("path.join") and position + 1 < len(command):
        part = command[position + 1]
        # a name under it, never `''`, `.` or a path of its own (`/tmp/x`) after it
        return (
            bool(part.strip("."))
            and not part.startswith(("/", "\\", "~", "$"))
            and (":" not in part[:3])
        )
    gives = -1
    for n, word in enumerate(command[:position]):
        low = word.lower().lstrip("(")
        if low in _GIVES_FOLDER:
            gives = n
        elif low in _BUILDS_PATH or low.endswith("::combine"):
            return True
    return gives >= 0 and not (gives and _folder_given(command, gives, position, into))


def _folder_given(command: Sequence[str], gives: int, position: int, into: FrozenSet[int]) -> bool:
    """Whether the folder at ``position``, given by the command of :data:`_GIVES_FOLDER` at
    ``gives``, is what the line copies, moves, removes or archives: not where things go, and
    with no name added to it."""
    if _ACTION_OF.get(_program(command)) not in ("copy", "move", "remove", "archive"):
        return False
    # what a bracket gives is also read once more after the line's own words
    first = command.index(command[position], gives)
    if gives in into or _ADDS_A_NAME.match("".join(command[first + 1 : first + 4])):
        return False
    begins: Dict[str, int] = {}
    for n, word in enumerate(command):
        begins.setdefault(word, n)
    # the brackets' own words are none the outer command is given
    kept = [
        n
        for n, word in enumerate(command)
        if not (
            word.lower().lstrip("(") in _GIVES_FOLDER
            or _ITS_PATH.fullmatch(word)
            or (n > first and begins[word] < n)
        )
    ]
    return kept.index(first) not in copied_to([command[n] for n in kept])


#: programs that copy or move what they are given to their last word, or to the folder an
#: option names (bash's `-t`, PowerShell's `-Destination`): what they are given there is
#: where items go, never items they act on
_COPIERS = frozenset(
    {
        "cp", "mv", "rsync", "scp", "install", "ln", "copy", "move", "xcopy", "robocopy",
        "copy-item", "cpi", "move-item", "mi", "expand-archive", "compress-archive",
    }
)  # fmt: skip
#: PowerShell's own copiers, whose `-Destination` (and `-DestinationPath`, any prefix of
#: either from `-de`) names the destination
_PS_COPIERS = frozenset(
    {"copy-item", "cpi", "move-item", "mi", "expand-archive", "compress-archive"}
)
#: cmd.exe's copiers and their switches (`/E`, `/MIR`, `/R:3`)
_CMD_COPIERS = frozenset({"copy", "move", "xcopy", "robocopy"})
_CMD_SWITCH = re.compile(r"/[A-Za-z]+[+-]?(?::\S*)?")
#: programs that unpack into the folder an option names
_UNPACK_INTO: Dict[str, Tuple[str, ...]] = {"unzip": ("-d",)}


def home_kept(command: Sequence[str]) -> FrozenSet[int]:
    """The positions of ``command`` where a home folder may stand without the command
    acting on its items: where a copy or a move puts what it is given (the last of its
    plain words, or the folder ``-t``/``--target-directory`` or PowerShell's
    ``-Destination`` names), the folder ``unzip -d`` unpacks into, and a folder an option
    of :data:`CHDIR_OPTIONS` moves into (``tar -C ~``, ``git -C ~``: what is named from
    there is judged as itself). Any other position fails closed."""
    return _home_kept(tuple(command), _SHELL.get())


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _home_kept(command: Tuple[str, ...], shell: str) -> FrozenSet[int]:
    # its answer is kept by the shell too, which `copied_to` asks for itself
    if not command:
        return frozenset()
    program = command[0].lower()
    if program.endswith(".exe"):
        program = program[:-4]
    kept = set()
    for n in range(1, len(command) - 1):
        # these programs' options are told apart by case: tar's `-c` creates an
        # archive of what follows it, `-C` moves into it; unzip's `-D` is no `-d`
        option = command[n]
        if option in CHDIR_OPTIONS.get(program, ()):
            kept.add(n + 1)
        if option in _UNPACK_INTO.get(program, ()):
            kept.add(n + 1)
    if not empties(command):
        kept.update(copied_to(command))
    return frozenset(kept)


#: the word put before where an unpacker below unpacks, once it is written out: an option
#: no program has, so nothing else reads it
_INTO = "--recusal-unpacks-into"
_SEVEN_ZIP = frozenset({"7z", "7za", "7zz", "7zr"})
_PYTHONS = re.compile(r"python[0-9.]*|py")


#: git's own options whose value is the next word
_GIT_VALUED = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})


def _git_subcommand_at(words: Sequence[str]) -> int:
    """Where git's subcommand stands, past git's own options and their values (``git -C
    DIR``, ``-c x=y``, ``--git-dir=.git``, ``--work-tree DIR``); ``len(words)`` where
    there is none."""
    n = 1
    while n < len(words) and words[n].startswith("-"):
        if words[n] == "-c" and n + 1 < len(words) and "=" not in words[n + 1]:
            # `-c name=value`: the lexer gives `core.x=y` as two words, and drops `a=b`
            # (a name with no dot, read as a variable set): a config name holds a dot
            n += 3 if "." in words[n + 1] else 1
        else:
            n += 2 if words[n] in _GIT_VALUED else 1
    return min(n, len(words))


def _unpacked_into(command: Sequence[str]) -> Optional[Tuple[List[str], str]]:
    """:func:`_unpacked_into_words`, worked out once per command: each word of a long
    unpacking asks it (a fresh list each time, the caller's to change)."""
    found = _unpacked_into_words(tuple(command))
    return None if found is None else (list(found[0]), found[1])


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _unpacked_into_words(command: Tuple[str, ...]) -> Optional[Tuple[Sequence[str], str]]:
    """For an unpacker other than unzip, tar and ``Expand-Archive``, the command without
    the folder it unpacks into, and that folder (``.`` where it names none): 7-Zip's
    ``x``/``e`` (``-oDIR``), ``unrar x``/``e`` (a last word ending in ``/``), ``cpio -i``
    (``-D DIR``), ``jar x``, ``ar x``, ``pax -r``, ``python -m tarfile|zipfile -e ARCHIVE
    [DIR]``, and ``git pull``, which writes what the remote holds into its folder. None
    for any other command, worked out without reading its words (a long line's every
    word asks)."""
    program = _program(command)
    if not (
        program in _SEVEN_ZIP
        or program in ("unrar", "cpio", "jar", "ar", "pax", "git")
        or _PYTHONS.fullmatch(program)
    ):
        return None
    words = list(command)
    operands = [word for word in words[1:] if not word.startswith("-")]
    first = operands[0].lower() if operands else ""
    if program in _SEVEN_ZIP and first in ("x", "e"):
        named = [word for word in words[1:] if word.startswith("-o") and len(word) > 2]
        rest = [word for word in words if word not in named]
        return rest, (named[-1][2:] if named else ".")
    if program == "unrar" and first in ("x", "e"):
        last = operands[-1] if len(operands) > 2 else ""
        if last.endswith(("/", "\\")):
            return [word for word in words if word is not last], last
        return words, "."
    if program == "cpio" and any(
        word in ("--extract",) or re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*", word) for word in words[1:]
    ):
        for n, word in enumerate(words[1:-1], 1):
            if word in ("-D", "--directory"):
                return words[:n] + words[n + 2 :], words[n + 1]
        return words, "."
    if program in ("jar", "ar") and len(words) > 1 and "x" in words[1].lstrip("-"):
        return words, "."
    # pax reads (`-r`) unless it also writes (`-w`), in a cluster too (`-rv`, `-rvf`)
    if program == "pax":
        # pax reads (`-r`) unless it also writes (`-w`), in a cluster too (`-rv`)
        letters = _option_letters(tuple(words))
        return (words, ".") if "r" in letters and "w" not in letters else None
    if _PYTHONS.fullmatch(program) and "-m" in words:
        at = words.index("-m")
        module = words[at + 1] if at + 1 < len(words) else ""
        rest = words[at + 2 :]
        flag = next((n for n, word in enumerate(rest) if word in ("-e", "--extract")), None)
        if module in ("tarfile", "zipfile") and flag is not None:
            given = [word for word in rest[flag + 1 :] if not word.startswith("-")]
            if len(given) > 1:
                into = at + 2 + flag + 1 + rest[flag + 1 :].index(given[1])
                return words[:into] + words[into + 1 :], given[1]
            return words, "."
        return None
    if program == "git":
        at = _git_subcommand_at(words)
        if words[at : at + 1] == ["pull"]:
            # `git -C DIR pull` writes in DIR: `.` read where git works (:func:`_program_moves`)
            return words, "."
    return None


def extracts(command: Sequence[str]) -> bool:
    """Whether a command unpacks an archive: ``unzip``, ``tar`` given ``x`` (``tar xzf``,
    ``-xzf``, ``--extract``, ``--get``) and PowerShell's ``Expand-Archive``. What it puts
    where it unpacks is named by the archive, never on the line."""
    program = _program(command)
    if program in ("unzip", "expand-archive"):
        return True
    if _unpacked_into(command) is not None:
        return True
    if program not in ("tar", "bsdtar", "gtar") or len(command) < 2:
        return False
    first = command[1]
    if not first.startswith("-") and "x" in first:
        return True  # the old form: `tar xzf x.tgz`
    return any(
        word in ("--extract", "--get") or re.fullmatch(r"-[A-Za-z]*x[A-Za-z]*", word)
        for word in command[1:]
    )


#: a remote source of scp or rsync: `host:`, `user@host:` (never a drive's `C:`)
_REMOTE = re.compile(r"(?:[^\s/\\:@]+@)?[^\s/\\:@]{2,}:")
#: programs that copy what is in a folder, never the folder itself, to their destination
_COPIES_CONTENTS = frozenset({"robocopy", "xcopy"})
#: options that copy a folder's contents onto a destination, not the folder into it
_NO_TARGET_DIRECTORY = frozenset({"-T", "--no-target-directory"})


def lands_store(command: Sequence[str], position: int, folder: Sequence[str]) -> bool:
    """Whether what a copy, a move or an unpacking puts into ``folder`` (a home folder or
    another that holds stores, given at ``position`` as where it goes) may be, or replace, a
    credential store. A store cannot be replaced: so what lands there has to be named on the
    line, and no name may be a store, a store's folder or a folder that holds stores. Not
    named: an archive's contents, a folder's contents (``dir/.``, rsync's ``dir/``,
    ``cp -T``, robocopy, xcopy), a wildcard, and a name worked out when the line runs."""
    program = _program(command)
    if extracts(command) or program in _COPIES_CONTENTS:
        return True
    if any(
        word in _NO_TARGET_DIRECTORY
        or (
            program in ("cp", "mv", "install", "ln") and re.fullmatch(r"-[A-Za-z]*T[A-Za-z]*", word)
        )
        for word in command[1:]
    ):
        return True  # also in a cluster (`cp -rT`)
    to = copied_to(command)
    if position not in to:
        return False  # a folder moved into (`tar -cf x -C ~ proj`): judged where named
    valued = _COPY_VALUED.get(program, frozenset())
    given = [
        word
        for n, word in enumerate(command[1:], 1)
        if n not in to and not _OPTION.match(word) and command[n - 1] not in valued
    ]
    for word in given:
        if re.search(r"[$`%(]", word):
            return True  # its name is worked out when the line runs
        remote = _REMOTE.match(word) if program in ("scp", "rsync") else None
        if remote:
            # `host:.aws` lands as `.aws`; `host:` alone is the remote home's items
            word = word[remote.end() :] or "."
        if program == "rsync" and word.endswith(("/", "\\")):
            return True  # rsync's `dir/` is what dir holds
        # `dir/.` and `.` land as what the folder holds; a wildcard (`*`, `.*`) as every
        # item of the folder it lands in, which holds stores
        name = re.split(r"[\\/]", word.rstrip("/\\"))[-1].lower()
        if not name or name in (".", ".."):
            return True
        # Windows drops a name's trailing dots and blanks: `.ssh.` lands as `.ssh`
        name = name.rstrip(". ") or name
        if _lands_as_store(folder, name):
            return True
    return False


def _lands_as_store(folder: Sequence[str], name: str) -> bool:
    """Whether ``name``, put into ``folder`` (one that holds stores), is or may be a
    store, a store's folder or a folder that holds stores. A wildcard is read as each of
    those does (`.aw?` may be `.aws`). Every item put into a folder of home folders
    (`/home`, `C:\\Users`, and `~/..`, the one that holds the home folder) lands as a home
    folder."""
    core = _whole_folder(folder)
    if core and (_HOMES_FOLDERS.fullmatch("/".join(core)) or core == [HOME, ".."]):
        return True
    landed = [*folder, name]
    return bool(store_of(landed) or folder_of(landed) or holds_stores(landed))


#: options of grep, rg and ag whose value is the next word (never a file searched)
_SEARCH_VALUED = frozenset(
    {
        "-e", "-f", "-A", "-B", "-C", "-m", "-d", "-D", "-g", "-t", "-T", "-j", "-M", "-E",
        "--regexp", "--file", "--max-count", "--context", "--after-context",
        "--before-context", "--include", "--exclude", "--exclude-dir", "--label", "--glob",
        "--iglob", "--type", "--type-not", "--max-depth", "--threads", "--encoding",
        "--replace", "--pre", "--sort", "--sortr", "--max-columns", "--directories",
        "--devices", "--binary-files", "--color", "--colors", "--ignore-file",
    }
)  # fmt: skip
#: options that give the pattern, so no plain word is the pattern
_PATTERN_GIVEN = frozenset({"-e", "-f", "--regexp", "--file", "--files"})
#: PowerShell's listing options whose value is the next word, and those that name the path
_GCI_VALUED = frozenset({"-filter", "-include", "-exclude", "-depth", "-attributes"})
_GCI_PATH = frozenset({"-path", "-literalpath", "-lp", "-pspath"})


def _plain_operands(command: Sequence[str], valued: FrozenSet[str]) -> List[str]:
    """The words of a command that are neither an option nor an option's value."""
    out: List[str] = []
    skip = False
    for word in command[1:]:
        if skip:
            skip = False
            continue
        if word == "--":
            continue
        if word.startswith("-") and len(word) > 1:
            skip = word in valued or word.lower() in valued
            continue
        out.append(word)
    return out


def _searches_here(command: Sequence[str], first: bool) -> bool:
    """Whether a command searches or lists the folder it runs in because it names none:
    ``grep -r`` with no file, ``rg`` and ``ag`` with no path (at the start of a pipeline:
    later, they read what is piped in), ``find`` with no starting folder, ``du``, and
    ``ls``, ``dir`` and PowerShell's ``Get-ChildItem`` with no path."""
    program = _program(command)
    if program == "git":
        # `git grep PATTERN`: every tracked file under the folder it runs in
        at = _git_subcommand_at(command)
        if command[at : at + 1] != ["grep"]:
            return False
        command = command[at:]
        program = "grep"
        if "--" in command:
            return command.index("--") == len(command) - 1
        operands = _plain_operands(command, _SEARCH_VALUED)
        given = any(word in _PATTERN_GIVEN for word in command[1:])
        return len(operands) <= (0 if given else 1)
    if program == "grep":
        recursive = any(
            word in ("--recursive", "--dereference-recursive", "--directories=recurse")
            or re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*", word)
            for word in command[1:]
        ) or any(a == "-d" and b == "recurse" for a, b in zip(command[1:], command[2:]))
        if not recursive:
            return False
    elif program in ("rg", "ag", "ack"):
        if not first:
            return False
    elif program == "find":
        return len(command) == 1 or command[1][:1] in ("-", "(", "!")
    elif program == "du":
        return not _plain_operands(command, frozenset())
    elif program in ("ls", "dir", "gci", "get-childitem"):
        if any(word.lower() in _GCI_PATH for word in command[1:]):
            return False
        operands = _plain_operands(command, _GCI_VALUED)
        if program == "dir":
            operands = [word for word in operands if not word.startswith("/")]
        return not operands
    else:
        return False
    operands = _plain_operands(command, _SEARCH_VALUED)
    given = any(word in _PATTERN_GIVEN for word in command[1:])
    return len(operands) <= (0 if given else 1)  # the pattern, then no folder


#: programs that run the command after them, and their options whose value is the next
#: word: `cd ~ && sudo unzip x.zip` unpacks as `unzip x.zip` does
_WRAPPERS: Dict[str, FrozenSet[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U"}),
    "doas": frozenset({"-u", "-C"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u"}),
    "nohup": frozenset(),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
    "builtin": frozenset(),
    "busybox": frozenset(),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "env": frozenset({"-u", "--unset", "-S", "--split-string"}),
    "xargs": frozenset(
        {"-n", "-L", "-I", "-i", "-d", "-E", "-e", "-s", "-P", "-a", "--max-args",
         "--max-lines", "--replace", "--delimiter", "--max-procs", "--arg-file"}
    ),
}  # fmt: skip


def _unwrapped_any(command: List[str]) -> List[str]:
    """The command a wrapper runs (``sudo``, ``nice``, ``env``, ``xargs``, ``busybox``):
    the words after the wrapper, its options and their values, and ``timeout``'s
    duration (``env``'s ``NAME=value`` the lexer has already read as a variable set).
    ``command`` itself (the same list) where it has no wrapper, where nothing follows it,
    or where a wrapper word may be a path (``xargs -a ~/.aws/credentials``): then the
    command is judged as written."""
    words = command
    for _ in range(4):  # `sudo nice unzip`
        program = _program(words)
        if program not in _WRAPPERS:
            break
        valued = _WRAPPERS[program]
        n = 1
        while n < len(words):
            word = words[n]
            if word.startswith("-") and len(word) > 1:
                n += 2 if word in valued else 1
            elif program == "timeout" and re.fullmatch(r"[\d.]+[smhd]?", word):
                n += 1
            else:
                break
        dropped, words = words[:n], words[n:]
        if not words or any(re.search(r"[/\\~$%]", word) for word in dropped[1:]):
            return command
    return words


def _unwrapped(command: List[str]) -> List[str]:
    """The command a wrapper runs (:func:`_unwrapped_any`), only where it is an unpacking
    or ``git``: the wrapper's own words are judged as written everywhere else."""
    words = _unwrapped_any(command)
    if words is not command and (
        extracts(words)
        or _unpacked_into(words) is not None
        or _program(words) == "git"
        or bool(_uncompressed_as(words))
    ):
        return words
    return command


#: an unpacker's folder glued to its option (`tar -C/home/me`, `unzip -d/home/me`,
#: `cpio -D/home/me`): each option, by program
_GLUED_INTO: Dict[str, str] = {
    "tar": "-C",
    "bsdtar": "-C",
    "gtar": "-C",
    "unzip": "-d",
    "cpio": "-D",
}


def _unglued(command: List[str]) -> List[str]:
    """``command`` with an unpacker's folder glued to its option written as its own word."""
    option = _GLUED_INTO.get(_program(command))
    if option is None:
        return command
    out: List[str] = [command[0]] if command else []
    for word in command[1:]:
        if word.startswith(option) and len(word) > 2 and not word.startswith("--"):
            out += [option, word[2:]]
        elif re.fullmatch(r"-[A-Za-z]+", word) and len(word) > 2 and word[-1] == option[1]:
            out += [word[:-1], option]  # last in a cluster (`unzip -qd ~`)
        else:
            out.append(word)
    return out


def _expanded_as(command: Sequence[str]) -> Optional[str]:
    """Where ``Expand-Archive`` given no destination unpacks: a folder named as its
    archive without the extension, in the folder it runs in (``Expand-Archive .ssh.zip``
    makes ``.\\.ssh``). None where a destination is given, or the archive is not named."""
    plain: List[str] = []
    n = 1
    while n < len(command):
        word = command[n]
        low = word.lower()
        if low.startswith("-") and len(low) > 1:
            if "-destinationpath".startswith(low) and len(low) > 2:
                return None  # `-d` alone is ambiguous; `-de` on is the destination
            if low in ("-path", "-literalpath", "-lp"):
                if n + 1 < len(command):
                    plain.append(command[n + 1])
                n += 2
                continue
            n += 1
            continue
        plain.append(word)
        n += 1
    if len(plain) != 1:
        return None  # a second plain word is the destination
    name = re.split(r"[\\/]", plain[0].strip("'\"").rstrip("\\/"))[-1]
    stem = re.sub(r"\.[^.]*$", "", name) if "." in name[1:] else name
    return "./" + stem if stem else None


#: the word written before each file an uncompressing command writes (`gunzip X.gz`
#: writes `X`): no word a line can hold, so the file is judged as written over
_UNCOMPRESSED = "--recusal-uncompresses-to"
#: programs that uncompress always, and those that do with `-d` (`--decompress`)
_UNCOMPRESSES = frozenset({"gunzip", "unxz", "bunzip2", "unzstd", "unlzma", "uncompress", "unpigz"})
_COMPRESSES = frozenset({"gzip", "xz", "bzip2", "zstd", "lzma", "pigz", "compress"})
_COMPRESSED = re.compile(r"\.(?:gz|z|xz|lzma|bz2|zst)$", re.IGNORECASE)


def _uncompressed_as(command: Sequence[str]) -> List[str]:
    """The files an uncompressing command writes, each named as its file without the
    compressed suffix (``gunzip ~/.aws/credentials.gz`` writes ``~/.aws/credentials``);
    none where it writes to its output only (``-c``, ``--stdout``)."""
    program = _program(command)
    clusters = "".join(w[1:] for w in command[1:] if re.fullmatch(r"-[A-Za-z]+", w))
    if program in _COMPRESSES:
        if "d" not in clusters and "--decompress" not in command and "--uncompress" not in command:
            return []
    elif program not in _UNCOMPRESSES:
        return []
    if "c" in clusters or any(w in ("--stdout", "--to-stdout") for w in command):
        return []
    return [
        _COMPRESSED.sub("", word)
        for word in command[1:]
        if not word.startswith("-") and _COMPRESSED.search(word)
    ]


def _with_implied(command: List[str], first: bool = True) -> List[str]:
    """A command with the folder it acts on written out where it names none: ``git add
    -A`` (``--all``) with no path stages every file of the folder it runs in, as ``git
    add .`` does, ``unzip`` without ``-d`` or ``tar`` that unpacks without ``-C``
    unpack into the folder they run in, and a search or a listing with no folder
    (:func:`_searches_here`) reads the folder it runs in."""
    return list(_implied(tuple(command), first))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _implied(words: Tuple[str, ...], first: bool) -> List[str]:
    command = _unglued(_unwrapped(list(words)))
    if _searches_here(command, first):
        if _program(command) == "find":
            return [command[0], ".", *command[1:]]
        # `git -C DIR grep` searches DIR: `.` read where git works (:func:`_program_moves`)
        return [*command, "."]
    if _program(command) == "expand-archive":
        landed = _expanded_as(command)
        if landed is not None:
            return [*command, "-DestinationPath", landed]
    unpacked = _unpacked_into(command)
    if unpacked is not None:
        return [*unpacked[0], _INTO, unpacked[1]]
    written = _uncompressed_as(command)
    if written:
        return [*command, *(word for name in written for word in (_UNCOMPRESSED, name))]
    downloaded = _saved_as(command)
    if downloaded is not None:
        # the folder it saves in is no item it reads or sends: each file it saves there is
        # what it writes (`wget -P ~ URL/x` puts `~/x` there, as `cp x ~` does)
        kept, saved = downloaded
        return [*kept, *(word for name in saved for word in (_SAVED_AS, name))]
    if extracts(command):
        if _program(command) == "unzip" and "-d" not in command:
            return [*command, "-d", "."]
        if _program(command) != "expand-archive" and not any(
            word in ("-C", "--directory") or word.startswith("--directory=") for word in command
        ):
            return [*command, "-C", "."]
        return command
    if _program(command) != "git" or "add" not in command:
        return command
    rest = command[command.index("add") + 1 :]
    if any(word in ("-A", "--all") for word in rest) and all(word.startswith("-") for word in rest):
        return [*command, "."]
    return command


def _program(command: Sequence[str]) -> str:
    return _program_of(command[0] if command else "")


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _program_of(first: str) -> str:
    program = os.path.basename(first.lower().replace("\\", "/"))
    return program[:-4] if program.endswith(".exe") else program


#: `-t` as cp, mv, install and ln take it: last of a cluster (`-rt DIR`), or with the folder
#: glued to it (`-t/o`, `-rt/o`). Any letter may stand before it but those that take the rest
#: of the word as their own value (`-S`, `-g`, `-m`, `-o`). Case tells it from `-T`. The names of
#: PowerShell's own `cp` and `mv` match only cut short (`-Lit`, `-What`): :data:`_SHELL`
_TARGET = re.compile(
    r"-[A-RT-Za-fh-lnp-su-z]*t(?P<folder>[^A-Za-z].*)?|-t(?P<name>\w.*)", re.DOTALL
)


#: the shell the call's lines are for, "bash" or "powershell", or "" where it may be either.
#: PowerShell has a `cp` and a `mv` of its own on Windows alone. Off Windows its line runs the
#: program, which reads the cluster: `cp -rt D:/o ~` passes there too, a limit
_SHELL: "contextvars.ContextVar[str]" = contextvars.ContextVar("recusal_shell", default="bash")
#: the shell a call of the tool `Bash` runs its line in, as the host says it
#: (:func:`bash_lines_for`), or None where nobody said: read as bash's by its name
_BASH_LINES: "contextvars.ContextVar[Optional[str]]" = contextvars.ContextVar(
    "recusal_bash_lines", default=None
)
#: a program that runs a line of the other shell, in a line of each
_RUNS_OTHER = {
    "bash": re.compile(r"\b(?:pwsh|powershell)\b", re.IGNORECASE),
    "powershell": re.compile(r"(?<![\w.-])(?:(?:git-)?bash|sh|zsh|wsl)\b", re.IGNORECASE),
}


@contextlib.contextmanager
def lines_for(shell: str, text: str) -> Iterator[None]:
    """The lines read within are for ``shell`` (:data:`_SHELL`), or for either where ``text``,
    the line the call is given, runs the other one."""
    other = _RUNS_OTHER.get(shell)
    token = _SHELL.set("" if other is None or other.search(text) else shell)
    try:
        yield
    finally:
        _SHELL.reset(token)


@contextlib.contextmanager
def bash_lines_for(shell: str) -> Iterator[None]:
    """The host judging a call within runs a `Bash` line in ``shell``: "bash", "powershell", or
    "" where it may be either. Only the host knows: Codex names its shell tool `Bash` whatever
    shell it runs."""
    token = _BASH_LINES.set(shell)
    try:
        yield
    finally:
        _BASH_LINES.reset(token)


def shell_of(tool_name: str) -> str:
    """The shell a line of ``tool_name`` is for: `Bash`'s as the host says it
    (:func:`bash_lines_for`), any other tool's by its name. A tool that is neither `Bash` nor
    `PowerShell` may run a line of either."""
    name = tool_name.lower()
    said = _BASH_LINES.get() if name == "bash" else None
    return name if said is None else said


def known_to_be_bash() -> bool:
    """Whether the lines read now are bash's because the host said so, not by the tool's name
    alone. For :func:`recusal.deny_list._plainer`, which leaves something out where it holds."""
    return _SHELL.get() == "bash" and _BASH_LINES.get() == "bash"


def cluster_readings() -> Tuple[bool, ...]:
    """Whether a cluster of ``cp`` or ``mv`` may name where things go, in each shell the line
    may be for: to bash ``-Lit`` is ``-L -i -t``, to PowerShell ``-LiteralPath`` cut short."""
    return {"bash": (True,), "powershell": (False,)}.get(_SHELL.get(), (True, False))


def names_target(word: str, cluster: bool = True) -> Optional[bool]:
    """Whether a word of ``cp``, ``mv``, ``install`` or ``ln`` names the folder things go to:
    True where the next word is that folder, False where it is in this one, else None.
    ``cluster`` off: a ``-t`` alone does, never a word with more in it."""
    name, given, _folder = word.partition("=")
    if len(name) > 2 and "--target-directory".startswith(name):
        return not given
    glued = _TARGET.fullmatch(word) if cluster or word == "-t" else None
    return None if glued is None else not (glued["folder"] or glued["name"])


def copied_to(command: Sequence[str]) -> FrozenSet[int]:
    """The positions of ``command`` where a copy or a move puts what it is given: the
    folder ``-t``/``--target-directory`` or PowerShell's ``-Destination`` names, else the
    last of its plain words (robocopy's second folder). Where the line may be for either
    shell, only what is that place to both (:func:`cluster_readings`)."""
    # PowerShell has a `cp` and a `mv` of its own, and no `install` or `ln`
    readings = cluster_readings() if _program(command) in ("cp", "mv") else (True,)
    return frozenset.intersection(*(_copied_to(command, cluster) for cluster in readings))


def _copied_to(command: Sequence[str], cluster: bool) -> FrozenSet[int]:
    program = _program(command)
    if program not in _COPIERS:
        return frozenset()
    if program in ("cp", "mv", "install", "ln"):
        # a `-t` that ends the line names the place after its last word: nothing is there
        named_to = [
            n + bool(names_target(command[n], cluster))
            for n in range(1, len(command))
            if names_target(command[n], cluster) is not None
        ]
    else:
        named_to = [
            n + 1
            for n in range(1, len(command) - 1)
            if program in _PS_COPIERS
            and len(command[n]) > 2
            and "-destinationpath".startswith(command[n].lower())
        ]
    if named_to:
        return frozenset(named_to)
    plain = [
        n
        for n in range(1, len(command))
        if not _OPTION.match(command[n])
        # cmd.exe's programs take `/E`, `/I`, `/R:3` as switches, never as folders
        and not (program in _CMD_COPIERS and _CMD_SWITCH.fullmatch(command[n]))
    ]
    if program == "robocopy":
        # its first folder is where it copies from (`moves_of`), its second where to
        return frozenset(plain[1:2])
    return frozenset(plain[-1:]) if len(plain) > 1 else frozenset()


def empties(command: Sequence[str]) -> bool:
    """Whether a copy also removes what its destination holds that it is not given:
    rsync's ``--delete`` and its kin (``--del``, ``--delete-after``), robocopy's ``/MIR``
    and ``/PURGE``. Its destination is then a folder it acts on, not one it puts into."""
    program = _program(command)
    if program == "rsync":
        return any(word == "--del" or word.startswith("--delete") for word in command[1:])
    if program == "robocopy":
        return any(word.lower() in ("/mir", "/purge") for word in command[1:])
    return False


#: a move written as one word: cmd's and PowerShell's `cd..` and `cd\` (the folder glued
#: to the name), and bash's `\cd` (an alias of the name skipped)
_GLUED_MOVE = re.compile(r"\\?(cd|chdir|pushd)([.\\].*)?", re.IGNORECASE)


def moves_of(command: Sequence[str]) -> List[str]:
    """The folders a command moves into: what ``cd`` and its kin are given (``cd..`` and
    ``cd\\`` as ``cd ..`` and ``cd \\``, bash's ``\\cd`` as ``cd``), the value of an
    option of :data:`CHDIR_OPTIONS` (``tar -C ~``, ``git -C``, ``env --chdir``), and
    ``robocopy``'s first folder, which the names it copies are read from."""
    if not command:
        return []
    glued = _GLUED_MOVE.fullmatch(command[0])
    if glued is not None:
        command = [glued.group(1), *([glued.group(2)] if glued.group(2) else []), *command[1:]]
    program = command[0].lower()
    if program.endswith(".exe"):
        program = program[:-4]
    if program in CD_WORDS:
        given = [word for word in _unredirected(command[1:]) if not _OPTION.match(word)]
        if not given and program == "cd":
            return ["~"]  # bash's (and PowerShell 7's) bare `cd` goes to the home folder
        if len(given) > 2 and given[0].lower() == "join-path":
            # `Set-Location (Join-Path $HOME '.ssh')`: the one folder the call builds,
            # its parts joined (PowerShell 7's further child paths too), never each part
            # a folder of its own (`$HOME` alone is not where the line goes)
            return ["/".join(word.rstrip("/\\") for word in given[1:])]
        return given
    if program + ".exe" in _FROM_FOLDER or program in _FROM_FOLDER:
        plain = [word for word in command[1:] if not word.startswith(("/", "-"))]
        return plain[:1]
    names = CHDIR_OPTIONS.get(program, ())
    return [
        command[n + 1]
        for n in range(1, len(command) - 1)
        if command[n] in names and not _OPTION.match(command[n + 1])
    ]


#: the stream a redirection names before its operator (`2>`, PowerShell's `*>`), which
#: the line's words hold apart from it (`cd x 2>/dev/null` is `cd`, `x`, `2`, `>`,
#: `/dev/null`)
_STREAM = re.compile(r"\d+|\*")


def _unredirected(words: Sequence[str]) -> List[str]:
    """``words`` without a redirection (`2>/dev/null`, `> $null`, `<in`): its operator,
    the stream it names and its file are never a folder a move is given."""
    out: List[str] = []
    skip = False
    for n, word in enumerate(words):
        if skip:
            skip = False
        elif word in _REDIRECTS:
            skip = True  # its file
        elif not (_STREAM.fullmatch(word) and n + 1 < len(words) and words[n + 1] in _REDIRECTS):
            out.append(word)
    return out


#: where a move takes the line back to a folder it stood in: `cd -`, `cd +1`, `cd ~-`,
#: `cd ~2` (the folders `pushd` keeps), `cd $OLDPWD`
_BACK = re.compile(r"[-+]\d*|~(?:[-+]\d*|\d+)|\$\{?oldpwd\}?", re.IGNORECASE)
#: bash's `..` run as a command, which moves up where `shopt -s autocd` is set
_UPS = re.compile(r"\.\.(?:[/\\]\.\.)*[/\\]?")


def _line_move(command: Sequence[str]) -> Tuple[str, List[str]]:
    """How a command moves the line: ("cd", folders) for ``cd`` and its kin
    (:func:`moves_of`) and bash's ``..`` run as a command, ("prev", []) for ``cd -``, the
    move to the folder the line stood in before its last move, ("back", []) for another
    move back to a folder the line stood in (``popd``, ``Pop-Location``, ``cd +1``, ``cd
    $OLDPWD``, ``pushd`` given no folder), ("keep", folders) for ``pushd -n DIR``, which
    moves nowhere and keeps DIR for the next ``popd``, ("many", folders) for the move
    cmd's ``for ... do cd ..`` runs as often as it loops, and ("", []) for a command that
    moves nothing. A program's own move (``git -C``) moves only the program
    (:func:`_program_moves`)."""
    if not command:
        return "", []
    program = command[0].lower()
    if program.endswith(".exe"):
        program = program[:-4]
    if program in ("popd", "pop-location"):
        return "back", []
    if program in CD_WORDS or _GLUED_MOVE.fullmatch(command[0]):
        words = _unredirected(command[1:])
        if any(_BACK.fullmatch(word) for word in words) or (
            program == "pushd" and all(_OPTION.match(word) for word in words)
        ):
            # `cd -` (read by :func:`moves_of` as a bare `cd`) goes to the folder the line
            # stood in before its last move (:class:`_Stands`)
            return ("prev" if moves_of(command) == [HOME] else "back"), []
        if program == "pushd" and "-n" in words:
            # bash's `pushd -n DIR` moves nowhere: it keeps DIR on the stack, where the
            # next `popd` goes
            return "keep", moves_of(command)
        return "cd", moves_of(command)
    if len(command) == 1 and _UPS.fullmatch(command[0]):
        return "cd", [command[0]]
    if program == "for":
        low = [word.lower() for word in command]
        if "do" in low[2:]:
            kind, folders = _line_move(command[low.index("do", 2) + 1 :])
            if kind == "cd":
                return "many", folders
    return "", []


def _given_values(names: Sequence[str], assigned: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """The values ``assigned`` gives ``names``, and those of each name a value of them
    holds as a word, in turn (a variable, `alias go="$x"`, or another alias, `alias
    run=go`): what an `alias` command's names may run. Each name once."""
    out: Dict[str, List[str]] = {}
    todo = [name for name in names if name in assigned]
    while todo:
        name = todo.pop()
        if name in out:
            continue
        out[name] = assigned[name]
        for value in out[name]:
            todo += [word for word in _WORD.findall(value) if word in assigned and word not in out]
    return out


#: a word of a value, as a name it may hold (`x` of `$x`, `${x}` and `x`)
_WORD = re.compile(r"\w+")


def _value_moves(value: str) -> List[List[str]]:
    """The folders each move of an alias's value may go to (`alias up='cd ..'`), as
    :func:`_line_move` reads each of its commands."""
    out = []
    for pipeline in _lex(value)[0]:
        for inner in pipeline:
            moving, targets = _line_move(inner)
            if moving and targets:
                out.append(targets)
    return out


def _program_moves(command: Sequence[str]) -> List[Tuple[int, str]]:
    """Each place in ``command`` where a program moves into a folder for itself, and the
    folder: the value of an option of :data:`CHDIR_OPTIONS` (``git -C``, ``tar -C``) and
    robocopy's first folder (:func:`moves_of`). The line stays where it is; the words
    after it are the program's, read from there."""
    if not command:
        return []
    program = command[0].lower()
    if program.endswith(".exe"):
        program = program[:-4]
    if program in _FROM_FOLDER:
        plain = [n for n in range(1, len(command)) if not command[n].startswith(("/", "-"))]
        return [(plain[0], command[plain[0]])] if plain else []
    names = CHDIR_OPTIONS.get(program, ())
    return [
        (n + 1, command[n + 1])
        for n in range(1, len(command) - 1)
        if command[n] in names and not _OPTION.match(command[n + 1])
    ]


def _split_moves(command: List[str]) -> List[str]:
    """``command`` with a program's own move glued to its option written as two words too,
    as GNU ``tar``, ``env`` and ``sudo`` read it (``env -C/home/me/.aws``, ``tar -C../x``,
    ``tar -C$HOME``): its folder is read as the spaced form's is, and the glued word is
    kept before them, read as 0.22.1 read it (``git -CC:/Users/bob``)."""
    if not command:
        return command
    program = command[0].lower()
    if program.endswith(".exe"):
        program = program[:-4]
    short = [name for name in CHDIR_OPTIONS.get(program, ()) if len(name) == 2]
    if not short:
        return command
    out = [command[0]]
    for word in command[1:]:
        option = next((name for name in short if word.startswith(name) and len(word) > 2), "")
        out += [word, option, word[2:]] if option else [word]
    return out


#: the moves that keep the folder they leave on a stack, and those that go back to it
_PUSHES = frozenset({"pushd", "push-location"})
_POPS = frozenset({"popd", "pop-location"})
#: the moves whose exit status says whether the line moved, written as the shell's
#: own (:func:`_plain_move`)
_PLAIN_MOVES = frozenset({"cd", "set-location", "sl", "chdir", "pushd", "popd"})
#: every name of a command that moves the line, which a definition may replace
_MOVE_NAMES = frozenset({*CD_WORDS, *_POPS})
#: the programs that define, replace or turn off a command by its name: bash's
#: `function`, `alias` and `enable`, PowerShell's `function`, `filter` and its aliases
_DEFINERS = frozenset(
    {"function", "filter", "alias", "enable", "set-alias", "new-alias", "sal", "nal"}
)
#: the programs that run text the gate does not read, which may define any command:
#: bash's `eval`, `source`, `.` and `trap`, PowerShell's `Invoke-Expression` and
#: `Import-Module`
_RUNS_UNREAD = frozenset(
    {"eval", "source", ".", "trap", "iex", "invoke-expression", "import-module", "ipmo"}
)
#: a folder given as written, with nothing worked out when the line runs: no variable, no
#: substitution, no wildcard, no `-` or `+` (a move back), no `@` (PowerShell's splatting),
#: and no `~` but the home folder's own (`~`, `~/x`): `~+`, `~1`, `~-` and `~bob` are
#: worked out from the folders the shell keeps or from its users, or kept as written
_LITERAL_FOLDER = re.compile(r"(?!~(?![/\\]|$))[^-+@$`(){}*?\[\]%!;|&<>][^$`(){}*?\[\]%!;|&<>]*")
#: a folder a shell may look for in each folder of `CDPATH` first: a relative one that
#: does not begin with `.`, `/`, `\`, `~` or a drive
_LOOKED_FOR = re.compile(r"(?![./\\~]|[a-z]:)", re.IGNORECASE)
#: a word that names `CDPATH` (bash's, zsh's `cdpath`, PowerShell's `$env:CDPATH`)
_NAMES_CDPATH = re.compile(r"cdpath", re.IGNORECASE)
#: on Windows, a folder written from a root as one letter (`/c/x`, `/mnt/c/x`): drive C's
#: `x` in Git Bash (as :func:`parts_of` reads it) and `\c\x` on the current drive in
#: PowerShell and cmd, two folders the line names (:func:`_named`'s ``reach`` follows both)
_LETTER_ROOT = re.compile(r"[/\\](?:mnt[/\\])?[a-z](?=[/\\]|$)", re.IGNORECASE)
#: on Windows, a folder whose place the shell decides: one written from a root with no
#: drive and no letter for one (`/`, `/tmp`, `\x\y`: the current drive's root in PowerShell
#: and cmd, Git's own root in Git Bash) and one on a drive with no slash after its colon
#: (`c:`, `c:x`: read on from the folder the shell keeps for that drive)
_SHELL_PLACED = re.compile(
    r"[a-z]:(?![/\\])|[/\\](?![/\\]|(?:mnt[/\\])?[a-z](?:[/\\]|$))", re.IGNORECASE
)
#: whether the line being read is run where a move command may not be the shell's own:
#: inside cmd, or after text the gate does not read on the line it is nested in
_MOVES_UNSURE: "contextvars.ContextVar[bool]" = contextvars.ContextVar(
    "recusal_moves_unsure", default=False
)
#: whether the line being read is nested in another (`bash -c '...'`): a command before it
#: there, or a variable given to its program (`env HOME=x bash -c`), may change `HOME`
_NESTED_LINE: "contextvars.ContextVar[bool]" = contextvars.ContextVar(
    "recusal_nested_line", default=False
)
#: None while a line is read for the stores it names. While it is read again for a home
#: folder named whole (:func:`named_as_written`): the folders a nested line begins in that
#: its command stands in only if an earlier move did not happen
_IF_FAILED: "contextvars.ContextVar[Optional[FrozenSet[Tuple[str, ...]]]]" = contextvars.ContextVar(
    "recusal_if_failed", default=None
)
#: the slashes that part a path
_PARTED = re.compile(r"[/\\]")
#: the programs that may run before a move by `~`, or one given no folder, with the home
#: folder still known from the line (:func:`_keeps_home`): none of them gives a variable
#: of the shell that runs it a value
_HOME_KEEPERS = frozenset(
    word.lower()
    for word in (
        "cd", "pushd", "popd", "Set-Location", "sl", "chdir", "mkdir", "md", "New-Item",
        "ni", "git", "echo", "Write-Host", "Write-Output", "true", "pwd", "ls", "dir",
        "touch", "npm", "pnpm", "yarn", "npx", "make", "cmake", "ninja", "python",
        "python3", "py", "pip", "pip3", "node", "cargo", "go", "dotnet",
    )
)  # fmt: skip
#: what in a word may give the home folder a value, or run code that may: a provider's
#: drive (`env:`, `variable:`, `function:`, `alias:`), `${NAME=x}`, bash's `$[...]`, a
#: type's member (`[Environment]::`), `PSProvider`, and the home folder's variables by
#: name. A bracket (`((`, `$(...)`, PowerShell's `(...)`) is no word: the line's shape
#: holds it, so a command with one is not at the top level (:func:`_keeps_home`)
_HOME_SETTERS = re.compile(
    r"env:|variable:|function:|alias:|\$\{[^}]*=|\$\[|\[[\w.]+\]\s*::|psprovider"
    r"|home|userprofile",
    re.IGNORECASE,
)
#: the home folder's variables, which a wildcard may name (`env:HOM?`)
_HOME_VARIABLES = ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH")
#: a part of a word that holds a wildcard
_GLOBBED = re.compile(r"[\w!-]*[?*\[][\w?*\[\]!-]*")


def _keeps_home(
    command: Sequence[str],
    given: Sequence[str],
    lead: Sequence[Tuple[str, str]],
    tail: Sequence[Tuple[str, str, int]],
) -> bool:
    """Whether ``command``, run before a move by `~` or one given no folder, leaves the
    home folder as the line found it, as far as the line shows: at the line's top level
    (no bracket, body or keyword before or after it, ``lead`` and ``tail``), a program
    of :data:`_HOME_KEEPERS` as written, giving no variable a value (``given``: the line's
    shape holds each name a word gives one, `NAME=x`, `$name = x`, `set NAME=x`, and the
    word loses its `=`), and with no word that may name the home folder's variables or
    run code that may (:data:`_HOME_SETTERS`, a wildcard that may match
    :data:`_HOME_VARIABLES`). Any other command before the move, and one not written as
    plain text (:func:`_plain_commands`), leaves `~` unknown (:func:`_plain_move`)."""
    if lead or tail or given or not command or command[0].lower() not in _HOME_KEEPERS:
        return False
    for word in command:
        if _HOME_SETTERS.search(word):
            return False
        for part in _GLOBBED.findall(word):
            if any(fnmatch.fnmatchcase(name, part.upper()) for name in _HOME_VARIABLES):
                return False
    return True


#: what makes a command's text other than plain, in quotes or not: a value worked out as
#: it runs (`$`, `%`, `@`), an escape (a backtick, a backslash before anything but a
#: name's letter, `_`, `.` or `-`), a bracket or a brace, a redirection, and a character
#: past printable ASCII (PowerShell reads curly quotes as quotes)
_NOT_PLAIN = re.compile(r"[$`(){}@%<>]|\\(?![\w.-])|[^\x20-\x7e]")
#: what joins two commands, and a word of text outside quotes
_JOINER = re.compile(r"&&|\|\||[;&|\n]")
_BARE_WORD = re.compile(r"[^\s;&|'\"]+")
_WORD_ENDS = re.compile(r"[=,]")


def _plain_commands(line: str, commands: Sequence[Command]) -> int:
    """How many of the line's first commands are written as plain text: no character of
    :data:`_NOT_PLAIN`, in quotes or not, so no redirection and no word built as it runs,
    and the words the text gives, each quote a word of its own, are the command's own as
    the line is read (:func:`_lex`). So each text is the command it is read as, and a
    quote that joins pieces (`'en''v:'`, `"en"'v:'`, `x'y'`), read as one word, is not
    plain. Text that is not plain may give the home folder a value as it runs (`echo x >
    ('en'+'v:HO'+'ME')`): from that command on, none keeps the home folder
    (:func:`_keeps_home`). It ends on every line, in time linear in its length: each pass
    of each loop moves ``at`` on by a character or more, or returns (a quote's close is
    found past it or the reading returns, :data:`_BARE_WORD` takes a character or more, a
    joiner is one or two), and each character is looked at by a fixed number of scans; it
    is no step of the work budget (:data:`WORK_BUDGET`)."""
    at, end = 0, len(line)
    for count, command in enumerate(commands):
        words: List[str] = []
        while at < end and not _JOINER.match(line, at):
            char = line[at]
            if char in " \t":
                at += 1
            elif char in "'\"":
                close = line.find(char, at + 1)
                if close < 0 or _NOT_PLAIN.search(line, at + 1, close):
                    return count
                words.append(line[at + 1 : close])
                at = close + 1
            else:
                bare = _BARE_WORD.match(line, at)
                if bare is None or _NOT_PLAIN.search(bare.group()):
                    return count
                # outside quotes a word ends at `=` and `,` too, as the line is read
                words.extend(part for part in _WORD_ENDS.split(bare.group()) if part)
                at = bare.end()
        if words != list(command):
            return count
        joined = _JOINER.match(line, at)
        if joined is None:
            return count + 1
        at = joined.end()
    return len(commands)


def _plain_move(command: Sequence[str], negated: bool, unsure: bool, tilde: bool = True) -> bool:
    """Whether ``command`` is a move whose exit status says whether the line moved,
    so that a command joined to it by `&&` stands only where it went, and one joined by
    `||` only where it began: a plain cd, Set-Location, sl, chdir, pushd or popd given at
    most one folder as written (:data:`_LITERAL_FOLDER`), with no `!` before it
    (``negated``), on a line where no move command may have been replaced (``unsure``: a
    function or alias for one defined anywhere on the line, text the gate does not read
    run before it, `CDPATH` named on the line, or cmd, :meth:`_Stands.unsure`). A folder
    a shell may look for along `CDPATH` (:data:`_LOOKED_FOR`) is not known from the line
    where the gate's own `CDPATH` is set: the move may go to a folder of that name
    anywhere, the one the line began in among them. On Windows a folder whose place the
    shell decides (:data:`_SHELL_PLACED`: `/`, `/tmp`, `c:`, `c:x`, and a folder written
    from a letter, :data:`_LETTER_ROOT`, that climbs: `/c/..` is Git's own root in Git
    Bash) is not known from the line either: it may be the folder the line began in. The
    home folder's `~`, and a move given no folder, is known only where nothing before the
    move may have changed it
    (``tilde``: the move is given no variable and is in no body or loop, the line is no
    other's, :data:`_NESTED_LINE`, and the move is the line's first command, or each
    command before it keeps the home folder, :func:`_keeps_home`, written as plain text,
    :func:`_plain_commands`, on a line that defines no function or alias): any other
    command before it, or one a loop runs before it
    again, may give `HOME` or
    `USERPROFILE` a value in more ways than the gate reads. Where the user's shell start-up
    replaces a move command so that its status does not match whether it moved, or sets
    a `CDPATH` the gate is not given, the move is not followed."""
    if negated or unsure or _MOVES_UNSURE.get() or not command:
        return False
    if command[0].lower() not in _PLAIN_MOVES:
        return False
    given = _unredirected(command[1:])
    if os.environ.get("CDPATH") and any(_LOOKED_FOR.match(word) for word in given):
        return False
    if os.name == "nt" and any(
        _SHELL_PLACED.match(word) or (_LETTER_ROOT.match(word) and ".." in _PARTED.split(word))
        for word in given
    ):
        return False
    if (not tilde or _NESTED_LINE.get()) and (
        not given or any(word.startswith("~") for word in given)
    ):
        return False  # `~`, or no folder: the home folder, which may have been changed
    return len(given) <= 1 and all(_LITERAL_FOLDER.fullmatch(word) for word in given)


def _named_word(word: str) -> str:
    """``word`` as the name a definition gives: without quotes, a `$`, braces, a scope or
    provider (`global:`, `function:`, `alias:`), brackets, or what follows an `=`."""
    name = word.lower().strip("'\"${}()")
    name = name.split("=", 1)[0]
    name = name.rsplit(":", 1)[-1] if ":" in name else name
    return name.strip("'\"${}()")


def _replaces_a_move(command: Sequence[str], given: Sequence[str], defined: Sequence[str]) -> bool:
    """Whether ``command`` may define, replace or turn off a move command
    (:data:`_MOVE_NAMES`): a function the line defines by that name (``defined``,
    :func:`_defines`), an alias given it (``given``), a definer naming it
    (:data:`_DEFINERS`: `function cd`, `Set-Alias cd x`, `enable -n cd`), a provider's
    path to it (`${function:cd}`, `Set-Item function:cd`, `alias:cd`), or a bracket
    opened right after it (`cd() {`)."""
    return _replaces_move(tuple(command), tuple(given), tuple(defined))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _replaces_move(
    command: Tuple[str, ...], given: Tuple[str, ...], defined: Tuple[str, ...]
) -> bool:
    if any(name.lower() in _MOVE_NAMES for name in (*given, *defined)):
        return True
    if not command:
        return False
    program = _program(command)
    for n, word in enumerate(command):
        low = word.lower()
        if ("function:" in low or "alias:" in low) and _named_word(word) in _MOVE_NAMES:
            return True
        if n and program in _DEFINERS and _named_word(word) in _MOVE_NAMES:
            return True
    return False


def _runs_unread(command: Sequence[str], given: Sequence[str]) -> bool:
    """Whether ``command`` runs text the gate does not read, which may define any
    command (:data:`_RUNS_UNREAD`, a word of it among them: `command eval x`), calls a
    program worked out when the line runs (`$g`, `& $f`, `$(x)`), or gives a shell the
    file it runs first (`BASH_ENV`, `ENV`)."""
    return _runs_unread_text(tuple(command), tuple(given))


@functools.lru_cache(maxsize=_CACHE_SIZE)
def _runs_unread_text(command: Tuple[str, ...], given: Tuple[str, ...]) -> bool:
    if any(name.lower() in ("bash_env", "env") for name in given):
        return True
    if not command:
        return False
    program = _program(command)
    if program in _RUNS_UNREAD or any(word.lower() in _RUNS_UNREAD - {"."} for word in command):
        return True
    if program == "&" and len(command) > 1:
        return True
    return bool(re.search(r"[$`(]", command[0]))


#: the name a PowerShell `trap`'s body is kept under: no command calls it, it runs at an
#: error on the way
_TRAP = "\x00trap"


def _defines(command: Sequence[str], before: Sequence[Tuple[str, str, int]], words: int) -> str:
    """The function whose body a bracket opened after ``words`` of ``command``'s words is,
    lowercased (bash's ``f() {`` and ``function f {``, PowerShell's ``function f {`` and
    ``filter f {``; :data:`_TRAP` for PowerShell's ``trap {``), given the brackets
    ``before`` it after those words; "" for any other bracket."""
    if not command:
        return ""
    first = command[0].lower()
    if first in ("function", "filter") and len(command) > 1:
        return command[1].split("(")[0].lower()
    if first == "trap" and words == 1:
        return _TRAP
    if len(before) >= 2 and before[-2] == ("open", "(", 1) and before[-1] == ("close", ")", 1):
        return first  # `f() {`, `f () (`
    return ""


def _action_values(command: Sequence[str]) -> Set[str]:
    """What ``command`` gives PowerShell's ``-ErrorAction``."""
    pairs = zip(command, command[1:])
    return {value for option, value in pairs if option.lower() in ("-erroraction", "-ea")}


class _Stands:
    """Where each of a line's commands may stand when it runs (:data:`Places`), in line
    order (:meth:`of`). A command stands where the line began and in each folder a move
    before it may have taken the line: a plain move (:func:`_plain_move`) joined to it by
    ``&&`` has happened and one joined by ``||`` has failed; any other move, and one joined
    by ``;``, ``&``, ``|`` or a line's end, may have done either (where it failed, the line
    stands where it was, for certain); a move
    inside brackets may stay inside them, as bash's ``( )`` has it, or move the line, as
    PowerShell's and cmd's do (after bash's ``( )``, a folder reached only inside them
    that leads to no store is a guess); a move back (``popd``, ``cd -``) may
    go to any folder the line stood in. A move after a command never moves it, but where the move is
    in a body that may run again or later (a loop's, a function's or any braces', an
    alias's value): each command of the body is read from the folders the body's moves
    reach too, those leading to no store as guesses, and so is each command after a
    function's or an alias's, each of them a guess until one calls it; and where every move
    of such a body climbs, each command from the body on is read from every folder above as
    a guess (:func:`_upward`): how often a loop runs, or a function or an alias is called,
    is not counted. A function's
    body stands where each command that may call it stands (where none does, where it is
    written), and as it is defined the line stays where it was; after a call that runs it
    and moves, or that runs an alias whose value moves, the line stands where it was and
    where those moves reach (:meth:`_took`). PowerShell's `trap` body
    stands where each command
    after it does, and at the line's end. Bash's ``pushd -n DIR`` moves nowhere and keeps
    DIR for the next ``popd``. Past :data:`MAX_VALUES` bodies that move, the line's
    folders are lost (:data:`_LOST`)."""

    def __init__(
        self,
        commands: Sequence[Command],
        shape: Shape,
        begin: Places,
        roots: Roots,
        leading: Leads,
        reach: Callable[[Places, Sequence[str]], Tuple[Places, bool]],
        assigned: Dict[str, List[str]],
        plain: int = 0,
        shell: str = "",
    ) -> None:
        self.roots = roots
        self.leading = leading
        self.reach = reach
        #: where the line stands if every move moves and every body that moves runs, as
        #: "bash" or "powershell" reads the line; "" where each may happen or not. A folder
        #: in none of these is one the line stands in only if a move did not happen
        #: (:func:`named_as_written`, :func:`_stayed_note`)
        self.shell = shell
        #: each command that moves the line, or may run moves written elsewhere, and where
        #: it stood
        self.moved_from: List[Tuple[int, Places]] = []
        #: each command that is a plain move (:func:`_plain_move`)
        self.plain_at: Set[int] = set()
        count = len(commands)
        joins = ["start"] * count
        lead: List[List[Tuple[str, str]]] = [[] for _ in range(count)]
        tail: List[List[Tuple[str, str, int]]] = [[] for _ in range(count)]
        #: the first command at which each variable is given a value
        self.given_at: Dict[str, int] = {}
        #: the names each command gives a value (an alias's among them)
        given: List[List[str]] = [[] for _ in range(count)]
        at = 0
        for kind, value, words in shape:
            if kind == "cmd":
                at += 1
                if at < count:
                    joins[at] = value
            elif at >= count:
                continue
            elif kind == "set":
                self.given_at.setdefault(value, at)
                given[at].append(value)
            elif words or tail[at]:
                tail[at].append((kind, value, words))
            else:
                lead[at].append((kind, value))
        self.above: Dict[Tuple[str, ...], List[Tuple[str, ...]]] = {}
        self.ok: Places = begin  # where the line stands if the last command did what it does
        self.failed: Places = begin  # where it stands if that command failed
        #: :attr:`failed` with no folder a guess for a failure: a command joined by `||`
        #: runs only where the one before failed, so stands there for certain
        self.failed_sure: Places = begin
        self.before: Places = begin  # where the last command stood
        #: where the line has stood: where it began and where each command left it, in
        #: line order, merged only where a move back or `~-` reads them (:meth:`seen_of`)
        self.seen: List[Places] = [begin]
        # where the line stood before its last move (`cd -` goes there), kept as where it
        # stands is: before the line, where the shell stood, unknown: the home folder, as
        # 0.22.1 read `cd -`
        unknown: Places = {(HOME,): False}
        self.prev: List[Places] = [unknown, unknown, unknown]  # if it did, failed, before
        #: brackets and bodies open: where the line stood before each, how it was joined,
        #: where its first command stood, its body's number (-1 for brackets), and the
        #: folders before the last move: the three of :attr:`prev`, and at its first command;
        #: and :attr:`failed_sure` before it
        self.open: List[
            Tuple[Places, Places, Optional[str], Places, int, List[Places], Places, Places]
        ] = []
        #: each body: its first command, the folders its moves reach, whether every move
        #: climbs, whether it moves at all, whether it may run later (braces), its kind
        #: ("function" for a function's), its last command (-1 while open), the name of
        #: the function it is, and where each command that may call it stands
        self.bodies: List[List[Any]] = []
        #: each function the line defines, by its name lowercased: its body's number
        self.functions: Dict[str, int] = {}
        #: each alias the line defines whose value moves, by its name lowercased
        self.aliases: Set[str] = set()
        #: the moves of each such alias's values
        self.alias_moves: Dict[str, List[List[str]]] = {}
        #: what the moves of a function, an alias or braces reach, called or not: how often
        #: one is called is not counted, so each a guess (a call, :meth:`_took`)
        self.later: Places = {}
        #: the folders each alias's move was followed from, and those of them it was
        #: followed from for certain
        self.alias_from: Dict[
            Tuple[str, ...], Tuple[Set[Tuple[str, ...]], Set[Tuple[str, ...]]]
        ] = {}
        #: the moves of each alias's value (:func:`_value_moves`), each read once
        self.value_moves: Dict[str, List[List[str]]] = {}
        #: where each `pushd` of the line began, for its `popd` (None: unknown, as after
        #: a `pushd` that turns the stack)
        self.pushed: Optional[List[Places]] = []
        self.upward = False
        self.lost = False
        self.stood: List[Places] = [begin] * count
        #: where the line stood before each command (how many of :attr:`seen`), and where
        #: that one stands
        self.seen_before: List[Tuple[int, Places]] = [(1, begin)] * count
        #: how each command moves the line (:func:`_line_move`)
        moves = [_line_move(command) for command in commands]
        #: whether a command goes to the folder the line stood in before its last move
        #: (`cd -`): the folders before each move (:attr:`prev`) are followed only then
        self.backs = any(kind == "prev" for kind, _ in moves)
        #: whether a move command may not be the shell's own anywhere on the line
        #: (:func:`_replaces_a_move`, or a bracket opened right after one: `cd() {`), and
        #: the first command that runs text the gate does not read (:func:`_runs_unread`)
        self.replaced = False
        self.unread_at = count
        #: whether the line defines a function or an alias anywhere (:func:`_keeps_home`)
        defines = False
        for k in range(count):
            command = commands[k]
            defined = [
                _defines(command, tail[k][:n], words)
                for n, (kind, _value, words) in enumerate(tail[k])
                if kind == "open"
            ]
            if any(defined) or (bool(command) and _program(command) in _DEFINERS):
                defines = True
            opened = bool(command) and _program(command) in _MOVE_NAMES and bool(defined)
            if opened or _replaces_a_move(command, given[k], defined):
                self.replaced = True
            if any(_NAMES_CDPATH.search(word) for word in (*command, *given[k])):
                # `CDPATH` given on the line may send a move to a folder of its name
                # anywhere, the one the line began in among them
                self.replaced = True
            if self.unread_at == count and _runs_unread(command, given[k]):
                self.unread_at = k
        # the commands from the line's start that keep the home folder known: a move by `~`
        # after them reads it as the line found it (:func:`_keeps_home`)
        kept = 0
        while kept < min(count, plain) and _keeps_home(
            commands[kept], given[kept], lead[kept], tail[kept]
        ):
            kept += 1
        for k in range(count):
            join: Optional[str] = joins[k]
            for kind, value in lead[k]:
                join = self._mark(kind, value, join, k, None)
            command = commands[k]
            if command and command[0].lower() == "done":
                self._close_loop(k - 1)
                join = ";"
            here = self._enter(join)
            stood = self._enter(join, sure=True) if join == "||" else here
            prev = self._before(self._pick(join, *self.prev)) if self.backs else {}
            self.stood[k] = stood
            self.seen_before[k] = (len(self.seen), stood)
            calls = self._calls(command)
            # the home folder's `~` only where nothing before the move may have changed it:
            # given no variable, in no body or loop that may run it again after one (`while
            # cd ~/..; do HOME=x; done`), as the line's first command or after commands that
            # each keep it, written as plain text, on a line that defines no function or alias
            tilde = (
                not given[k]
                and not self.bodies
                and (k == 0 or (k <= kept and not lead[k] and not defines))
            )
            plain = _plain_move(command, ("kw", "!") in lead[k], self.unsure(k), tilde)
            if plain:
                self.plain_at.add(k)
            program = command[0].lower() if command else ""
            # an `alias` command follows the values of the names it gives, and of the names
            # those name (:func:`_given_values`), never each value the line gives: a line of
            # aliases did work in proportion to the square of their count
            values = _given_values(given[k], assigned) if program == "alias" else {}
            self._run(command, moves[k], join, here, prev, values, stood, plain)
            if moves[k][0] or program in self.aliases or any(self.bodies[b][3] for b, _ in calls):
                self.moved_from.append((k, stood))
            for body, runs in calls:
                self._call(body, stood, runs)
            if program in self.aliases:
                # an alias whose value moves, run (`alias go='cd src'; go`): where the line
                # was and where its moves reach from here, followed once for the call: a
                # folder they reach without one (:attr:`later`) is a guess to run it from
                began = {f: guess or f in self.later for f, guess in stood.items()}
                for targets in self.alias_moves.get(program, ()):
                    self._took(self._go(began, targets)[0])
            if program == "alias":
                for name in given[k]:
                    alias_moves = [
                        targets
                        for value in assigned.get(name, ())
                        for targets in _value_moves(value)
                    ]
                    if alias_moves:
                        self.aliases.add(name)
                        self.alias_moves[name] = alias_moves
            for n, (kind, value, words) in enumerate(tail[k]):
                name = _defines(command, tail[k][:n], words) if kind == "open" else ""
                self._mark(kind, value, None, k, here, name)
        #: where the line may stand at its end
        self.end: Places = _kept(_merged(self.ok, self.failed), leading)
        self.from_k: Dict[int, Places] = {}
        # a function's body stands where each command that may call it does (where none
        # does, where it is written); where it moves, where it is written too. A `trap`'s
        # body stands where each command after it does, and at the line's end
        for record in self.bodies:
            if record[5] != "function" or record[6] < 0:
                continue
            called = [self.from_on(record[6] + 1)] if record[7] == _TRAP else record[8]
            if called:
                there = _kept(_merged(*called), leading)
                for n in range(record[0], record[6] + 1):
                    self.stood[n] = (
                        _kept(_merged(self.stood[n], there), leading) if record[3] else there
                    )

    def unsure(self, k: int) -> bool:
        """Whether a move command may not be the shell's own at the ``k``-th
        command: one is replaced anywhere on the line, or text the gate does not read runs
        before it (:func:`_plain_move`)."""
        return self.replaced or self.unread_at < k

    def of(self, k: int) -> Places:
        """Where the ``k``-th command may stand."""
        return self.stood[k]

    def from_on(self, k: int) -> Places:
        """Where the line may stand from its ``k``-th command on and at its end: where a
        line bash's ``trap`` is given may run (at a signal on the way, or as the line
        ends)."""
        if k not in self.from_k:
            self.from_k[k] = _kept(_merged(*self.stood[k:], self.end), self.leading)
        return self.from_k[k]

    def _calls(self, command: Sequence[str]) -> List[Tuple[int, bool]]:
        """The functions of the line ``command`` may call: each whose name it has as a
        word or in one (``eval f``, ``time f``), with whether it surely runs it (its name
        is the program)."""
        if not self.functions or not command:
            return []
        out = []
        for name, body in self.functions.items():
            token = re.compile(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", re.IGNORECASE)
            if any(token.search(word) for word in command):
                out.append((body, command[0].lower() == name))
        return out

    def _call(self, body: int, here: Places, runs: bool) -> None:
        """A command standing in ``here`` that may call the function of ``body``: its body
        may stand there too; where the body moves, the line after it stands where it was
        and where the body's moves reach (:meth:`_took`)."""
        record = self.bodies[body]
        record[8].append(here)
        if record[3]:
            self._took(record[1])

    def _took(self, reached: Places) -> None:
        """After a command that may run moves written elsewhere (a function's, an
        alias's), the line stands where it was and where those moves reach; a folder they
        reach only as a guess is a guess here too."""
        if self.shell and reached:
            self.ok = self.failed = self.failed_sure = _kept(reached, self.leading)
            return
        self.ok = _kept(_merged(self.ok, reached), self.leading)
        self.failed = _kept(_merged(self.failed, reached), self.leading)
        self.failed_sure = _kept(_merged(self.failed_sure, reached), self.leading)

    def seen_of(self, k: int) -> Places:
        """Where the line may have stood by the ``k``-th command: what it names as the
        folder it stood in before (``$OLDPWD``, ``~-``) is one of them."""
        count, stood = self.seen_before[k]
        return _merged(*self.seen[:count], stood)

    def _go(self, here: Places, folders: Sequence[str]) -> Tuple[Places, bool]:
        """Where a move given ``folders`` takes the line from ``here``, and whether it
        climbs: to any one of them, never one after another (`cd a b` moves nowhere in
        bash and PowerShell; a word the gate does not take for an option's value,
        `-ErrorAction Stop`'s `Stop`, is read as a folder of its own)."""
        went: Places = {}
        climbing = False
        for folder in folders:
            reached, up = self.reach(here, [folder])
            went, climbing = (_merged(went, reached) if went else reached), climbing or up
        return went, climbing

    def _unsure(self, places: Places) -> Places:
        """``places`` with each folder that leads to no store a guess."""
        return {f: guess or not self.leading(f) for f, guess in places.items()}

    def _before(self, places: Places) -> Places:
        """``places``, folders the line stood in before its last move (`cd -` goes to one
        of them), cut as :func:`_kept` cuts, and past :data:`MAX_FOLDERS`, or once a cut is
        marked, with each folder that leads to no store cut, whether the line stood there
        for certain or not (:data:`_CUT`): a path read from such a folder that does not
        climb names no store and no home folder, and one that climbs from more than that
        many folders, or from a cut, is refused (:func:`read_from`)."""
        if len(places) > MAX_FOLDERS or _CUT in places:
            cut = set(_to_cut(places, self.leading))
            if cut:
                places = {f: g for f, g in places.items() if f not in cut}
                places[_CUT] = False
        return _kept(places, self.leading)

    def _up(self, places: Places) -> Places:
        """``places`` and every folder above each, as guesses (:func:`_upward`)."""
        out = dict(places)
        for place in places:
            if place not in self.above:
                self.above[place] = list(_upward({place: True}, self.roots, self.leading))
            for folder in self.above[place]:
                if folder not in out:
                    out[folder] = True  # how often the body runs is not counted
        return _kept(out, self.leading)

    def _pick(self, join: Optional[str], ok: Places, failed: Places, before: Places) -> Places:
        """Where a command joined by ``join`` begins: after the one before did what it
        does, failed, either, or (``&``, ``|``) where that one began as well. A move whose
        status may not say whether it moved did both (:meth:`_run`)."""
        if join == "&&":
            return ok
        if join == "||":
            return failed
        if join == "|" and self.shell == "powershell":
            return ok  # `cd .. | Out-Null` moves the line
        if join in ("&", "|") and self.shell:
            return before  # a move run in the background or piped moves no line after it
        if join in ("&", "|"):
            return _kept(_merged(ok, failed, before), self.leading)
        if self.shell:
            return ok  # every command before did what it does (:attr:`shell`)
        return _kept(_merged(ok, failed), self.leading)

    def _enter(self, join: Optional[str], sure: bool = False) -> Places:
        """Where a command joined by ``join`` stands; ``sure``: with no folder a guess for a
        failure before it (:attr:`failed_sure`)."""
        failed = self.failed_sure if sure else self.failed
        here = self._pick(join, self.ok, failed, self.before)
        if self.later:
            here = _merged(here, self.later)
        if self.upward:
            here = self._up(here)
        if self.lost:
            # past the bodies that move that are followed, no folder is known: a relative
            # path is refused (:func:`read_from`), whatever moves come after
            return {_LOST: False}
        return _kept(here, self.leading)

    def _join(
        self,
        join: Optional[str],
        ok: Places,
        failed: Places,
        moves: bool = False,
        failed_sure: Optional[Places] = None,
    ) -> None:
        """A command joined to the one before: where the line stands if it did what it
        does (``ok``) and if it failed (``failed``; ``failed_sure``: with no folder a guess
        for that failure). A move skipped after `&&`, where the command before failed,
        leaves the line where it was, for certain, as a failed move does. One skipped
        after `||` leaves it where the command
        before did what it does. Each set merged here is cut as where a command begins is
        (:meth:`_pick`): a chain of `&&` or `||` adds a folder to it at each move, and
        would carry every one of them to the chain's end."""
        sure = failed if failed_sure is None else failed_sure
        if join == "&&":
            # a move skipped leaves the line where it was, for certain
            self.ok, self.failed = ok, _kept(_merged(self.failed, failed), self.leading)
            self.failed_sure = _kept(_merged(self.failed_sure, sure), self.leading)
        elif join == "||":
            self.ok, self.failed = _kept(_merged(self.ok, ok), self.leading), failed
            self.failed_sure = sure
        else:
            self.ok, self.failed = ok, failed
            self.failed_sure = sure

    def _run(
        self,
        command: Sequence[str],
        move: Tuple[str, List[str]],
        join: Optional[str],
        here: Places,
        prev: Places,
        assigned: Dict[str, List[str]],
        stood: Places,
        plain: bool = False,
    ) -> None:
        """A command that stands in ``here`` (``stood``: as it is read, with no folder a
        guess for a failure where it is joined by `||`), and moves the line as ``move``
        says (:func:`_line_move`); ``plain``: a move whose status says whether it moved
        (:func:`_plain_move`); ``assigned``: for an `alias` command, the values of the
        names it gives and of those they name (:func:`_given_values`)."""
        kind, folders = move
        ok = failed = here
        climbing = False
        if kind == "keep":
            # `pushd -n DIR`: the line stays; the next `popd` goes to DIR
            if self.pushed is not None:
                self.pushed.append(_kept(self._go(here, folders)[0], self.leading))
            kind, folders = "", []
        # where a move failed, the line stands where it was, for certain
        if kind == "prev":
            ok, failed = prev, here
        elif kind == "back":
            if self.pushed and len(command) == 1 and _program(command) in _POPS:
                # `popd` goes back to where its `pushd` began: where the line is too if
                # that `pushd` failed
                ok = failed = self.pushed.pop()
            else:
                # another move back (`popd +1`, `cd $OLDPWD`, a `popd` past the line's own
                # `pushd`): to any folder the line stood in
                ok, failed = _merged(*self.seen, here), here
                written = [
                    "./" + word
                    for word in _unredirected(command[1:])
                    if _BACK.fullmatch(word) and word[0] in "~+"
                ]
                if written:
                    # and a folder of that name where the line stands: bash keeps `~1` as
                    # written past the folders `pushd` keeps and `~-` with no `$OLDPWD`,
                    # and `cd` takes `+1` for a folder's name
                    ok = _merged(ok, self._go(here, written)[0])
                if _program(command) in _PUSHES:
                    self.pushed = None  # `pushd` with no folder turns the stack
        elif folders:
            begin = here
            if self.shell:
                # `-ErrorAction Stop`'s `Stop` is no folder the move goes to, and one by the
                # folder before (`~-/..`) begins there
                folders = [f for f in folders if f not in _action_values(command)] or folders
                if any(_PREVIOUS_LEAD.match(f) for f in folders):
                    begin = _merged(*self.seen, here)
            ok, climbing = self._go(begin, folders)
            if kind == "many":
                ok = _merged(here, ok)
                if climbing:
                    ok = self._up(ok)
            failed = here
            if all(_UPS.fullmatch(f) for f in folders):
                # a move that only climbs (`cd ..`) never fails: the line is where it went,
                # and, as 0.22.1 read it, in each folder it stood in that leads to a store
                failed = _merged(ok, {f: g for f, g in here.items() if self.leading(f)})
        if kind == "cd" and self.pushed is not None and _program(command) in _PUSHES:
            self.pushed.append(here)
        if kind:
            # where the move leaves the line, cut as where a command begins is: a move back,
            # one given several folders and one that only climbs may reach more folders
            ok, failed = _kept(ok, self.leading), _kept(failed, self.leading)
            self._moved(ok, climbing)
        sure = stood if kind else None
        if kind and self.shell:
            failed = sure = ok  # it moved (:attr:`shell`)
        elif kind and not plain:
            # its status may not say whether it moved: whether it reported success
            # or failure, the line stands where it went and where it was, for certain
            both = _kept(_merged(ok, failed), self.leading)
            ok, failed, sure = both, both, _kept(_merged(ok, stood), self.leading)
        self._join(join, ok, failed, bool(kind), sure)
        # the folder before the last move: where this one began (and where a loop's moves
        # reached, cut as where a command begins is); if it failed, or moved nothing, as
        # it was
        if kind == "many":
            moved_from = _kept(_merged(here, ok), self.leading)
        else:
            moved_from = here if kind else prev
        self._join_prev(join, moved_from, prev, prev)
        self.seen.append(ok)
        self.before = here
        if command and command[0].lower() == "alias":
            # an alias's value that moves (`alias up='cd ..'`) moves wherever it is run:
            # each move from each folder once in the line, and again where the folder was
            # a guess then and is one the line stands in for certain now. Each move once in
            # the command, and its folders found by sets: a line of aliases each running the
            # one before names each value, and each folder, again in each `alias` after it
            certain = {f for f, g in here.items() if not g}
            moved: Set[Tuple[str, ...]] = set()
            for values in assigned.values():
                for value in values:
                    if value not in self.value_moves:
                        self.value_moves[value] = _value_moves(value)
                    for targets in self.value_moves[value]:
                        if tuple(targets) in moved:
                            continue
                        moved.add(tuple(targets))
                        done, done_sure = self.alias_from.setdefault(tuple(targets), (set(), set()))
                        new = (here.keys() - done) | (certain - done_sure)
                        if not new:
                            continue
                        done |= new
                        done_sure |= new & certain
                        fresh = {f: g for f, g in here.items() if f in new}
                        reached, up = self._go(fresh, targets)
                        later = _merged(self.later, dict.fromkeys(reached, True))
                        self.later = _kept(later, self.leading)
                        self.upward = self.upward or (up and all(".." in t for t in targets))

    def _join_prev(self, join: Optional[str], ok: Places, failed: Places, began: Places) -> None:
        """The folders before the last move, joined as :meth:`_join` joins where the line
        stands (``began``: where the command's own began), each set merged cut as the
        folders before a move are (:meth:`_before`)."""
        prev_ok, prev_failed, _began = self.prev
        if join == "&&":
            self.prev = [ok, self._before(_merged(prev_failed, failed)), began]
        elif join == "||":
            self.prev = [self._before(_merged(prev_ok, ok)), failed, began]
        else:
            self.prev = [ok, failed, began]

    def _moved(self, reached: Places, climbing: bool) -> None:
        """A move of the line: noted in each body open around it."""
        for _, _, _, _, body, _, _, _ in self.open:
            if body < 0:
                continue
            record = self.bodies[body]
            if not record[3]:
                record[3] = True
                if sum(1 for b in self.bodies if b[3]) > MAX_VALUES:
                    self.lost = True
            record[1] = _kept(_merged(record[1], reached), self.leading)
            record[2] = record[2] and climbing

    def _mark(
        self,
        kind: str,
        value: str,
        join: Optional[str],
        k: int,
        here: Optional[Places],
        name: str = "",
    ) -> Optional[str]:
        """A bracket, a keyword: before the ``k``-th command's words (``join`` given) or
        after them (``here`` given, where the command stands); ``name``: the function
        whose body a bracket opens (:func:`_defines`)."""
        if kind == "open" or (kind == "kw" and value in ("while", "until", "do")):
            entry = self._enter(join) if here is None else here
            inside = self._enter(join, sure=True) if here is None and join == "||" else entry
            began = (
                self._before(self._pick(join if here is None else ";", *self.prev))
                if self.backs
                else {}
            )
            body = -1
            if kind == "kw" or value == "{" or name:
                kept = "function" if name else value
                self.bodies.append(
                    [k, {}, True, False, value == "{" or bool(name), kept, -1, name, []]
                )
                body = len(self.bodies) - 1
            self.open.append(
                (self.ok, self.failed, join, entry, body, list(self.prev), began, self.failed_sure)
            )
            self.ok = self.failed = self.failed_sure = inside
            self.prev = [began, began, began]
            return "start" if here is None else join
        if kind == "close" and self.open:
            self._close(k - 1 if here is None else k)
            return ";" if here is None else join
        return join

    def _close(self, last: int) -> None:
        ok, failed, join, entry, body, prev, began, failed_sure = self.open.pop()
        # a function's body runs only where it is called (:meth:`_call`): as it is written
        # the line stays where it stood before it, for certain; where its moves reach, each
        # command after it may stand, as a guess (:attr:`later`)
        defined = (ok, failed, failed_sure, prev) if self._function(body, last) else None
        # a body that moves may not run (a loop's none times, an `if`'s braces) or its moves
        # may fail, and a move in other brackets may stay in them (bash's `( )`) or move the
        # line (PowerShell's, cmd's): the line may stand where it stood before it, for
        # certain. After a body, a bracket or a
        # move joined by `;`, the line may stand in each folder any run of it leaves:
        # every one is kept, for certain, and a path is judged from each (their union),
        # so no folder the shell may be in is left out; only a plain move joined by
        # `&&` or `||` narrows it (:func:`_plain_move`)
        stay = entry
        if self.shell and body >= 0 and self.bodies[body][3]:
            stay = {}  # the body ran and its moves moved (:attr:`shell`)
        inner = _merged(self.ok, self.failed)
        if join == "||":
            # what ran inside stood where the command before failed, read there for
            # certain (:meth:`_enter`); after it the line is there as after that failure
            # (a guess where a move failed), or where a move inside took it
            inner = {f: stay[f] if f in stay else g for f, g in inner.items()}
        merged = _merged(inner, stay)
        moved = merged.keys() != entry.keys()
        # after other brackets, cut as the folders before a move are (:meth:`_before`)
        whole = self._before(merged) if body < 0 else _kept(merged, self.leading)
        prev_whole = self._before(_merged(self.prev[0], self.prev[1], began))
        if body >= 0:
            first, reached, climbs, moves, later = self.bodies[body][:5]
            if moves:
                # the body of an `if`, a loop or a function, which may not run: the
                # line stands where it was before it for certain too
                # what runs in the body may run again, or later: from each folder its
                # moves reach, and from every folder above where each of them climbs
                extra = self._unsure(reached)
                for n in range(first, last + 1):
                    self.stood[n] = _kept(_merged(self.stood[n], extra), self.leading)
                    if climbs:
                        self.stood[n] = self._up(self.stood[n])
                if later:
                    called = dict.fromkeys(reached, True)  # if it is called, and how often
                    self.later = _kept(_merged(self.later, called), self.leading)
                if climbs:
                    self.upward = True
                    whole = self._up(whole)
        self.prev = prev
        if join is None and self.shell and not stay:
            # a body that moved, run (:attr:`shell`): the line stands where it left it
            self.ok = self.failed = self.failed_sure = whole
        elif join is None:
            # each set merged cut as where a command begins is, and the folders before the
            # last move as they are (:meth:`_before`)
            self.ok = _kept(_merged(ok, whole), self.leading)
            self.failed = _kept(_merged(failed, whole), self.leading)
            self.failed_sure = _kept(_merged(failed_sure, whole), self.leading)
            self.prev = [
                self._before(_merged(prev[0], prev_whole)),
                self._before(_merged(prev[1], prev_whole)),
                prev[2],
            ]
        else:
            self.ok, self.failed, self.failed_sure = ok, failed, failed_sure
            self._join(join, whole, whole, moved)
            self._join_prev(join, prev_whole, prev_whole, prev_whole)
        if defined is not None:
            self.ok, self.failed, self.failed_sure, self.prev = defined

    def _function(self, body: int, last: int) -> bool:
        """Whether ``body`` is a function's (or a `trap`'s), which ends at ``last``: kept by
        its name for the commands that call it (:meth:`_calls`)."""
        if body < 0 or self.bodies[body][5] != "function":
            return False
        record = self.bodies[body]
        record[6] = last
        if record[7] != _TRAP:
            self.functions[record[7]] = body
        return True

    def _close_loop(self, last: int) -> None:
        """bash's ``done``: the loop's body ends, and a ``while``'s or ``until``'s with it."""
        if not any(f[4] >= 0 and self.bodies[f[4]][5] == "do" for f in self.open):
            return
        while self.open:
            body = self.open[-1][4]
            kind = self.bodies[body][5] if body >= 0 else ""
            self._close(last)
            if kind == "do":
                if self.open and self.open[-1][4] >= 0:
                    if self.bodies[self.open[-1][4]][5] in ("while", "until"):
                        self._close(last)
                return


#: a word that keeps what a print makes: ``printf -v NAME``, PowerShell's ``-OutVariable``
_KEEPS = re.compile(r"-v|-ov|-outv(?:a(?:r(?:i(?:a(?:b(?:l(?:e)?)?)?)?)?)?)?", re.IGNORECASE)
#: bash's ``$_``: the last word of the command before
_LAST_WORD = re.compile(r"\$\{?_\}?(?![\w.])")
#: the commands that list a folder through a filter of names, and its options
_FILTERED = frozenset({"get-childitem", "gci"})
_FILTER_OPTION = re.compile(r"-(?:fi(?:l(?:t(?:e(?:r)?)?)?)?|inc(?:l(?:u(?:d(?:e)?)?)?)?)", re.I)
_DEEP_OPTION = re.compile(
    r"-(?:r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?|d(?:e(?:p(?:t(?:h)?)?)?)?)", re.I
)


def _filters(command: Sequence[str]) -> Tuple[List[str], bool]:
    """The names a ``Get-ChildItem`` is filtered to (``-Filter``, ``-Include``, its second
    word), and whether it goes down the folders (``-Recurse``, ``-Depth``)."""
    if not command or command[0].lower() not in _FILTERED:
        return [], False
    only: List[str] = []
    placed = 0
    deep = False
    taking = False
    for word in command[1:]:
        if _OPTION.match(word):
            taking = bool(_FILTER_OPTION.fullmatch(word))
            deep = deep or bool(_DEEP_OPTION.fullmatch(word))
            if not taking and not deep:
                return [], False  # a parameter not read here: the folder whole
            continue
        placed += 0 if taking else 1
        if taking or placed == 2:
            only.append(word)
        taking = False
    return only, deep


#: a colon that ends one path of a list (not a drive's, nor PowerShell's ``$env:``)
_LIST_COLON = re.compile(r"(?<![\\/\s:$])(?<!^[a-z])(?<!env):(?![\\/]{2}|:)", re.IGNORECASE)


def list_pieces(value: str) -> List[str]:
    """Each path of a value that is a list of them, as ``KUBECONFIG`` is (``a:b`` in
    bash, ``a;b`` on Windows); none for a value with no separator in it."""
    pieces = [p for chunk in value.split(";") for p in _LIST_COLON.split(chunk)]
    return [p for p in pieces if p] if len(pieces) > 1 else []


# ==== Lines that use a key and show none of it ========================================
_USE_PATH = r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$env:HOME)(?:[\\/][\w.-]+)+"
_USE_WORD = r"(?:" + _USE_PATH + r"|\"" + _USE_PATH + r"\")"
#: whole simple commands that hand a store to a program that shows none of it, each in
#: exactly this form: a kubeconfig handed to ``kubectl`` or ``helm`` (``--kubeconfig PATH``
#: or ``--kubeconfig=PATH``)
KEY_USE: Tuple["re.Pattern[str]", ...] = tuple(
    re.compile(form.replace("PATH", _USE_WORD))
    for form in (r"(?:kubectl|helm) --kubeconfig[ =]PATH(?: (?!--raw\b|--flatten\b)[\w.:=,-]+)*",)
)
_SIMPLE = re.compile(r"&&|\|\||[;\n]")
#: a line that may give one of those program names another meaning
_REDEFINES = re.compile(
    r"\balias\b|\bfunction\b|\(\s*\)|\bset-alias\b|\bnew-alias\b|\bsal\b|\bnal\b|\bdoskey\b"
    r"|\beval\b|\binvoke-expression\b|\biex\b|\bsource\b|\bpath\s*=",
    re.IGNORECASE,
)
#: the one ``eval`` a line may hold and still use a key: of what ``ssh-agent`` prints
_AGENT_EVAL = re.compile(
    r"\beval\s+(?:\"\$\(\s*ssh-agent(?:\s+-[sck])?\s*\)\"|\$\(\s*ssh-agent(?:\s+-[sck])?\s*\)"
    r"|`\s*ssh-agent(?:\s+-[sck])?\s*`)(?=[ \t]*(?:[;&|\n]|$))"
)
#: what stands in a line for a key a program is given to use
USED_KEY = "used-key"
#: the programs that use a key, a store's mode or its rights without showing any of it
_USERS = re.compile(r"(?<![\w./\\$-])(ssh|ssh-add|chmod|icacls)(?:\.exe)?(?=[ \t])", re.I)
#: the parts of a command's beginning, for :func:`_ends_at_command_start`
_WORD_CHAR = re.compile(r"\w")
_SPACE_CHAR = re.compile(r"\s")
_BARE_CHAR = re.compile(r"[^\s;&|]")
_RUNNER = re.compile(r"(?:sudo|exec|command|nohup|time|env)(?=\s)")
_STARTERS = frozenset(";&|({\n")


def _ends_at_command_start(text: str) -> bool:
    """True when ``text`` ends where a command begins: after the line's start or one of
    ``; & | ( {`` and a newline, spaces, any ``NAME=value`` assignments (the value quoted
    with ``"`` or ``'``, or a bare word) each followed by spaces, and any of ``sudo``,
    ``exec``, ``command``, ``nohup``, ``time``, ``env`` each followed by spaces.

    It answers what ``re.search`` gave for the expression
    ``(?:^|[;&|({\\n])\\s*(?:\\w+=(?:"[^"]*"|'[^']*'|[^\\s;&|]*)\\s+)*``
    ``(?:(?:sudo|exec|command|nohup|time|env)\\s+)*$``, which took exponential time on a
    line such as ``\\n0=`` followed by many ``"" 0=`` (each ``""`` read as a quoted and as
    a bare value, every combination tried again). Here the work is linear in the length:

    - after a start and after a value, only the longest run of spaces matters: a shorter
      one leaves a space no later part begins with;
    - the expression's ``$`` also matched before a final newline, but that is never
      needed: the newline is a space (the longest run passes it) and itself a start, so
      the end of the text is reached too;
    - ``NAME=`` is the whole run of word characters before ``=``;
    - a value ends in at most three places: the next ``"``, the next ``'``, or the end of
      the bare run (a bare value must be followed by a space, so only its longest run);
    - at most one runner word fits a position.

    So the places a command may begin are a set of positions, each entered once in one
    forward pass, with the run ends and the next quotes found in one pass from the right.
    """
    n = len(text)
    is_space = [bool(_SPACE_CHAR.match(c)) for c in text]
    is_word = [bool(_WORD_CHAR.match(c)) for c in text]
    is_bare = [bool(_BARE_CHAR.match(c)) for c in text]
    # from each index: where its run of spaces, word or bare characters ends, and the
    # next double and single quote at or after it (-1 when there is none)
    space_end = [n] * (n + 1)
    word_end = [n] * (n + 1)
    bare_end = [n] * (n + 1)
    next_dq = [-1] * (n + 1)
    next_sq = [-1] * (n + 1)
    for i in range(n - 1, -1, -1):
        space_end[i] = space_end[i + 1] if is_space[i] else i
        word_end[i] = word_end[i + 1] if is_word[i] else i
        bare_end[i] = bare_end[i + 1] if is_bare[i] else i
        next_dq[i] = i if text[i] == '"' else next_dq[i + 1]
        next_sq[i] = i if text[i] == "'" else next_sq[i + 1]

    assigning = [False] * (n + 1)  # a place more assignments may follow
    for i in range(n + 1):
        if i == 0 or text[i - 1] in _STARTERS:
            assigning[space_end[i]] = True
    running = [False] * (n + 1)  # a place more runner words may follow
    for p in range(n + 1):  # every step moves forward: one pass in order sees them all
        if assigning[p]:
            running[p] = True
            w = word_end[p]
            if p < w < n and text[w] == "=":
                q = w + 1
                ends = [bare_end[q]]
                if q < n and text[q] == '"' and next_dq[q + 1] != -1:
                    ends.append(next_dq[q + 1] + 1)
                if q < n and text[q] == "'" and next_sq[q + 1] != -1:
                    ends.append(next_sq[q + 1] + 1)
                for v in ends:
                    if v < n and is_space[v]:
                        assigning[space_end[v]] = True
        if running[p]:
            if p == n:
                return True
            m = _RUNNER.match(text, p)
            if m:
                running[space_end[m.end()]] = True
    return False


#: and a command inside quotes: an ssh command given in a variable or an option
_QUOTED_START = re.compile(r"(?:^|[\s=])([\"'])$")
#: ssh's options that take a value (``man ssh``)
_SSH_VALUED = frozenset("BbcDEeFIiJLlmOoPpQRSWw")
#: ssh-add's options that add a key, and those of them that take a value
_ADD_FLAGS = frozenset("cCkKqv")
_ADD_VALUED = frozenset("tEHhS")
_IDENTITY = re.compile(r"^identityfile(?:\s*=\s*|\s+)(.+)$", re.IGNORECASE)
#: icacls's options that take rights away or leave them as they are
_ICACLS_NARROW = re.compile(r"^/(?:inheritance:[rd]|[qclt])$", re.IGNORECASE)
_ICACLS_WITH_SID = re.compile(r"^/(?:remove(?::[gd])?|deny)$", re.IGNORECASE)
_MODE_DIGITS = re.compile(r"^0?[0-7]00$")
_MODE_CLAUSE = re.compile(r"^([ugoa]*)([-+=])([rwxXst]*)$")


def narrows(mode: str) -> bool:
    """Whether a ``chmod`` mode gives no one but the owner any right: ``600``, ``400``,
    ``0600``, ``go-rwx``, ``u=rw,go=``. ``644``, ``+r`` and ``a+r`` widen."""
    if _MODE_DIGITS.match(mode):
        return True
    for clause in mode.split(","):
        m = _MODE_CLAUSE.match(clause)
        if m is None:
            return False
        who, op, rights = m.groups()
        if not (op == "-" or (op == "=" and not rights) or (who and set(who) <= {"u"})):
            return False
    return True


def _is_store(text: str, keys_only: bool) -> bool:
    """Whether a word, written out (no wildcard, nothing worked out when the line runs),
    is a store's file: a private key's where ``keys_only``. A bare name is a key's when
    it looks like one (:func:`key_name`)."""
    word = _unquoted(text)
    if not word or re.search(r"[*?\[`]|\$\(", word):
        return False
    if "/" not in word and "\\" not in word and key_name(word):
        return True
    store = store_of(parts_of(word) or [""])
    return store is not None and (store.key == "ssh" or not keys_only)


def _all_computed(text: str) -> bool:
    """Whether a word's every name is worked out when the line runs (``$k``, ``./$k``):
    nothing written in it is a folder or a file."""
    word = _unquoted(text)
    return bool(_COMPUTED.search(word)) and not parts_of(word)


def _store_wildcard(text: str) -> bool:
    """Whether a word written out but for its wildcards (nothing worked out when the line
    runs) lands in a store or a store's own folder: ``~/.ssh/*``, ``~/.aws/cred*``."""
    word = _unquoted(text)
    if not word or not re.search(r"[*?\[]", word) or re.search(r"`|\$", word):
        return False
    parts = parts_of(word)
    return bool(parts) and (store_of(parts) is not None or folder_of(parts[:-1]) is not None)


def _words(line: str, at: int, quote: str) -> List[Tuple[int, int, str]]:
    """The words of the simple command that begins at ``at``, with where each stands: to
    the end of the quotes the command is written in (``quote``), or else to the first
    separator, bracket or redirection."""
    out: List[Tuple[int, int, str]] = []
    i, n = at, len(line)
    while i < n:
        ch = line[i]
        if ch in " \t":
            i += 1
            continue
        if (quote and ch == quote) or (not quote and ch in ";&|\n)`<>"):
            break
        start = i
        while i < n:
            ch = line[i]
            if ch in " \t" or (quote and ch == quote) or (not quote and ch in ";&|\n)`<>"):
                break
            if ch in "'\"" and ch != quote:
                end = line.find(ch, i + 1)
                i = n if end < 0 else end + 1
            else:
                i += 1
        out.append((start, i, line[start:i]))
    return out


def _used(program: str, words: List[Tuple[int, int, str]]) -> List[Tuple[int, int]]:
    """Where, in one command of ``program``, a store is used and none of it shown: the
    key ``ssh`` is given (``-i KEY``, ``-o IdentityFile=KEY``, whatever follows), each
    key ``ssh-add`` adds, each store a narrowing ``chmod`` is given, and the store an
    ``icacls`` that only takes rights away is given."""
    spans: List[Tuple[int, int]] = []
    texts = [w[2] for w in words]
    if program == "ssh":
        n = 0
        while n < len(words) and texts[n].startswith("-") and len(texts[n]) > 1:
            start, end, text = words[n]
            flags = text[1:]
            for j, flag in enumerate(flags):
                if flag not in _SSH_VALUED:
                    continue
                if j + 1 < len(flags):
                    value, at, stop = flags[j + 1 :], start + j + 2, end
                elif n + 1 < len(words):
                    n += 1
                    at, stop, value = words[n]
                else:
                    break
                if flag == "o":
                    m = _IDENTITY.match(_unquoted(value))
                    if not m:
                        break
                    low, key = value.lower(), m.group(1).lower()
                    inner = low.rfind(key)
                    if inner < 0 or not _is_store(m.group(1), True):
                        break
                    over = inner + len(key)
                    if len(low) != len(value):
                        # a letter lowered to two (U+0130 to `i` and a combining dot): the
                        # key's place in ``low`` as its place in ``value``
                        begin = [i for i, c in enumerate(value) for _ in c.lower()]
                        inner, over = begin[inner], begin[over - 1] + 1
                    at, stop = at + inner, at + over
                    spans.append((at, stop))
                elif flag == "i" and (_is_store(value, True) or _all_computed(value)):
                    # a key named when the line runs (`ssh -i $k`, `-i ./$k`) is used as
                    # `~/.ssh/$k` written out is: a key ssh signs in with, none of it shown
                    spans.append((at, stop))
                break
            n += 1
    elif program == "ssh-add":
        n = 0
        while n < len(words) and texts[n].startswith("-") and len(texts[n]) > 1:
            flags = texts[n][1:]
            for j, flag in enumerate(flags):
                if flag in _ADD_VALUED:
                    n += 0 if j + 1 < len(flags) else 1
                    break
                if flag not in _ADD_FLAGS:
                    return []
            n += 1
        rest = words[n:]
        if rest and all(_is_store(text, True) for _s, _e, text in rest):
            spans += [(start, end) for start, end, _text in rest]
    elif program == "chmod":
        # a narrowing mode shows and destroys nothing of what it is given: a wildcard in a
        # store's folder (`~/.ssh/*`, `~/.ssh/id_*`) is narrowed as the file is
        if len(words) > 1 and narrows(texts[0]):
            spans += [
                (s, e)
                for s, e, text in words[1:]
                if _is_store(text, False) or _store_wildcard(text)
            ]
    elif program == "icacls":
        if not words or not _is_store(texts[0], False):
            return []
        n = 1
        while n < len(words):
            if _ICACLS_WITH_SID.match(texts[n]) and n + 1 < len(words):
                n += 2
            elif _ICACLS_NARROW.match(texts[n]):
                n += 1
            else:
                return []
        if n > 1:
            spans.append(words[0][:2])
    return spans


def without_key_use(line: str) -> str:
    """``line`` with each store it uses and shows none of written as :data:`USED_KEY`:
    the key ``ssh`` is given with ``-i`` or ``-o IdentityFile``, whatever follows it (an
    ssh command in quotes too: ``GIT_SSH_COMMAND="ssh -i KEY"``), each key ``ssh-add``
    adds, each store a ``chmod`` that narrows its mode is given (``600``, ``go-rwx``), and
    a store ``icacls`` only takes rights from. A word given to ``-i`` that is not a
    private key (``ssh -i ~/.aws/credentials``) stays. And without each simple command
    that is, whole, one of :data:`KEY_USE`. The rest of the line is judged as it stands.
    A line that may redefine a program's name (an alias, a function, an ``eval`` other
    than of ``ssh-agent``'s output) is returned whole."""
    if _REDEFINES.search(_AGENT_EVAL.sub("", line)):
        return line
    spans: List[Tuple[int, int]] = []
    for m in _USERS.finditer(line):
        before = line[: m.start()]
        quoted = _QUOTED_START.search(before)
        if _ends_at_command_start(before):
            quote = ""
        elif quoted:
            quote = quoted.group(1)
        else:
            continue
        spans += _used(m.group(1).lower(), _words(line, m.end(), quote))
    out = line
    for start, end in sorted(set(spans), reverse=True):
        out = out[:start] + USED_KEY + out[end:]
    pieces: List[str] = []
    at = 0
    for sep in list(_SIMPLE.finditer(out)) + [None]:
        end = sep.start() if sep else len(out)
        part = out[at:end]
        pieces.append("" if any(form.fullmatch(part.strip()) for form in KEY_USE) else part)
        if sep:
            pieces.append(sep.group(0))
        at = sep.end() if sep else end
    return "".join(pieces)
