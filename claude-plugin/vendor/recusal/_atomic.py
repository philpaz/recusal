"""Writing a file so that it is always one whole version or the other: the one helper every
writer in the package uses (the command line's settings, gate, hooks and manifest files, the
cleanup consent in the home settings file, and both reference witnesses' stores).

The new bytes go to a temporary file beside the target, are flushed to disk, and are moved
into place with ``os.replace``, which is atomic on one filesystem: a crash or a full disk
mid-write never leaves a truncated file. A link is written through, a read-only file is
refused, and an existing file keeps its mode. Where the caller made the new bytes from what
the file held, ``expected`` is that (empty for no file): just before the move the file is
read again, and where it no longer holds it nothing is written and :class:`Changed` raised.
That check is best effort: an edit that lands between it and the move is replaced. Nothing
here serializes two writers."""

import os
import shutil
from typing import Union

__all__ = ["Changed", "atomic_write"]


class Changed(OSError):
    """The file changed while it was being updated: nothing was written."""


def _held(path: str, like: Union[str, bytes]) -> Union[str, bytes]:
    """What the file holds now, read as ``like`` was (text, or bytes); empty for no file."""
    if isinstance(like, bytes):
        try:
            with open(path, "rb") as fh:
                return fh.read()
        except FileNotFoundError:
            return b""
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""


def atomic_write(
    path: str, data: Union[str, bytes], expected: Union[None, str, bytes] = None
) -> None:
    """Write ``data`` (text, written as UTF-8 with ``\\n`` line ends, or bytes) to ``path``,
    as the module describes. ``expected``, where given, is compared as it was read: text as
    text, bytes as bytes."""
    path = os.path.realpath(path)
    if os.path.exists(path) and not os.access(path, os.W_OK):
        raise PermissionError(f"{path} is read-only")
    raw = data.encode("utf-8") if isinstance(data, str) else data
    # named for the process, and never opened where something is already there under that name
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.{os.getpid()}.tmp")
    made = False
    try:
        with open(tmp, "xb") as fh:
            made = True
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.exists(path):
            shutil.copymode(path, tmp)
        if expected is not None and _held(path, expected) != expected:
            raise Changed(f"{path} changed while it was being updated; run this again")
        os.replace(tmp, path)
    except BaseException:
        if made and os.path.exists(tmp):
            os.unlink(tmp)
        raise
