"""Per-stanza checkpoint state with locking and atomic replacement."""

import hashlib
import json
import os
import tempfile

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows HF
    fcntl = None
    import msvcrt

STATE_VERSION = 1


def _stanza_slug(stanza):
    digest = hashlib.sha256(stanza.encode("utf-8")).hexdigest()[:16]
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in stanza)[:64]
    return "%s-%s" % (safe, digest)


class LockBusy(Exception):
    pass


class StanzaLock(object):
    """Non-blocking exclusive lock per input stanza."""

    def __init__(self, checkpoint_dir, stanza):
        self.path = os.path.join(checkpoint_dir, _stanza_slug(stanza) + ".lock")
        self.fh = None

    def __enter__(self):
        directory = os.path.dirname(self.path)
        if not os.path.isdir(directory):
            os.makedirs(directory)
        self.fh = open(self.path, "a+")
        try:
            if fcntl is not None:
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:  # pragma: no cover
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
        except (IOError, OSError):
            self.fh.close()
            self.fh = None
            raise LockBusy(self.path)
        return self

    def __exit__(self, *exc):
        if self.fh is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
                else:  # pragma: no cover
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                self.fh.close()
                self.fh = None
        return False


class CheckpointStore(object):
    def __init__(self, checkpoint_dir, stanza):
        self.dir = checkpoint_dir
        self.path = os.path.join(checkpoint_dir, _stanza_slug(stanza) + ".json")
        self.lost = False
        self.first_run = False

    def load(self):
        """Return state dict.

        No file: first run (``first_run``).  Unreadable, corrupt or
        incompatible file: ``lost``.  Either way the next fetch is
        unconditional because no validated snapshot is recorded.
        """
        self.first_run = not os.path.exists(self.path)
        if self.first_run:
            return {"state_version": STATE_VERSION}
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if data.get("state_version") != STATE_VERSION:
                raise ValueError("state version mismatch")
            return data
        except (IOError, OSError, ValueError):
            self.lost = True
            return {"state_version": STATE_VERSION}

    def save(self, state):
        state["state_version"] = STATE_VERSION
        if not os.path.isdir(self.dir):
            os.makedirs(self.dir)
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=self.dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, sort_keys=True, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
