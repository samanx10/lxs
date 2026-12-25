"""Container entrypoint: bounds what attackers can make Cowrie write, then becomes Cowrie.

Cowrie has no size limits of its own on its JSON log, session recordings or downloaded files, and they sit
on volumes, so a login flood could fill the host's disk. A forked child checks every few seconds; the parent
execs the upstream command, so Cowrie stays PID 1 and handles signals as before.
"""
import os
import sys
import time

BASE = os.environ.get("FALSEDOOR_COWRIE_VAR", "/cowrie/cowrie-git/var")
LOG_MAX = int(os.environ.get("FALSEDOOR_COWRIE_LOG_MAX_BYTES", 100 * 1024 * 1024))
# Directory -> total size. Oldest files go first. SSH host keys live beside these and are never touched.
DIRS = {
    "lib/cowrie/tty": int(os.environ.get("FALSEDOOR_COWRIE_TTY_MAX_BYTES", 100 * 1024 * 1024)),
    "lib/cowrie/downloads": int(os.environ.get("FALSEDOOR_COWRIE_DOWNLOADS_MAX_BYTES", 200 * 1024 * 1024)),
}


def prune(directory, limit):
    files = []
    for root, _dirs, names in os.walk(directory):
        for name in names:
            path = os.path.join(root, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            files.append((st.st_mtime, st.st_size, path))
    total = sum(size for _mtime, size, _path in files)
    for _mtime, size, path in sorted(files):
        if total <= limit:
            break
        try:
            os.remove(path)
            total -= size
        except OSError:
            pass


def check():
    for sub, limit in DIRS.items():
        prune(os.path.join(BASE, sub), limit)
    log = os.path.join(BASE, "log/cowrie/cowrie.json")
    try:
        # Cowrie appends (logtype = plain), so its next line lands at the start of the emptied file. The
        # agent, which reads twice a second, notices the file shrank and starts again from the top.
        if os.path.getsize(log) > LOG_MAX:
            os.truncate(log, 0)
    except OSError:
        pass


def main():
    if sys.argv[1:] == ["check-once"]:
        check()
        return
    if os.fork() == 0:
        while True:
            time.sleep(5)
            try:
                check()
            except Exception as e:  # keep guarding whatever happens
                print("falsedoor guard: %r" % e, file=sys.stderr)
    os.execv(sys.executable, [sys.executable] + sys.argv[1:])


if __name__ == "__main__":
    main()
