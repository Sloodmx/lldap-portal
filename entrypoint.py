import os
import sys

MAX_ID = 2 ** 32 - 2


def _exit_error(message: str) -> None:
    print(f"[entrypoint] {message}", file=sys.stderr)
    sys.exit(1)


def _int_env(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except (ValueError, OverflowError):
        _exit_error(f"invalid {name}={raw!r}: expected an integer between 1 and {MAX_ID}")
    if not 1 <= value <= MAX_ID:
        _exit_error(f"invalid {name}={value}: expected an integer between 1 and {MAX_ID}")
    return value


_raw_data_dir = (os.environ.get("DATA_DIR") or "/app/data").strip() or "/app/data"
DATA_DIR = os.path.realpath(os.path.abspath(_raw_data_dir))
if DATA_DIR == os.path.sep:
    _exit_error("refusing unsafe DATA_DIR: '/'")

APP_UID = _int_env("APP_UID", 1000)
APP_GID = _int_env("APP_GID", 1000)


def fix_ownership() -> None:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
    except OSError as e:
        print(f"[entrypoint] data folder cannot be created: {e}", file=sys.stderr)
        return

    entries = [DATA_DIR]
    try:
        entries.extend(os.path.join(DATA_DIR, name) for name in os.listdir(DATA_DIR))
    except OSError as e:
        print(f"[entrypoint] cannot list data folder {DATA_DIR}: {e}", file=sys.stderr)
    for path in entries:
        if path != DATA_DIR and os.path.islink(path):
            print(f"[entrypoint] symbolic link skipped: {path}", file=sys.stderr)
            continue
        try:
            # Never follow a link here: this runs as root in a folder the app can write to.
            os.chown(path, APP_UID, APP_GID, follow_symlinks=path == DATA_DIR)
        except OSError as e:
            print(f"[entrypoint] chown skipped on {path}: {e}", file=sys.stderr)


def drop_privileges() -> None:
    os.setgroups([])
    os.setgid(APP_GID)
    os.setuid(APP_UID)


def main() -> None:
    if os.geteuid() == 0:
        fix_ownership()
        try:
            drop_privileges()
        except OSError as e:
            print(f"[entrypoint] cannot drop privileges: {e} - refusing to run as root",
                  file=sys.stderr)
            sys.exit(1)
        if os.geteuid() == 0 or os.getegid() == 0:
            print(f"[entrypoint] privileges were not dropped "
                  f"(uid={os.geteuid()}, gid={os.getegid()}) - refusing to run as root",
                  file=sys.stderr)
            sys.exit(1)
    else:
        print(f"[entrypoint] already without privileges (uid={os.geteuid()}): "
              f"permissions of {DATA_DIR} unchanged", file=sys.stderr)

    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
