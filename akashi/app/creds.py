"""
Read the test-account credentials for an app-logic check.

These are logins for accounts the person controls, used to prove whether one
of their own accounts can reach another's data. They live in their own file,
never in the case file, and the file is refused unless only its owner can read
it (a real file, owned by you, permissions 600) — the same rule MONOMI's key
file uses, and the one ssh uses for private keys.

    {
      "alice": {"password": "..."},
      "bob":   {"password": "..."}
    }

A password is never printed, never logged, and never put into an AI prompt.
The reader hands back only the accounts the case names, so an unrelated login
in the file is left untouched.

For a case with login.session = "recorded" (v0.12.0), an account holds the
session recorded from the person's own browser instead of a password: the
one or two headers that browser sent, never more.

    {
      "alice": {"session": {"Authorization": "Bearer eyJ..."}},
      "bob":   {"session": {"Cookie": "sid=..."}}
    }

Only Authorization, Cookie and X-... headers (an app's own token header,
X-Auth-Token) are accepted: a session is a credential, not a way to set
the Host or anything else on a request. The same rules as a password: the
file must be 600, a session is never printed, logged or returned.
"""

import json
import os
import re
import stat

SESSION_HEADER = re.compile(r"(Authorization|Cookie|X-[A-Za-z0-9-]{1,60})", re.I)
MAX_SESSION_HEADERS = 3


class CredsError(ValueError):
    """The creds file can't be used; the message says why."""


def _check_perms(path: str) -> None:
    """Refuse a creds file others can read, the way ssh refuses a loose key.
    Skipped on native Windows, which has no POSIX permission bits."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise CredsError(f"no creds file at {path}")
    if stat.S_ISLNK(st.st_mode):
        raise CredsError(f"{path} is a symlink; use a real file")
    if os.name != "posix":
        return
    if st.st_uid != os.getuid():
        raise CredsError(f"{path} must be owned by you")
    if st.st_mode & 0o077:
        raise CredsError(f"{path} is readable by others; run: chmod 600 {path}")


def _read(path: str) -> dict:
    _check_perms(path)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise CredsError(f"can't read the creds file ({e})")
    if not isinstance(data, dict):
        raise CredsError("the creds file must be a JSON object of account -> {password} or {session}")
    return data


def load_sessions(path: str, accounts: list) -> dict:
    """{name: {header: value}} for exactly the accounts asked for, or
    CredsError: each account's recorded session (v0.12.0)."""
    data = _read(path)
    out = {}
    for name in accounts:
        session = (data.get(name) or {}).get("session") if isinstance(data.get(name), dict) else None
        if not isinstance(session, dict) or not session:
            raise CredsError(f"no recorded session for account {name!r} in the creds file")
        if len(session) > MAX_SESSION_HEADERS:
            raise CredsError(f"{name!r}: a session is at most {MAX_SESSION_HEADERS} headers")
        headers = {}
        for header, value in session.items():
            if not isinstance(header, str) or not SESSION_HEADER.fullmatch(header):
                raise CredsError(f"{name!r}: {header!r} isn't a session header "
                                 "(Authorization, Cookie or X-...)")
            if not isinstance(value, str) or not value.strip() or any(ch in value for ch in "\r\n\0"):
                raise CredsError(f"{name!r}: the {header} value must be one line of text")
            headers[header] = value.strip()
        out[name] = headers
    return out


def load_for(path: str, case) -> dict:
    """What the case's session type needs for each of its accounts: a
    password, or for a recorded session its headers. The one loader the
    app commands, the API and callers like hunter use."""
    if case.login.session == "recorded":
        return load_sessions(path, case.accounts)
    return load(path, case.accounts)


def load(path: str, accounts: list) -> dict:
    """{name: password} for exactly the accounts asked for, or CredsError.
    Only the named accounts are returned; anything else in the file is ignored."""
    data = _read(path)
    out = {}
    for name in accounts:
        entry = data.get(name)
        if not isinstance(entry, dict) or not isinstance(entry.get("password"), str):
            raise CredsError(f"no password for account {name!r} in the creds file")
        out[name] = entry["password"]
    return out
