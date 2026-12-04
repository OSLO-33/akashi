"""
Read and check an app-logic case file.

A case file is how a person tells AKASHI about one suspected application flaw
to prove. It is deliberately narrow: one check type, one resource, named
accounts. AKASHI never widens it — it proves exactly what the file says and
stops. Keeping the input this tight is what makes "stop at proof" real: there
is no id range to walk and no pattern to expand, because the file can't hold
one.

Two check types so far. Both ask "an account reaches something it should not,"
and both name a baseline account that IS allowed plus an `actor` that must not be.

"access_between_accounts" (object-level): can `actor` read a resource OWNED by
the `owner` account?

    type     = "access_between_accounts"
    base     = "https://app.example.com"
    resource = "/api/notes/2"        # one exact path, never a pattern
    owner    = "bob"                 # the account that owns it
    actor    = "alice"              # the account that must not reach it

"privileged_function" (function-level): can `actor`, a low-privilege account,
reach an admin-only endpoint that the `privileged` account can?

    type       = "privileged_function"
    base       = "https://app.example.com"
    resource   = "/api/admin/users"  # one admin-only endpoint
    privileged = "admin"             # the account that IS allowed (baseline)
    actor      = "alice"            # the low-privilege account that must not be
    login    = { path = "/api/login", user_field = "username",
                 password_field = "password", token_field = "token" }

`listed_in` (v0.9.0, access_between_accounts only, optional): up to 3
paths of lists the app shows to any signed-in account, such as a forum
feed or a member directory:

    listed_in = ["/api/posts/recent"]

When the actor can read the owner's object, AKASHI GETs these as the actor
first. If the app itself lists that object for the actor (under the
object's own "id" or "uuid", not a reference to it in some other field),
it is shared by design and ruled out, not called a bug. GETs only, the
same scope check and audit log as the resource.

`owner_tie` (v0.13.3, access_between_accounts only, optional): when true,
"confirmed" also needs the owner's own answer to be tied to the owner: it
names the owner's login, or holds one of `owner_marks` (up to 20 of the
owner's own ids or names, such as a user id or a username). A numeric mark
counts only under an owner-like field name (UserId, owner_id, author...).
Without a tie, the actor reading the object is inconclusive (reason
not_shown_owned): the object may be shared with every account, like a
public catalog page, so it's checked by hand rather than called a bug.

    owner_tie   = true
    owner_marks = ["22", "gym-a"]

`login.token_field` may be a dotted path (v0.8.0): "authentication.token"
reads the token one level down, as Juice Shop answers {"authentication":
{"token": ...}}.

How the login keeps you signed in is set by `login.session` (v0.5.0):
  "token"  (default) the login returns a token in its JSON body
           (`token_field`), sent back as `Authorization: Bearer <token>`.
  "cookie" the login sets a session cookie (`Set-Cookie`), sent back as
           `Cookie: ...` on every later request, the way a browser does.
           This is how most web apps (not just JSON APIs) keep a session.
  "recorded" (v0.12.0) no login at all: each account's session (a bearer
           token or a cookie) was recorded from the person's own browser and
           sits in the creds file instead of a password. Real sites put
           CAPTCHAs, 2FA and lockouts in front of a scripted login; a
           recorded session goes around none of them, it is simply the
           person's own signed-in browser. `check` names a path any signed-in
           account can read (a /me or settings page): AKASHI GETs it first as
           each account, and a session that isn't answered 200 there has
           expired, so the check stops as inconclusive instead of reading a
           refusal as "access control works".

               login = { session = "recorded", check = "/api/me" }

A GraphQL read (v0.13.0, access_between_accounts with a recorded session
only): `resource` is the GraphQL endpoint, and a `[graphql]` table holds the
one fixed query sent there by POST, plus `[graphql.check]`, the viewer query
each recorded session is checked with (alive = an ok answer, not just 200):

    resource = "/graphql"
    login    = { session = "recorded", check = "/graphql" }

    [graphql]
    operation = "GetNote"
    query     = '''query GetNote($id: ID!) { note(id: $id) { id text } }'''
    variables = '{"id": "2"}'          # JSON, optional

    [graphql.check]
    operation = "Me"
    query     = '''query Me { me { id } }'''

Queries only: the text is parsed (app/graphql.py) and a document holding
any mutation or subscription is refused here, before anything is sent.

A plain GET case on a host whose sessions only answer GraphQL (v0.13.2,
Whatnot: its check path /services/graphql/ 404s a GET) can hold
`[graphql.check]` alone, with no query of its own: the resource is still
one GET, and each session is checked with the viewer query by POST.

A GraphQL read's `listed_in` (v0.13.1) is up to 3 list queries the app shows
any signed-in account, each its own table, held to the same queries-only
rule. Like listed_in paths, they're sent only when the actor got the owner's
object, as the actor: if one lists the object under its own id, it's shared
by design, not a leak:

    [[graphql.listed_in]]
    operation = "SharedNotes"
    query     = '''query SharedNotes { sharedNotes { id owner text } }'''


A solo case (v0.13.0, access_between_accounts only) leaves out `actor`: it
asks only whether the owner's object is served with no login at all
(missing authentication), for when a second test account isn't ready yet.

`base` fixes the host; `resource` is one path under it. It must be https://,
with one exception (v0.7.6): a practice lab on this machine, such as crAPI or
Juice Shop running in Docker, may be http:// when its name ends in
.localhost (reserved for "this machine" by RFC 6761) AND every address it
resolves to is a loopback address. Both are checked when the case loads, so
a password never crosses a network unencrypted. Both accounts must
appear in the creds file (creds.py), which is separate so secrets never live
in the case file.
"""

import ipaddress
import socket
import tomllib
from dataclasses import dataclass

GETADDRINFO = socket.getaddrinfo   # swapped out in tests

TYPES = ("access_between_accounts", "privileged_function")
# The TOML key that names the baseline (allowed) account, per type. It loads
# into the Case's `owner` field either way, so one proof scaffold serves both.
_BASELINE_KEY = {"access_between_accounts": "owner", "privileged_function": "privileged"}
# A resource is one path, not a pattern: no "*", no ".." , must start with "/".
# This is part of the safety story, so it's checked, not assumed.
_BAD_IN_PATH = ("*", "..", " ")
MAX_LISTED = 3


class CaseError(ValueError):
    """The case file can't be used; the message says why. Nothing ran."""


SESSIONS = ("token", "cookie", "recorded")
RECORDED_KEYS = {"session", "check"}   # a recorded session never logs in, so nothing else


@dataclass(frozen=True)
class Login:
    path: str | None          # the login path; None for a recorded session (v0.12.0)
    user_field: str = "username"
    password_field: str = "password"
    token_field: str = "token"
    session: str = "token"    # "token" (JSON bearer), "cookie" (Set-Cookie) or "recorded"
    check: str | None = None  # recorded only: a path any signed-in account reads (session alive?)


@dataclass(frozen=True)
class Case:
    type: str
    base: str                 # e.g. https://app.example.com (scheme + host, no path)
    host: str                 # the host alone, for the scope check
    resource: str             # one path under base, e.g. /api/notes/2
    owner: str                # account that owns the resource
    actor: str | None         # account that should not reach it; None = a solo case (v0.13.0)
    login: Login
    listed_in: tuple = ()     # lists the app shows any account (v0.9.0)
    graphql: object = None    # app.graphql.Request: the one query sent to the resource (v0.13.0)
    graphql_check: object = None   # app.graphql.Request: the session check's viewer query
    graphql_listed: tuple = ()     # app.graphql.Request list queries: shared by design? (v0.13.1)
    owner_tie: bool = False        # confirmed only when the owner's answer is tied to the owner (v0.13.3)
    owner_marks: tuple = ()        # the owner's own ids/names that tie an answer to them (v0.13.3)

    @property
    def solo(self) -> bool:
        return self.actor is None

    @property
    def method(self) -> str:
        """How the resource is fetched: GET, or POST for a GraphQL read."""
        return "POST" if self.graphql is not None else "GET"

    @property
    def resource_url(self) -> str:
        return self.base + self.resource

    @property
    def login_url(self) -> str:
        """Where the session step goes: the login path, or for a recorded
        session the check path (a GET, never a POST)."""
        return self.base + (self.login.check if self.login.session == "recorded" else self.login.path)

    @property
    def accounts(self) -> list:
        """Every account name the check needs a login for."""
        return [self.owner] if self.actor is None else [self.owner, self.actor]


def _str(data: dict, key: str) -> str:
    v = data.get(key)
    if not isinstance(v, str) or not v.strip():
        raise CaseError(f"'{key}' is required and must be a non-empty string")
    return v.strip()


def _loopback_problem(host: str) -> str | None:
    """Why an http:// base on this host isn't allowed, or None when it's a
    practice lab on this machine: a .localhost name whose every address is
    loopback. The name alone isn't trusted (a hosts file can point it
    anywhere), and an address alone isn't enough (scope rules name hosts)."""
    if not (host == "localhost" or host.endswith(".localhost")):
        return f"{host} isn't a .localhost name"
    try:
        addrs = {info[4][0] for info in GETADDRINFO(host, None)}
    except OSError:
        return f"{host} doesn't resolve"
    try:
        loopback = bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_loopback for a in addrs)
    except ValueError:
        loopback = False
    return None if loopback else f"{host} doesn't resolve only to this machine"


def _check_base(base: str) -> tuple[str, str]:
    """(base, host). HTTPS only, a host, and no path/query/fragment, so the
    only path AKASHI ever requests is the resource (and the login path).

    Since v0.5.1 the host must be one clear host: no "@" (a login inside the
    URL) and no backslash, and the host requests will really connect to must
    be the one checked against the scope. With "https://evil.test\\@app.lab"
    urlsplit reads app.lab (in scope) while requests connects to evil.test,
    so the login, with the test account's password, would have gone there."""
    from urllib.parse import urlsplit
    from monomi.scope import named_host, request_host
    u = urlsplit(base)
    if u.scheme not in ("https", "http"):
        raise CaseError(f"'base' must start with https:// (got {base!r})")
    if not u.hostname:
        raise CaseError(f"'base' has no host (got {base!r})")
    if u.path not in ("", "/") or u.query or u.fragment:
        raise CaseError("'base' must be just scheme + host, e.g. https://app.example.com "
                        "(the path goes in 'resource')")
    if "@" in u.netloc or "\\" in base:
        raise CaseError(f"'base' must be just https:// and a host, with no '@' or backslash (got {base!r})")
    real = request_host(f"{u.scheme}://{u.netloc}/")
    if real is None or real != named_host(base):
        raise CaseError(f"'base' doesn't name one clear host to connect to (got {base!r})")
    if u.scheme == "http":
        problem = _loopback_problem(real)
        if problem:
            raise CaseError(f"'base' must start with https:// (http:// only for a practice lab on this "
                            f"machine, a .localhost name: {problem}; got {base!r})")
    return f"{u.scheme}://{u.netloc}", real


def _check_path(value: str, key: str) -> str:
    if not value.startswith("/"):
        raise CaseError(f"'{key}' must start with '/' (got {value!r})")
    if any(bad in value for bad in _BAD_IN_PATH):
        raise CaseError(f"'{key}' must be one exact path, with no '*', '..' or spaces (got {value!r})")
    return value


def load(path: str) -> Case:
    """Read a case file, or raise CaseError. Never touches the network."""
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise CaseError(f"no case file at {path}")
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise CaseError(f"can't read the case file ({e})")

    ctype = _str(data, "type")
    if ctype not in TYPES:
        raise CaseError(f"unknown case type {ctype!r} (AKASHI knows: {', '.join(TYPES)})")

    base, host = _check_base(_str(data, "base"))
    resource = _check_path(_str(data, "resource"), "resource")
    baseline_key = _BASELINE_KEY[ctype]   # "owner" or "privileged"
    owner = _str(data, baseline_key)
    if "actor" not in data and ctype == "access_between_accounts":
        actor = None        # a solo case (v0.13.0): owner vs no login only
    else:
        actor = _str(data, "actor")
    if owner == actor:
        raise CaseError(f"'{baseline_key}' and 'actor' must be two different accounts")

    login_raw = data.get("login")
    if not isinstance(login_raw, dict):
        raise CaseError("'login' must be a table, e.g. login = { path = \"/api/login\" }")
    session = login_raw.get("session", "token")
    if session not in SESSIONS:
        raise CaseError(f'login.session must be one of {SESSIONS} (got {session!r})')
    if session == "recorded":
        extra = sorted(set(login_raw) - RECORDED_KEYS)
        if extra:
            raise CaseError(f"a recorded session doesn't log in, so login takes only session and check "
                            f"(remove {', '.join(extra)})")
        login = Login(path=None, session=session, check=_check_path(_str(login_raw, "check"), "login.check"))
        return _finish(data, ctype, base, host, resource, owner, actor, login)
    if "check" in login_raw:
        raise CaseError("login.check is only for session = \"recorded\"")
    login = Login(
        path=_check_path(_str(login_raw, "path"), "login.path"),
        user_field=login_raw.get("user_field", "username"),
        password_field=login_raw.get("password_field", "password"),
        token_field=login_raw.get("token_field", "token"),
        session=session,
    )
    return _finish(data, ctype, base, host, resource, owner, actor, login)


def _finish(data, ctype, base, host, resource, owner, actor, login) -> Case:
    """The rest of the case (listed_in), the same for every session type."""
    listed_raw = data.get("listed_in", [])
    if not isinstance(listed_raw, list) or not all(isinstance(p, str) for p in listed_raw):
        raise CaseError("'listed_in' must be a list of paths, e.g. listed_in = [\"/api/posts/recent\"]")
    if listed_raw and ctype != "access_between_accounts":
        raise CaseError("'listed_in' only applies to access_between_accounts")
    if len(listed_raw) > MAX_LISTED:
        raise CaseError(f"'listed_in' holds at most {MAX_LISTED} paths")
    listed_in = tuple(_check_path(p.strip(), "listed_in") for p in listed_raw)
    if listed_in and actor is None:
        raise CaseError("'listed_in' needs an actor: a solo case has no one to list it for")
    gql, gql_check, gql_listed = _graphql(data, ctype, login, resource, listed_in)
    if gql_listed and actor is None:
        raise CaseError("'graphql.listed_in' needs an actor: a solo case has no one to list it for")
    tie, marks = _owner_tie(data, ctype, actor)
    return Case(ctype, base, host, resource, owner, actor, login, listed_in, gql, gql_check, gql_listed,
                tie, marks)


MAX_MARKS = 20


def _owner_tie(data: dict, ctype: str, actor) -> tuple:
    """owner_tie / owner_marks (v0.13.3): (bool, tuple of strings)."""
    tie = data.get("owner_tie", False)
    marks_raw = data.get("owner_marks", [])
    if not isinstance(tie, bool):
        raise CaseError("'owner_tie' must be true or false")
    if not isinstance(marks_raw, list) or not all(isinstance(m, (str, int)) and not isinstance(m, bool)
                                                  for m in marks_raw):
        raise CaseError("'owner_marks' must be a list of ids or names, e.g. owner_marks = [\"22\", \"gym-a\"]")
    if (tie or marks_raw) and ctype != "access_between_accounts":
        raise CaseError("'owner_tie' and 'owner_marks' only apply to access_between_accounts")
    if marks_raw and not tie:
        raise CaseError("'owner_marks' needs owner_tie = true")
    if tie and actor is None:
        raise CaseError("'owner_tie' needs an actor: a solo case has no one reading the owner's object")
    if len(marks_raw) > MAX_MARKS:
        raise CaseError(f"'owner_marks' holds at most {MAX_MARKS} values")
    marks = tuple(dict.fromkeys(str(m).strip() for m in marks_raw if str(m).strip()))
    return tie, marks


GRAPHQL_KEYS = {"operation", "query", "variables", "check", "listed_in"}
CHECK_KEYS = {"operation", "query", "variables"}   # variables only to refuse them clearly


def _gql_request(raw, where: str, keys: set):
    from akashi.app import graphql as gql_mod
    import json
    if not isinstance(raw, dict):
        raise CaseError(f"'{where}' must be a table with operation and query")
    extra = sorted(set(raw) - keys)
    if extra:
        raise CaseError(f"'{where}' doesn't take {', '.join(extra)}")
    operation, query = _str(raw, "operation"), raw.get("query")
    try:
        gql_mod.check_read(query, operation)
    except gql_mod.GraphQLRefused as e:
        raise CaseError(f"'{where}': {e}")
    variables = {}
    if "variables" in raw:
        try:
            variables = json.loads(raw["variables"]) if isinstance(raw["variables"], str) else None
        except ValueError as e:
            raise CaseError(f"'{where}.variables' isn't JSON ({e})")
        if not isinstance(variables, dict):
            raise CaseError(f"'{where}.variables' must be a JSON object, e.g. '{{\"id\": \"2\"}}'")
    return gql_mod.Request(operation, query, variables)


def _graphql(data, ctype, login, resource, listed_in):
    """(request, check request, list requests) for a GraphQL read, or
    (None, None, ())."""
    raw = data.get("graphql")
    if raw is None:
        return None, None, ()
    if ctype != "access_between_accounts":
        raise CaseError("'graphql' only applies to access_between_accounts")
    if login.session != "recorded":
        raise CaseError("a GraphQL read needs login.session = \"recorded\"")
    if listed_in and set(raw) != {"check"}:
        raise CaseError("a GraphQL read lists its lists as [[graphql.listed_in]] queries, not paths")
    if not isinstance(raw, dict):
        raise CaseError("'graphql' must be a table")
    if set(raw) == {"check"}:      # v0.13.2: a GET case checked with a GraphQL viewer query
        check = _gql_request(raw["check"], "graphql.check", CHECK_KEYS)
        if check.variables:
            raise CaseError("'graphql.check' takes no variables: it's a viewer query any account can ask")
        return None, check, ()
    if login.check != resource:
        raise CaseError("for a GraphQL read, login.check must be the GraphQL endpoint (the resource), "
                        f"got {login.check!r}")
    request = _gql_request(raw, "graphql", GRAPHQL_KEYS)
    if "check" not in raw:
        raise CaseError("a GraphQL read needs [graphql.check]: the viewer query each session is checked with")
    check = _gql_request(raw["check"], "graphql.check", CHECK_KEYS)
    if check.variables:
        raise CaseError("'graphql.check' takes no variables: it's a viewer query any account can ask")
    lists_raw = raw.get("listed_in", [])
    if not isinstance(lists_raw, list):
        raise CaseError("'graphql.listed_in' must be [[graphql.listed_in]] tables of operation and query")
    if len(lists_raw) > MAX_LISTED:
        raise CaseError(f"'graphql.listed_in' holds at most {MAX_LISTED} queries")
    lists = tuple(_gql_request(x, "graphql.listed_in", CHECK_KEYS) for x in lists_raw)
    return request, check, lists
