"""
Recorded sessions (v0.12.0): an app-logic check signed in with a session
recorded from the person's own browser, never a scripted login. No test
touches the network: a fake sender stands in, every name is .test.
"""

import json
import os

import pytest

from akashi import cli
from akashi.app import case as case_mod
from akashi.app import commands
from akashi.app import creds as creds_mod
from akashi.proofs import access, privileged
from akashi.verdict import CONFIRMED, INCONCLUSIVE, RULED_OUT

CASE_TOML = """\
type     = "access_between_accounts"
base     = "https://app.41xlab.test"
resource = "/api/notes/2"
owner    = "bob"
actor    = "alice"
login    = { session = "recorded", check = "/api/me" }
"""
SESSIONS = {"bob": {"session": {"Authorization": "Bearer BOB"}},
            "alice": {"session": {"Cookie": "sid=ALICE"}}}
F = access.Fetched
SECRET = '{"id": 2, "owner": "bob", "text": "secret"}'


def write(tmp_path, text, name="case.toml"):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def creds_file(tmp_path, data=None, mode=0o600):
    p = tmp_path / "creds.json"
    p.write_text(json.dumps(SESSIONS if data is None else data))
    os.chmod(p, mode)
    return str(p)


# --- the case file -------------------------------------------------------

def test_a_recorded_case_loads_with_no_login_path(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML))
    assert c.login.session == "recorded" and c.login.path is None
    assert c.login.check == "/api/me"
    assert c.login_url == "https://app.41xlab.test/api/me"   # the session step is the check GET


@pytest.mark.parametrize("login, msg", [
    ('{ session = "recorded" }', "'check' is required"),
    ('{ session = "recorded", check = "api/me" }', "must start with"),
    ('{ session = "recorded", check = "/api/*" }', "one exact path"),
    ('{ session = "recorded", check = "/api/me", path = "/api/login" }', "remove path"),
    ('{ session = "recorded", check = "/api/me", password_field = "pw" }', "remove password_field"),
    ('{ path = "/api/login", check = "/api/me" }', "only for session"),
])
def test_bad_recorded_logins_are_refused(tmp_path, login, msg):
    bad = CASE_TOML.replace('{ session = "recorded", check = "/api/me" }', login)
    with pytest.raises(case_mod.CaseError, match=msg):
        case_mod.load(write(tmp_path, bad))


def test_token_and_cookie_cases_still_load_as_before(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML.replace(
        '{ session = "recorded", check = "/api/me" }', '{ path = "/api/login" }')))
    assert c.login.session == "token" and c.login_url == "https://app.41xlab.test/api/login"
    assert c.login.check is None


# --- the creds file ------------------------------------------------------

def test_sessions_load_for_exactly_the_named_accounts(tmp_path):
    path = creds_file(tmp_path, {**SESSIONS, "carol": {"password": "c"}})
    assert creds_mod.load_sessions(path, ["bob", "alice"]) == {
        "bob": {"Authorization": "Bearer BOB"}, "alice": {"Cookie": "sid=ALICE"}}


def test_load_for_picks_sessions_or_passwords_by_the_case(tmp_path):
    case = case_mod.load(write(tmp_path, CASE_TOML))
    assert creds_mod.load_for(creds_file(tmp_path), case)["bob"] == {"Authorization": "Bearer BOB"}
    token_case = case_mod.load(write(tmp_path, CASE_TOML.replace(
        '{ session = "recorded", check = "/api/me" }', '{ path = "/api/login" }'), "t.toml"))
    pw = creds_file(tmp_path, {"bob": {"password": "b"}, "alice": {"password": "a"}})
    assert creds_mod.load_for(pw, token_case) == {"bob": "b", "alice": "a"}


def test_an_account_with_only_a_password_has_no_session(tmp_path):
    path = creds_file(tmp_path, {"bob": {"password": "b"}, "alice": SESSIONS["alice"]})
    with pytest.raises(creds_mod.CredsError, match="no recorded session for account 'bob'"):
        creds_mod.load_sessions(path, ["bob", "alice"])


@pytest.mark.parametrize("session, msg", [
    ({"Host": "evil.test"}, "isn't a session header"),
    ({"User-Agent": "x"}, "isn't a session header"),
    ({"Authorization": "Bearer A\r\nX-Evil: 1"}, "one line"),
    ({"Authorization": ""}, "one line"),
    ({"Cookie": "a", "X-A": "b", "X-B": "c", "X-C": "d"}, "at most 3"),
    ({}, "no recorded session"),
])
def test_a_session_is_only_a_credential(tmp_path, session, msg):
    path = creds_file(tmp_path, {"bob": {"session": session}})
    with pytest.raises(creds_mod.CredsError, match=msg):
        creds_mod.load_sessions(path, ["bob"])


def test_an_apps_own_token_header_is_allowed(tmp_path):
    path = creds_file(tmp_path, {"bob": {"session": {"X-Auth-Token": "T"}}})
    assert creds_mod.load_sessions(path, ["bob"]) == {"bob": {"X-Auth-Token": "T"}}


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")
def test_a_world_readable_sessions_file_is_refused(tmp_path):
    with pytest.raises(creds_mod.CredsError, match="readable by others"):
        creds_mod.load_sessions(creds_file(tmp_path, mode=0o644), ["bob"])


# --- the proof -----------------------------------------------------------

class Scope:
    def match(self, host):
        return type("M", (), {"allowed": True, "rule": "*.test"})()


def item(ctype="access_between_accounts", resource="/api/notes/2", owner="bob"):
    c = case_mod.Case(ctype, "https://app.41xlab.test", "app.41xlab.test", resource, owner, "alice",
                      case_mod.Login(None, session="recorded", check="/api/me"))
    return {"id": "A1", "targets": {"case": c, "passwords": {
        owner: {"Authorization": "Bearer BOB"}, "alice": {"Cookie": "sid=ALICE"}}}}


def run(responses, prove=access.prove, **kw):
    calls, queue = [], list(responses)

    def send(method, url, headers, body):
        calls.append({"method": method, "url": url, "auth": headers.get("Authorization"),
                      "cookie": headers.get("Cookie"), "body": body})
        return queue.pop(0)
    v = prove(item(**kw), scope=Scope(), send=send, sleep=lambda s: None)
    return v, calls


def test_confirmed_with_recorded_sessions_and_no_login_sent():
    v, calls = run([F(200, '{"me": "bob"}'), F(200, SECRET),     # bob's session alive, bob reads
                    F(401, ""),                                    # no login: not public
                    F(200, '{"me": "alice"}'), F(200, SECRET)])    # alice's session alive, alice reads
    assert v.status == CONFIRMED
    assert all(c["method"] == "GET" and c["body"] is None for c in calls)   # never a POST, never a body
    assert [c["url"].split(".test")[1] for c in calls] == ["/api/me", "/api/notes/2", "/api/notes/2",
                                                           "/api/me", "/api/notes/2"]


def test_each_account_is_sent_its_own_recorded_session():
    _, calls = run([F(200, ""), F(200, SECRET), F(401, ""), F(200, ""), F(200, SECRET)])
    assert calls[0]["auth"] == "Bearer BOB" and calls[1]["auth"] == "Bearer BOB"
    assert calls[2]["auth"] is None and calls[2]["cookie"] is None           # the no-login request
    assert calls[3]["cookie"] == "sid=ALICE" and calls[4]["cookie"] == "sid=ALICE"
    assert calls[3]["auth"] is None                                           # never bob's token


def test_an_expired_owner_session_proves_nothing():
    v, calls = run([F(401, "")])
    assert v.status == INCONCLUSIVE and v.reason == access.SESSION_EXPIRED
    assert "recorded session for bob no longer works" in v.headline and "record a new one" in v.headline
    assert len(calls) == 1


def test_an_expired_actor_session_is_never_read_as_access_control():
    # Without the check GET, alice's dead session would get 401 on the note and
    # be read as "refused": a missed bug. It must stop as inconclusive instead.
    v, calls = run([F(200, ""), F(200, SECRET), F(401, ""), F(401, "")])
    assert v.status == INCONCLUSIVE and v.reason == access.SESSION_EXPIRED
    assert "alice" in v.headline
    assert calls[-1]["url"].endswith("/api/me")    # alice never asked for the note


def test_a_live_actor_that_is_refused_is_ruled_out():
    v, _ = run([F(200, ""), F(200, SECRET), F(401, ""), F(200, ""), F(404, '{"error": "nope"}')])
    assert v.status == RULED_OUT


def test_a_session_header_never_reaches_the_verdict():
    v, _ = run([F(200, ""), F(200, SECRET), F(401, ""), F(200, ""), F(200, SECRET)])
    text = json.dumps([v.headline, v.evidence, v.fix])
    assert "BOB" not in text and "ALICE" not in text


def test_privileged_checks_use_recorded_sessions_too():
    v, calls = run([F(200, ""), F(200, '{"users": []}'), F(401, ""), F(200, ""), F(200, '{"users": []}')],
                   prove=privileged.prove, ctype="privileged_function", resource="/api/admin/users",
                   owner="admin")
    assert v.status == CONFIRMED and all(c["method"] == "GET" for c in calls)
    v, _ = run([F(403, "")], prove=privileged.prove, ctype="privileged_function",
               resource="/api/admin/users", owner="admin")
    assert v.status == INCONCLUSIVE and v.reason == access.SESSION_EXPIRED


# --- the plan and the commands -------------------------------------------

def test_the_plan_shows_no_post_for_recorded_sessions(tmp_path):
    case = case_mod.load(write(tmp_path, CASE_TOML))
    reqs = commands.plan_requests(case)
    assert [m for m, _, _ in reqs] == ["GET"] * 5
    assert "recorded session still works" in reqs[0][2] and "no login is sent" in reqs[3][2]
    assert "no POST at all" in commands._plan_lines(case)[-1]


def test_verify_runs_end_to_end_on_recorded_sessions(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("AKASHI_HOME", str(tmp_path))
    (tmp_path / "scope.txt").write_text("app.41xlab.test\n")
    queue = [F(200, ""), F(200, SECRET), F(401, ""), F(200, ""), F(200, SECRET)]
    monkeypatch.setattr(access, "_send", lambda m, u, h, b: queue.pop(0))
    monkeypatch.setattr(access.time, "sleep", lambda s: None)
    monkeypatch.setattr(cli, "_ask", lambda p: "yes")
    code = cli.main(["app", "verify", write(tmp_path, CASE_TOML), "--scope", str(tmp_path / "scope.txt"),
                     "--creds", creds_file(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0 and "confirmed" in out and "BOB" not in out and "ALICE" not in out


# --- v0.12.1: a password field, caught with no password to search for ----

DUMP = json.dumps({"users": [{"username": "carol", "password": "c-secret"},
                             {"username": "bob", "email": "bob@41xlab.test", "password": "hunter2!"}]})


def test_a_dump_of_the_owners_password_field_is_confirmed_on_recorded_sessions():
    # recorded sessions hold no password, yet anyone reading bob's record with
    # its password field is still caught (VAmPI's /users/v1/_debug)
    v, _ = run([F(200, ""), F(200, DUMP), F(200, DUMP)], resource="/users/v1/_debug")
    assert v.status == CONFIRMED and v.reason == access.SECRET_EXPOSED
    assert "anyone, with no login, gets bob's password field" in v.headline
    assert "hunter2" not in json.dumps([v.headline, v.evidence, v.fix])     # the value is never kept


def test_the_actor_getting_the_owners_password_field_is_confirmed():
    mine = json.dumps({"username": "bob", "note": "x"})
    theirs = json.dumps({"username": "bob", "pwd": "hunter2!", "viewer": "alice"})
    v, _ = run([F(200, ""), F(200, mine), F(401, ""), F(200, ""), F(200, theirs)])
    assert v.status == CONFIRMED and v.reason == access.SECRET_EXPOSED and "alice gets bob's" in v.headline


@pytest.mark.parametrize("record", [
    '{"username": "bob", "password": "********"}',          # masked
    '{"username": "bob", "password": "redacted"}',
    '{"username": "bob", "password": ""}',                  # empty
    '{"username": "bob", "password_changed": "2026-01-01"}',  # not a password field
    '{"username": "carol", "password": "c-secret"}',        # someone else's record only
    '{"username": "bobby", "password": "x9x9x9x9"}',        # a longer name, not bob
])
def test_these_are_not_a_password_field_of_the_owner(record):
    assert access._password_field(record, "bob") is None


def test_a_nested_record_is_read_one_object_at_a_time():
    assert access._password_field('{"data": {"user": {"username": "bob", "passwd": "p4ss"}}}', "bob") == "passwd"


def test_a_public_page_without_a_password_field_is_still_just_public():
    page = '{"username": "bob", "bio": "hi"}'
    v, _ = run([F(200, ""), F(200, page), F(200, page)], resource="/users/v1/bob")
    assert v.status == INCONCLUSIVE and "public resource" in v.headline


# --- v0.12.1: a busy site is not an expired session ----------------------

@pytest.mark.parametrize("status", [429, 503, 408])
def test_a_rate_limited_session_check_is_not_an_expired_session(status):
    v, _ = run([F(status, "")])
    assert v.status == INCONCLUSIVE and v.reason == access.RATE_LIMITED
    assert "rate limited or timed out" in v.headline and "record a new one" not in v.headline


def test_a_401_on_the_session_check_is_still_an_expired_session():
    v, _ = run([F(401, "")])
    assert v.reason == access.SESSION_EXPIRED and "record a new one" in v.headline


def test_privileged_checks_tell_busy_from_expired_too():
    v, _ = run([F(429, "")], prove=privileged.prove, ctype="privileged_function",
               resource="/api/admin/users", owner="admin")
    assert v.reason == access.RATE_LIMITED
