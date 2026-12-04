"""
App-logic milestone 1: the case file, the creds file, and the
access_between_accounts proof. No test touches the network — a fake sender
stands in — and the planted data is all .test / made up.
"""

import json
import os

import pytest

from akashi.app import case as case_mod
from akashi.app import creds as creds_mod
from akashi.proofs import access
from akashi.verdict import CONFIRMED, INCONCLUSIVE, RULED_OUT

CASE_TOML = """\
type     = "access_between_accounts"
base     = "https://app.41xlab.test"
resource = "/api/notes/2"
owner    = "bob"
actor    = "alice"
login    = { path = "/api/login" }
"""


# --- case file ------------------------------------------------------------------

def write(tmp_path, text, name="case.toml"):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def test_a_good_case_loads(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML))
    assert c.type == "access_between_accounts"
    assert c.host == "app.41xlab.test"
    assert c.resource_url == "https://app.41xlab.test/api/notes/2"
    assert c.login_url == "https://app.41xlab.test/api/login"
    assert c.accounts == ["bob", "alice"]


@pytest.mark.parametrize("field, value, msg", [
    ("type", 'type = "sql_injection"', "unknown case type"),
    ("base", 'base = "http://app.41xlab.test"', "must start with https"),
    ("base", 'base = "https://app.41xlab.test/api"', "just scheme"),
    ("resource", 'resource = "/api/notes/*"', "one exact path"),
    ("resource", 'resource = "api/notes/2"', "must start with"),
    ("resource", 'resource = "/api/../etc"', "one exact path"),
])
def test_bad_fields_are_refused(tmp_path, field, value, msg):
    bad = "\n".join(value if ln.startswith(field + " ") else ln for ln in CASE_TOML.splitlines())
    with pytest.raises(case_mod.CaseError, match=msg):
        case_mod.load(write(tmp_path, bad))


def test_owner_and_actor_must_differ(tmp_path):
    bad = CASE_TOML.replace('actor    = "alice"', 'actor    = "bob"')
    with pytest.raises(case_mod.CaseError, match="two different accounts"):
        case_mod.load(write(tmp_path, bad))


def test_a_missing_file_is_a_clean_error(tmp_path):
    with pytest.raises(case_mod.CaseError, match="no case file"):
        case_mod.load(str(tmp_path / "nope.toml"))


# --- creds file -----------------------------------------------------------------

def creds_file(tmp_path, data=None, mode=0o600):
    p = tmp_path / "creds.json"
    p.write_text(json.dumps(data if data is not None else
                            {"alice": {"password": "a"}, "bob": {"password": "b"}}))
    os.chmod(p, mode)
    return str(p)


def test_creds_returns_only_the_named_accounts(tmp_path):
    path = creds_file(tmp_path, {"alice": {"password": "a"}, "bob": {"password": "b"},
                                 "carol": {"password": "c"}})
    got = creds_mod.load(path, ["bob", "alice"])
    assert got == {"bob": "b", "alice": "a"}  # carol left untouched


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")
def test_a_world_readable_creds_file_is_refused(tmp_path):
    path = creds_file(tmp_path, mode=0o644)
    with pytest.raises(creds_mod.CredsError, match="readable by others"):
        creds_mod.load(path, ["alice"])


def test_a_missing_account_is_refused(tmp_path):
    path = creds_file(tmp_path, {"alice": {"password": "a"}})
    with pytest.raises(creds_mod.CredsError, match="no password for account 'bob'"):
        creds_mod.load(path, ["bob"])


# --- the proof ------------------------------------------------------------------

class Scope:
    """Every host in scope, rule '*.test'. A real scope has the same surface."""
    def __init__(self, allowed=True):
        self.allowed = allowed

    def match(self, host):
        return type("M", (), {"allowed": self.allowed, "rule": "*.test" if self.allowed else None})()


def item():
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      "/api/notes/2", "bob", "alice", case_mod.Login("/api/login"))
    return {"id": "A1", "targets": {"case": c, "passwords": {"bob": "bpw", "alice": "apw"}}}


def sender(responses):
    """A fake send() that returns queued Fetched objects and records calls."""
    calls = []

    def send(method, url, headers, body):
        calls.append({"method": method, "url": url, "auth": headers.get("Authorization"),
                      "cookie": headers.get("Cookie"), "body": body})
        return responses.pop(0)
    return send, calls


F = access.Fetched
SECRET = '{"id": 2, "owner": "bob", "text": "secret"}'


def run(responses, scope=None):
    send, calls = sender(list(responses))
    v = access.prove(item(), scope=scope or Scope(), send=send, sleep=lambda s: None)
    return v, calls


def test_confirmed_when_actor_reads_the_owners_resource():
    v, calls = run([F(200, '{"token": "OWN"}'), F(200, SECRET),      # owner login + read
                    F(401, ""),                                       # anon: not public
                    F(200, '{"token": "ACT"}'), F(200, SECRET)])      # actor login + read
    assert v.status == CONFIRMED
    assert "no copy of the data is kept" in " ".join(v.evidence)
    # the secret body itself is never stored on the verdict
    assert "secret" not in json.dumps(v.evidence)


def test_ruled_out_when_the_actor_is_refused():
    v, _ = run([F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""),
                F(200, '{"token": "ACT"}'), F(404, '{"error": "not found"}')])
    assert v.status == RULED_OUT


def test_a_public_resource_is_not_a_flaw():
    v, _ = run([F(200, '{"token": "OWN"}'), F(200, SECRET), F(200, SECRET)])  # anon also 200
    assert v.status == INCONCLUSIVE
    assert "public resource" in v.headline


def test_no_owner_baseline_means_nothing_to_prove():
    v, _ = run([F(200, '{"token": "OWN"}'), F(500, "")])  # owner can't even read it
    assert v.status == INCONCLUSIVE
    assert "baseline" in v.headline


def test_a_failed_login_is_inconclusive_not_confirmed():
    v, _ = run([F(401, "")])  # owner login fails
    assert v.status == INCONCLUSIVE


def test_out_of_scope_sends_nothing():
    v, calls = run([], scope=Scope(allowed=False))
    assert v.status == INCONCLUSIVE and "not in the approved scope" in v.headline
    assert calls == []  # fail-closed: nothing was sent


def test_only_the_resource_and_login_paths_are_ever_requested():
    _, calls = run([F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""),
                    F(200, '{"token": "ACT"}'), F(200, SECRET)])
    urls = {c["url"] for c in calls}
    assert urls == {"https://app.41xlab.test/api/login", "https://app.41xlab.test/api/notes/2"}
    methods = {c["method"] for c in calls}
    assert methods == {"POST", "GET"}  # POST only to login, GET only to the resource


def test_the_password_is_sent_only_to_the_login_path():
    _, calls = run([F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""),
                    F(200, '{"token": "ACT"}'), F(200, SECRET)])
    for c in calls:
        if c["body"] is not None:                       # only login carries a body
            assert c["url"].endswith("/api/login")
        if c["method"] == "GET":
            assert c["body"] is None                    # the resource GET carries no password


# --- the akashi app commands (plan / verify / recheck), no network ---------------

from akashi import cli  # noqa: E402

CASE_LIVE = CASE_TOML.replace("app.41xlab.test", "app.41xlab.test")  # host used below


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("AKASHI_HOME", str(tmp_path))
    casep = write(tmp_path, CASE_TOML)
    scope = tmp_path / "scope.txt"
    scope.write_text("app.41xlab.test\n*.41xlab.test\n")
    creds = tmp_path / "creds.json"
    creds.write_text(json.dumps({"bob": {"password": "bpw"}, "alice": {"password": "apw"}}))
    os.chmod(creds, 0o600)
    return {"case": casep, "scope": str(scope), "creds": str(creds), "tmp": tmp_path}


def fake_proof(monkeypatch, responses):
    """Make access._send return queued Fetched objects, so the real command
    runs end to end with no network."""
    queue = list(responses)

    def send(method, url, headers, body):
        return queue.pop(0)
    monkeypatch.setattr(access, "_send", send)
    monkeypatch.setattr(access.time, "sleep", lambda s: None)   # no real 1 s pacing in tests


def test_app_plan_sends_nothing(lab, capsys, monkeypatch):
    called = {"sent": False}
    monkeypatch.setattr(access, "_send", lambda *a: called.__setitem__("sent", True))
    assert cli.main(["app", "plan", lab["case"]]) == 0
    out = capsys.readouterr().out
    assert "can alice read bob's /api/notes/2" in out and not called["sent"]


def test_app_verify_needs_a_yes(lab, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_ask", lambda p: "no")
    fake_proof(monkeypatch, [])  # nothing should be sent
    code = cli.main(["app", "verify", lab["case"], "--scope", lab["scope"], "--creds", lab["creds"]])
    assert code == 1 and "Nothing was sent" in capsys.readouterr().out


def test_app_verify_confirms_then_recheck_sees_the_fix(lab, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_ask", lambda p: "yes")
    # verify: vulnerable -> confirmed
    fake_proof(monkeypatch, [F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""),
                             F(200, '{"token": "ACT"}'), F(200, SECRET)])
    assert cli.main(["app", "verify", lab["case"], "--scope", lab["scope"], "--creds", lab["creds"]]) == 0
    out = capsys.readouterr().out
    assert "confirmed" in out and "Fix:" in out

    # recheck: fixed -> actor now 404 -> ruled_out -> "fixed"
    fake_proof(monkeypatch, [F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""),
                             F(200, '{"token": "ACT"}'), F(404, '{"error": "not found"}')])
    assert cli.main(["app", "recheck", lab["case"], "--scope", lab["scope"], "--creds", lab["creds"]]) == 0
    assert "fixed" in capsys.readouterr().out


def test_recheck_needs_a_prior_confirmation(lab, capsys, monkeypatch):
    fake_proof(monkeypatch, [])
    code = cli.main(["app", "recheck", lab["case"], "--scope", lab["scope"], "--creds", lab["creds"]])
    assert code == 2 and "no confirmed finding" in capsys.readouterr().out


def test_verify_refuses_a_loose_creds_file(lab, capsys, monkeypatch):
    os.chmod(lab["creds"], 0o644)
    monkeypatch.setattr(cli, "_ask", lambda p: "yes")
    code = cli.main(["app", "verify", lab["case"], "--scope", lab["scope"], "--creds", lab["creds"]])
    assert code == 2 and "readable by others" in capsys.readouterr().out


# --- v0.5.0: cookie-session login -----------------------------------------------

def test_login_session_defaults_to_token_and_accepts_cookie(tmp_path):
    assert case_mod.load(write(tmp_path, CASE_TOML)).login.session == "token"
    toml = CASE_TOML.replace('login    = { path = "/api/login" }',
                             'login    = { path = "/api/login", session = "cookie" }')
    assert case_mod.load(write(tmp_path, toml)).login.session == "cookie"


def test_a_bad_session_mode_is_refused(tmp_path):
    toml = CASE_TOML.replace('login    = { path = "/api/login" }',
                             'login    = { path = "/api/login", session = "oauth" }')
    with pytest.raises(case_mod.CaseError, match="login.session must be"):
        case_mod.load(write(tmp_path, toml))


def cookie_item():
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      "/api/notes/2", "bob", "alice",
                      case_mod.Login("/api/login", session="cookie"))
    return {"id": "A1", "targets": {"case": c, "passwords": {"bob": "bpw", "alice": "apw"}}}


def run_cookie(responses):
    send, calls = sender(list(responses))
    v = access.prove(cookie_item(), scope=Scope(), send=send, sleep=lambda s: None)
    return v, calls


def test_cookie_login_carries_the_session_cookie_on_later_requests():
    # Login sets a cookie (empty JSON body); the resource GET sends it back
    v, calls = run_cookie([F(200, "{}", cookie="sid=OWN"), F(200, SECRET),      # owner
                           F(401, ""),                                          # anon: not public
                           F(200, "{}", cookie="sid=ACT"), F(200, SECRET)])     # actor
    assert v.status == CONFIRMED
    gets = [c for c in calls if c["method"] == "GET"]
    assert gets[0]["cookie"] == "sid=OWN"      # owner's cookie on the owner read
    assert gets[1]["cookie"] is None           # the anon read carries no cookie
    assert gets[2]["cookie"] == "sid=ACT"      # actor's cookie on the actor read
    assert all(c["auth"] is None for c in calls)   # no bearer token anywhere in cookie mode


def test_a_cookie_login_that_sets_no_cookie_is_inconclusive():
    # 200 but no Set-Cookie: the login didn't actually start a session
    v, _ = run_cookie([F(200, "{}", cookie="")])
    assert v.status == INCONCLUSIVE and "owner" in v.headline


def test_token_mode_still_sends_a_bearer_and_no_cookie():
    _, calls = run([F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""),
                    F(200, '{"token": "ACT"}'), F(200, SECRET)])
    gets = [c for c in calls if c["method"] == "GET"]
    assert gets[0]["auth"] == "Bearer OWN" and gets[2]["auth"] == "Bearer ACT"
    assert all(c["cookie"] is None for c in calls)


def test_real_send_captures_the_responses_cookies(monkeypatch):
    # The real _send must turn a response's Set-Cookie into "name=value; ..."
    class FakeCookie:
        def __init__(self, name, value):
            self.name, self.value = name, value

    class FakeResp:
        status_code = 200
        text = "{}"
        cookies = [FakeCookie("sid", "abc"), FakeCookie("csrf", "xyz")]

    import requests
    monkeypatch.setattr(requests, "request", lambda *a, **k: FakeResp())
    got = access._send("POST", "https://app.41xlab.test/api/login", {}, b"{}")
    assert got.status == 200 and got.cookie == "sid=abc; csrf=xyz"


# --- v0.5.1: a base must name one clear host (from Monomi's v1.25 review) -----
# Real requests/urllib3 URL parsing: a faked parser would hide the disagreement.

def connects_to(url):
    """Where requests would really open a connection for this URL."""
    import requests
    from urllib3.util import parse_url
    return parse_url(requests.Request("GET", url).prepare().url).host


@pytest.mark.parametrize("value", [
    "base = 'https://evil.test\\@app.41xlab.test'",   # TOML literal string: one backslash
    'base = "https://evil.test@app.41xlab.test"',
    'base = "https://user:pw@app.41xlab.test"',
])
def test_a_base_that_hides_where_it_connects_is_refused(tmp_path, value):
    bad = "\n".join(value if ln.startswith("base ") else ln for ln in CASE_TOML.splitlines())
    with pytest.raises(case_mod.CaseError, match="no '@' or backslash"):
        case_mod.load(write(tmp_path, bad))


def test_the_backslash_trick_is_real_and_would_have_sent_the_login_elsewhere():
    # what v0.5.0 accepted: the scope saw app.41xlab.test, the login went to evil.test
    assert connects_to("https://evil.test\\@app.41xlab.test/api/login") == "evil.test"


def test_a_base_with_a_port_or_odd_case_still_loads(tmp_path):
    good = CASE_TOML.replace('base     = "https://app.41xlab.test"',
                             'base     = "https://APP.41xlab.test:8443"')
    c = case_mod.load(write(tmp_path, good))
    assert c.host == "app.41xlab.test"
    assert connects_to(c.login_url) == c.host


def test_the_real_sender_never_sends_an_ambiguous_url(monkeypatch):
    import requests

    def boom(*args, **kwargs):
        raise AssertionError("a request was sent")
    monkeypatch.setattr(requests, "request", boom)
    got = access._send("POST", "https://evil.test\\@app.41xlab.test/api/login", {}, b'{"password": "x"}')
    assert got.status is None and got.error.startswith("refused, not sent")


def test_the_real_sender_still_sends_a_clear_url(monkeypatch):
    import requests
    seen = []

    class R:
        status_code, text, cookies = 200, "ok", []
    monkeypatch.setattr(requests, "request", lambda method, url, **kw: seen.append(url) or R())
    got = access._send("GET", "https://app.41xlab.test/api/notes/2", {}, None)
    assert got.status == 200 and seen == ["https://app.41xlab.test/api/notes/2"]


# --- v0.7.6: practice labs on this machine may be http:// -----------------------

LAB_CASE = CASE_TOML.replace('base     = "https://app.41xlab.test"', 'base     = "http://crapi.gym.localhost:8888"')


def resolves_to(monkeypatch, *addrs):
    def fake(host, port, *a, **kw):
        if not addrs:
            raise OSError("no such host")
        return [(None, None, None, "", (a, 0)) for a in addrs]
    monkeypatch.setattr(case_mod, "GETADDRINFO", fake)


def test_a_localhost_lab_may_be_http(tmp_path, monkeypatch):
    resolves_to(monkeypatch, "127.0.0.1", "::1")
    c = case_mod.load(write(tmp_path, LAB_CASE))
    assert c.host == "crapi.gym.localhost"
    assert c.resource_url == "http://crapi.gym.localhost:8888/api/notes/2"
    assert c.login_url == "http://crapi.gym.localhost:8888/api/login"


@pytest.mark.parametrize("base, addrs, why", [
    ("http://app.41xlab.test", ("127.0.0.1",), "isn't a .localhost name"),          # a real name, even pointed home
    ("http://crapi.gym.localhost:8888", ("93.184.216.34",), "doesn't resolve only to this machine"),
    ("http://crapi.gym.localhost:8888", ("127.0.0.1", "93.184.216.34"), "doesn't resolve only to this machine"),
    ("http://crapi.gym.localhost:8888", (), "doesn't resolve"),
    ("http://127.0.0.1:3000", ("127.0.0.1",), "isn't a .localhost name"),           # scope rules need a name
])
def test_http_anywhere_else_is_still_refused(tmp_path, monkeypatch, base, addrs, why):
    resolves_to(monkeypatch, *addrs)
    bad = CASE_TOML.replace('base     = "https://app.41xlab.test"', f'base     = "{base}"')
    with pytest.raises(case_mod.CaseError, match=why):
        case_mod.load(write(tmp_path, bad))


def test_https_never_asks_where_a_name_resolves(tmp_path, monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("an https base was resolved")
    monkeypatch.setattr(case_mod, "GETADDRINFO", boom)
    assert case_mod.load(write(tmp_path, CASE_TOML)).base == "https://app.41xlab.test"


# --- v0.8.0: the three gaps the gym's baseline found -----------------------------

def email_item(token_field="token"):
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      "/api/cars/7/history", "gym-a@example.com", "gym-b@example.com",
                      case_mod.Login("/api/login", token_field=token_field))
    return {"id": "A1", "targets": {"case": c, "passwords": {"gym-a@example.com": "a", "gym-b@example.com": "b"}}}


def run_email(responses, token_field="token"):
    send, calls = sender(list(responses))
    v = access.prove(email_item(token_field), scope=Scope(), send=send, sleep=lambda s: None)
    return v, calls


HISTORY = '{"service_requests": [{"vehicle": {"owner": {"email": "gym-a@example.com"}}}]}'


def test_a_nested_login_token_is_read(tmp_path):
    # Juice Shop answers {"authentication": {"token": ...}}
    v, calls = run_email([F(200, '{"authentication": {"token": "OWN", "bid": 6}}'), F(200, SECRET), F(401, ""),
                          F(200, '{"authentication": {"token": "ACT"}}'), F(200, SECRET)],
                         token_field="authentication.token")
    assert v.status == CONFIRMED
    assert calls[1]["auth"] == "Bearer OWN" and calls[4]["auth"] == "Bearer ACT"


def test_without_the_dotted_path_a_nested_token_is_not_found():
    # the baseline gap: "could not log in as the owner (status 200)"
    v, _ = run_email([F(200, '{"authentication": {"token": "OWN"}}')])
    assert v.status == INCONCLUSIVE and "could not log in as the owner" in v.headline


def test_a_dotted_token_field_loads_from_a_case_file(tmp_path):
    good = CASE_TOML.replace('login    = { path = "/api/login" }',
                             'login    = { path = "/rest/user/login", token_field = "authentication.token" }')
    assert case_mod.load(write(tmp_path, good)).login.token_field == "authentication.token"


def test_the_owners_email_served_with_no_login_is_confirmed():
    # crAPI's service requests: no login check, and the answer names the car's owner
    v, calls = run_email([F(200, '{"token": "OWN"}'), F(200, HISTORY), F(200, HISTORY)])
    assert v.status == CONFIRMED and v.reason == access.NO_LOGIN
    assert v.headline.startswith("anyone, with no login, can read gym-a@example.com's data")
    assert "missing authentication" in v.headline and len(calls) == 3      # stops there: B isn't needed
    assert "gym-a@example.com" not in json.dumps([e for e in v.evidence if "service_requests" in e])


def test_a_public_page_without_the_owners_email_stays_public():
    page = '{"title": "Our mechanics", "owner": "workshop"}'
    v, _ = run_email([F(200, '{"token": "OWN"}'), F(200, page), F(200, page)])
    assert v.status == INCONCLUSIVE and "public resource" in v.headline


def test_a_username_on_a_public_page_is_never_called_a_leak():
    # only an email counts: "bob" is the owner's login in item(), and it's in SECRET
    v, _ = run([F(200, '{"token": "OWN"}'), F(200, SECRET), F(200, SECRET)])
    assert v.status == INCONCLUSIVE and "public resource" in v.headline


@pytest.mark.parametrize("body, found", [
    ('{"email": "gym-a@example.com"}', True), ("Contact GYM-A@Example.com.", True),
    ('{"email": "gym-a@example.com.evil.test"}', False), ('{"email": "xgym-a@example.com"}', False),
    ('{"email": "gym-a@example.co"}', False)])
def test_the_owners_email_is_matched_whole(body, found):
    assert access._names(body, "gym-a@example.com") is found


def test_another_4xx_without_the_owners_data_is_ruled_out():
    # Juice Shop: another user's address -> 400 "Malicious activity detected."
    v, _ = run_email([F(200, '{"token": "OWN"}'), F(200, '{"data": {"UserId": 1, "city": "x"}}'), F(401, ""),
                      F(200, '{"token": "ACT"}'),
                      F(400, '{"status": "error", "data": "Malicious activity detected."}')])
    assert v.status == RULED_OUT and "status 400" in v.headline


@pytest.mark.parametrize("status", [408, 429])
def test_a_timeout_or_rate_limit_is_never_a_refusal(status):
    v, _ = run_email([F(200, '{"token": "OWN"}'), F(200, SECRET), F(401, ""), F(200, '{"token": "ACT"}'),
                      F(status, "slow down")])
    assert v.status == INCONCLUSIVE


def test_a_4xx_that_still_carries_the_owners_data_is_not_ruled_out():
    v, _ = run_email([F(200, '{"token": "OWN"}'), F(200, HISTORY), F(401, ""), F(200, '{"token": "ACT"}'),
                      F(400, '{"error": "bad", "debug": "gym-a@example.com"}')])
    assert v.status == INCONCLUSIVE


# --- shared by design (v0.9.0) ----------------------------------------------------

POST_ID = "PRaJSnhx39QkSyuTTQTnSU"
POST = json.dumps({"id": POST_ID, "title": "hi", "author": {"email": "bob@41xlab.test"}})


def listed_item(resource, listed_in=("/api/posts/recent",), owner="bob@41xlab.test"):
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      resource, owner, "alice@41xlab.test", case_mod.Login("/api/login"), tuple(listed_in))
    return {"id": "A1", "targets": {"case": c, "passwords": {owner: "bpw", "alice@41xlab.test": "apw"}}}


def run_listed(it, responses):
    send, calls = sender(list(responses))
    return access.prove(it, scope=Scope(), send=send, sleep=lambda s: None), calls


READS = [F(200, '{"token": "OWN"}'), None, F(401, ""), F(200, '{"token": "ACT"}'), None]


def reads(body):
    r = list(READS)
    r[1] = r[4] = F(200, body)
    return r


def test_an_object_the_app_lists_for_the_actor_is_shared_by_design():
    feed = json.dumps({"posts": [{"id": "other1x2y3z", "author": {"email": "carol@41xlab.test"}},
                                 json.loads(POST)]})
    v, calls = run_listed(listed_item(f"/api/posts/{POST_ID}"), reads(POST) + [F(200, feed)])
    assert v.status == RULED_OUT and v.reason == access.SHARED
    assert "lists it for alice@41xlab.test at /api/posts/recent: shared by design" in v.headline
    assert calls[-1]["url"] == "https://app.41xlab.test/api/posts/recent" and calls[-1]["auth"] == "Bearer ACT"
    assert calls[-1]["method"] == "GET"


def test_a_reference_to_the_object_in_a_list_never_excuses_it():
    # crAPI's feed names each poster's vehicle as author.vehicleid: that's a leak feeding the BOLA, not sharing
    car = "fb1601dd-efa2-4e56-bcdb-dfc793a08785"
    feed = json.dumps({"posts": [{"id": POST_ID, "author": {"email": "bob@41xlab.test", "vehicleid": car}}]})
    v, _ = run_listed(listed_item(f"/api/vehicle/{car}/location"), reads('{"lat": 1}') + [F(200, feed)])
    assert v.status == CONFIRMED


def test_a_numeric_id_counts_as_listed_only_with_the_owner_named_in_it():
    others = json.dumps([{"id": 7, "name": "a mechanic"}])
    v, _ = run_listed(listed_item("/api/reports?report_id=7"), reads('{"r": 1}') + [F(200, others)])
    assert v.status == CONFIRMED
    mine = json.dumps([{"id": 7, "by": "bob@41xlab.test"}])
    v, _ = run_listed(listed_item("/api/reports?report_id=7"), reads('{"r": 1}') + [F(200, mine)])
    assert v.status == RULED_OUT and v.reason == access.SHARED


def test_a_list_that_doesnt_hold_it_still_confirms_and_every_list_is_tried():
    it = listed_item(f"/api/posts/{POST_ID}", listed_in=("/api/a", "/api/b"))
    v, calls = run_listed(it, reads(POST) + [F(403, ""), F(200, '{"posts": []}')])
    assert v.status == CONFIRMED and [c["url"][-6:] for c in calls[-2:]] == ["/api/a", "/api/b"]


def test_without_listed_in_nothing_extra_is_sent():
    v, calls = run_listed(listed_item(f"/api/posts/{POST_ID}", listed_in=()), reads(POST))
    assert v.status == CONFIRMED and len(calls) == 5


def test_the_session_reads_nothing_but_the_resource_and_the_listed_paths():
    it = listed_item(f"/api/posts/{POST_ID}")
    s = access.Session(it["targets"]["case"], {}, rule="*", base_headers={}, log=None,
                       send=lambda *a: F(200, ""), sleep=lambda s: None)
    with pytest.raises(ValueError, match="isn't the resource or one of the case's listed_in paths"):
        s.get(None, "/api/admin")


@pytest.mark.parametrize("value, msg", [
    ('listed_in = "/api/posts"', "must be a list of paths"),
    ('listed_in = ["/a", "/b", "/c", "/d"]', "at most 3"),
    ('listed_in = ["/api/../x"]', "one exact path"),
])
def test_bad_listed_in_is_refused(tmp_path, value, msg):
    with pytest.raises(case_mod.CaseError, match=msg):
        case_mod.load(write(tmp_path, CASE_TOML + value + "\n"))


def test_listed_in_loads(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML + 'listed_in = ["/api/notes/recent"]\n'))
    assert c.listed_in == ("/api/notes/recent",)


def test_the_plan_shows_the_listed_paths_before_any_yes(tmp_path):
    from akashi.app import commands
    c = case_mod.load(write(tmp_path, CASE_TOML + 'listed_in = ["/api/notes/recent"]\n'))
    lines = commands._plan_lines(c)
    assert any("GET  https://app.41xlab.test/api/notes/recent" in ln and "shared by design" in ln for ln in lines)
    assert lines[-1].startswith("  6 requests at most, GET only to the resource and the listed paths")


# --- v0.11.0: from the unseen VAmPI lab -----------------------------------------
# VAmPI logs in by username; its /users/v1/_debug hands every user's password to
# anyone, the same answer for everyone, and /me gives each account itself.

PW_A, PW_B = "gym-a-Lab-pw-2026", "gym-b-Lab-pw-2026"


def vampi_item(resource, pw_a=PW_A):
    login = case_mod.Login("/users/v1/login", user_field="username", token_field="auth_token")
    c = case_mod.Case("access_between_accounts", "https://vampi.gym.test", "vampi.gym.test", resource,
                      "gym-a", "gym-b", login)
    return {"id": "V1", "targets": {"case": c, "passwords": {"gym-a": pw_a, "gym-b": PW_B}}}


def run_vampi(resource, responses, pw_a=PW_A):
    send, calls = sender(list(responses))
    v = access.prove(vampi_item(resource, pw_a), scope=Scope(), send=send, sleep=lambda s: None)
    return v, calls


def debug_dump(pw_a=PW_A):
    return json.dumps({"users": [{"username": "name1", "password": "pass1", "email": "mail1@mail.com"},
                                 {"username": "gym-a", "password": pw_a, "email": "gym-a@vampi-lab"},
                                 {"username": "gym-b", "password": PW_B, "email": "gym-b@vampi-lab"}]})


def test_a_dump_of_every_password_is_confirmed_even_though_its_the_same_for_everyone():
    v, calls = run_vampi("/users/v1/_debug", [F(200, '{"auth_token": "OWN"}'), F(200, debug_dump()),
                                              F(200, debug_dump())])
    assert v.status == CONFIRMED and v.reason == access.SECRET_EXPOSED
    assert v.headline == ("anyone, with no login, gets gym-a's own password at /users/v1/_debug — "
                          "sensitive data exposed")
    assert len(calls) == 3                                       # stops there: B isn't needed
    assert PW_A not in json.dumps(v.__dict__, default=str)       # never logged or kept
    assert any("salted hashes" in step for step in v.fix)


def test_a_short_password_is_never_searched_for():
    # "pass1" is 5 characters: too likely to match by chance, so its value is never searched for
    assert access._holds_secret(debug_dump("pass1"), "pass1") is False
    # ...but the dump still hands out gym-a's password field: since v0.12.1 that alone confirms it
    v, _ = run_vampi("/users/v1/_debug", [F(200, '{"auth_token": "OWN"}'), F(200, debug_dump("pass1")),
                                          F(200, debug_dump("pass1"))], pw_a="pass1")
    assert v.status == CONFIRMED and v.reason == access.SECRET_EXPOSED and "password field" in v.headline


@pytest.mark.parametrize("body, found", [
    (f'{{"password": "{PW_A}"}}', True), (f"pw={PW_A}&x=1", True),
    (f'{{"password": "x{PW_A}"}}', False), (f'{{"password": "{PW_A}9"}}', False), ('{"password": ""}', False)])
def test_the_password_is_matched_whole(body, found):
    assert access._holds_secret(body, PW_A) is found


def test_the_actor_getting_the_owners_password_is_confirmed_even_when_the_answers_differ():
    mine = json.dumps({"username": "gym-a", "secret": "x"})
    theirs = json.dumps({"username": "gym-a", "password": PW_A, "viewer": "gym-b"})
    v, _ = run_vampi("/users/v1/gym-a", [F(200, '{"auth_token": "OWN"}'), F(200, mine), F(401, ""),
                                         F(200, '{"auth_token": "ACT"}'), F(200, theirs)])
    assert v.status == CONFIRMED and v.reason == access.SECRET_EXPOSED and v.headline.startswith("gym-b gets")


ME_A = json.dumps({"status": "success", "data": {"username": "gym-a", "email": "gym-a@vampi-lab", "admin": False}})
ME_B = json.dumps({"status": "success", "data": {"username": "gym-b", "email": "gym-b@vampi-lab", "admin": False}})


def test_a_me_endpoint_giving_each_account_itself_is_ruled_out():
    v, _ = run_vampi("/me", [F(200, '{"auth_token": "OWN"}'), F(200, ME_A), F(401, "{}"),
                             F(200, '{"auth_token": "ACT"}'), F(200, ME_B)])
    assert v.status == RULED_OUT and v.reason == access.OWN_DATA
    assert v.headline == "gym-b gets its own data at /me, not gym-a's: the endpoint serves each account itself"


def test_an_answer_naming_both_accounts_stays_unclear():
    both = json.dumps({"data": {"username": "gym-b", "friend": "gym-a"}})
    v, _ = run_vampi("/me", [F(200, '{"auth_token": "OWN"}'), F(200, ME_A), F(401, "{}"),
                             F(200, '{"auth_token": "ACT"}'), F(200, both)])
    assert v.status == INCONCLUSIVE


def test_own_data_is_never_assumed_on_a_path_with_an_object_id():
    # /api/notes/2 names an object: B getting a different answer there isn't "its own data"
    v, _ = run_vampi("/api/notes/2", [F(200, '{"auth_token": "OWN"}'), F(200, ME_A), F(401, "{}"),
                                      F(200, '{"auth_token": "ACT"}'), F(200, ME_B)])
    assert v.status == INCONCLUSIVE


# --- v0.13.3: owner_tie, from Intigriti's shared program pages ----------------------
# Every researcher reads a program page; B reading A's copy is no bug. With
# owner_tie, "confirmed" needs the owner's own answer to name the owner.

def tie_item(resource, marks=(), tie=True, listed_in=()):
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      resource, "bob@41xlab.test", "alice@41xlab.test", case_mod.Login("/api/login"),
                      tuple(listed_in), owner_tie=tie, owner_marks=tuple(marks))
    return {"id": "T1", "targets": {"case": c, "passwords": {"bob@41xlab.test": "bpw",
                                                            "alice@41xlab.test": "apw"}}}


PROGRAM = json.dumps({"id": "a591e88c-0210-41d5-aedd-c3caaf8dbc1d", "handle": "cls", "name": "a program"})


def test_a_page_with_nothing_of_the_owner_in_it_is_not_confirmed():
    v, calls = run_listed(tie_item("/api/programs/tlou/cls"), reads(PROGRAM))
    assert v.status == INCONCLUSIVE and v.reason == access.NOT_OWNED
    assert "ties it to bob@41xlab.test" in v.headline and "public catalog" in v.headline
    assert len(calls) == 5                      # no extra request: the owner's answer was already read


def test_without_owner_tie_the_same_read_still_confirms():
    v, _ = run_listed(tie_item("/api/programs/tlou/cls", tie=False), reads(PROGRAM))
    assert v.status == CONFIRMED


def test_the_owners_login_in_the_answer_ties_it():
    v, _ = run_listed(tie_item(f"/api/posts/{POST_ID}"), reads(POST))
    assert v.status == CONFIRMED


@pytest.mark.parametrize("body, marks, status", [
    ('{"data": {"id": 6, "UserId": 22}}', ["22"], CONFIRMED),            # Juice's basket: owner-like field
    ('{"data": {"id": 22, "productId": 22}}', ["22"], INCONCLUSIVE),     # a bare number elsewhere never ties
    ('{"note": {"id": "1", "owner": "bob"}}', ["bob"], CONFIRMED),       # a username mark, any field
    ('{"carId": "fb1601dd-efa2-4e56-bcdb-dfc793a08785"}', ["fb1601dd-efa2-4e56-bcdb-dfc793a08785"], CONFIRMED),
    ('{"name": "bobby"}', ["bob"], INCONCLUSIVE),                        # whole values only
])
def test_owner_marks(body, marks, status):
    v, _ = run_listed(tie_item("/api/things/x1y2z3a4", marks=marks), reads(body))
    assert v.status == status


def test_owner_tie_loads_and_is_checked(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML + 'owner_tie = true\nowner_marks = ["22", 7]\n'))
    assert c.owner_tie and c.owner_marks == ("22", "7")
    with pytest.raises(case_mod.CaseError, match="needs owner_tie = true"):
        case_mod.load(write(tmp_path, CASE_TOML + 'owner_marks = ["22"]\n'))
    with pytest.raises(case_mod.CaseError, match="true or false"):
        case_mod.load(write(tmp_path, CASE_TOML + 'owner_tie = "yes"\n'))
    with pytest.raises(case_mod.CaseError, match="at most 20"):
        case_mod.load(write(tmp_path, CASE_TOML + "owner_tie = true\nowner_marks = ["
                            + ", ".join(f'"m{i}"' for i in range(21)) + "]\n"))


def test_the_plan_says_when_confirmed_needs_the_owner_tie(tmp_path):
    from akashi.app import commands
    c = case_mod.load(write(tmp_path, CASE_TOML + 'owner_tie = true\nowner_marks = ["22"]\n'))
    assert any("confirmed only if" in ln and "1 own ids/names" in ln for ln in commands._plan_lines(c))
