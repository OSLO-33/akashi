"""
GraphQL reads and solo cases (v0.13.0). No test touches the network: a fake
sender stands in, every name is .test.
"""

import json

import pytest

from akashi.app import case as case_mod
from akashi.app import commands
from akashi.app import graphql as gql
from akashi.proofs import access
from akashi.verdict import CONFIRMED, INCONCLUSIVE, RULED_OUT

F = access.Fetched
NOTE_Q = "query GetNote($id: ID!) { note(id: $id) { id text owner } }"
ME_Q = "query Me { me { id } }"
OWNER = "bob@notes.test"
ACTOR = "alice@notes.test"

CASE_TOML = f"""\
type     = "access_between_accounts"
base     = "https://app.41xlab.test"
resource = "/graphql"
owner    = "{OWNER}"
actor    = "{ACTOR}"
login    = {{ session = "recorded", check = "/graphql" }}

[graphql]
operation = "GetNote"
query     = '''{NOTE_Q}'''
variables = '{{"id": "2"}}'

[graphql.check]
operation = "Me"
query     = '''{ME_Q}'''
"""


def write(tmp_path, text, name="case.toml"):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def answer(data=None, errors=None, extensions=None, omit_data=False) -> str:
    body = {} if omit_data else {"data": data}
    if errors is not None:
        body["errors"] = errors
    if extensions is not None:
        body["extensions"] = extensions
    return json.dumps(body)


NOTE = answer({"note": {"id": "2", "text": "secret", "owner": "bob"}})
ME = answer({"me": {"id": "1"}})
FORBIDDEN = answer({"note": None}, [{"message": "not yours", "extensions": {"code": "FORBIDDEN"}}])
UNAUTH = answer(None, [{"message": "login first", "extensions": {"code": "UNAUTHENTICATED"}}])


# --- the parser: queries only ---------------------------------------------

def test_a_query_is_read_with_its_top_level_fields():
    assert gql.check_read(NOTE_Q, "GetNote") == ["note"]


@pytest.mark.parametrize("text, op, msg", [
    ("mutation Del($id: ID!) { deleteNote(id: $id) }", "Del", "holds a mutation"),
    # a mutation hidden beside the query it names: still refused, the whole document is read
    (NOTE_Q + " mutation Del { deleteNote(id: 2) }", "GetNote", "holds a mutation"),
    ("subscription S { notes { id } }", "S", "holds a subscription"),
    ("query GetNote { note(id: 2) { id }", "GetNote", "doesn't parse"),
    (NOTE_Q, "Other", "no single query named"),
    ("", "GetNote", "empty"),
    ("query Q { a }" + " " * (64 * 1024), "Q", "over 64 KB"),
])
def test_anything_but_a_query_is_refused(text, op, msg):
    with pytest.raises(gql.GraphQLRefused, match=msg):
        gql.check_read(text, op)


def test_a_field_called_mutation_is_still_a_read():
    # the word alone means nothing: only the operation type counts
    assert gql.check_read("query Q { mutation { id } }", "Q") == ["mutation"]


# --- reading answers ------------------------------------------------------

@pytest.mark.parametrize("status, body, kind", [
    (200, NOTE, "ok"),
    (200, FORBIDDEN, "refused"),                  # a 200 that refuses: the object came back null
    (200, UNAUTH, "refused"),                     # data null with errors
    (401, "", "refused"),
    (404, "not found", "refused"),
    (200, answer({"note": {"id": "2", "email": None}}, [{"message": "no email for you"}]), "partial"),
    (200, answer({"note": None}, [{"message": "x", "extensions": {"code": "RATE_LIMITED"}}]), "busy"),
    (200, answer(None, [{"message": "Too many requests, slow down"}]), "busy"),
    (429, "", "busy"),
    (200, answer({"note": None}), "empty"),       # v0.13.2: null with no error: nothing came back
    (200, "<html>hi</html>", "other"),
    (400, answer(None, [{"message": "Cannot query field"}], omit_data=True), "other"),
    (500, "", "other"),
])
def test_answers_are_sorted_by_what_they_hold(status, body, kind):
    assert gql.classify(status, body)[0] == kind


def test_the_fingerprint_is_data_alone():
    a = json.dumps({"data": {"note": {"id": "2", "text": "x"}}, "extensions": {"took": 3}})
    b = json.dumps({"extensions": {"took": 9}, "data": {"note": {"text": "x", "id": "2"}}})
    assert gql.fingerprint(a) == gql.fingerprint(b)
    assert gql.fingerprint(a) != gql.fingerprint(NOTE)


def test_describe_names_the_kind_and_codes_never_data():
    assert gql.describe(200, FORBIDDEN) == "200 (refused: FORBIDDEN)"
    assert "secret" not in gql.describe(200, NOTE)


# --- the case file --------------------------------------------------------

def test_a_graphql_case_loads(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML))
    assert c.method == "POST" and c.graphql.operation == "GetNote"
    assert c.graphql.variables == {"id": "2"} and c.graphql_check.operation == "Me"
    assert json.loads(c.graphql.body()) == {"operationName": "GetNote", "query": NOTE_Q,
                                            "variables": {"id": "2"}}


@pytest.mark.parametrize("old, new, msg", [
    (NOTE_Q, "mutation GetNote { deleteNote(id: 2) }", "holds a mutation"),
    (ME_Q, "mutation Me { logout }", "graphql.check.*mutation"),
    ('login    = { session = "recorded", check = "/graphql" }', 'login    = { path = "/login" }',
     "needs login.session"),
    ('check = "/graphql"', 'check = "/api/me"', "login.check must be the GraphQL endpoint"),
    ("variables = '{\"id\": \"2\"}'", "variables = 'nope'", "isn't JSON"),
    ("variables = '{\"id\": \"2\"}'", "variables = '[1]'", "must be a JSON object"),
    ('operation = "Me"', 'operation = "Me"\nvariables = \'{"a": 1}\'', "takes no variables"),
    ('operation = "GetNote"', 'operation = "GetNote"\nmethod = "GET"', "doesn't take method"),
])
def test_bad_graphql_cases_are_refused(tmp_path, old, new, msg):
    assert old in CASE_TOML
    with pytest.raises(case_mod.CaseError, match=msg):
        case_mod.load(write(tmp_path, CASE_TOML.replace(old, new, 1)))


def test_a_graphql_case_needs_its_session_check(tmp_path):
    text = CASE_TOML.split("[graphql.check]")[0]
    with pytest.raises(case_mod.CaseError, match="needs \\[graphql.check\\]"):
        case_mod.load(write(tmp_path, text))


def test_graphql_is_only_for_access_checks(tmp_path):
    text = CASE_TOML.replace('type     = "access_between_accounts"', 'type     = "privileged_function"')
    text = text.replace("owner    =", "privileged =")
    with pytest.raises(case_mod.CaseError, match="only applies to access_between_accounts"):
        case_mod.load(write(tmp_path, text))


def test_a_solo_case_has_no_actor(tmp_path):
    text = CASE_TOML.replace(f'actor    = "{ACTOR}"\n', "")
    c = case_mod.load(write(tmp_path, text))
    assert c.solo and c.accounts == [OWNER]


def test_a_privileged_check_still_needs_its_actor(tmp_path):
    text = ('type = "privileged_function"\nbase = "https://app.41xlab.test"\nresource = "/admin"\n'
            'privileged = "admin"\nlogin = { path = "/login" }\n')
    with pytest.raises(case_mod.CaseError, match="'actor' is required"):
        case_mod.load(write(tmp_path, text))


def test_a_solo_case_cant_have_listed_in(tmp_path):
    text = ('type = "access_between_accounts"\nbase = "https://app.41xlab.test"\nresource = "/api/notes/2"\n'
            'owner = "bob"\nlogin = { path = "/login" }\nlisted_in = ["/api/notes"]\n')
    with pytest.raises(case_mod.CaseError, match="needs an actor"):
        case_mod.load(write(tmp_path, text))


# --- the plan -------------------------------------------------------------

def test_the_graphql_plan_is_posts_to_the_endpoint_only(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML))
    reqs = commands.plan_requests(c)
    assert len(reqs) == 5 and {m for m, _, _ in reqs} == {"POST"}
    assert {u for _, u, _ in reqs} == {"https://app.41xlab.test/graphql"}
    lines = "\n".join(commands._plan_lines(c))
    assert "queries only" in lines and c.graphql.sha[:12] in lines


def test_the_solo_plan_is_three_requests(tmp_path):
    c = case_mod.load(write(tmp_path, CASE_TOML.replace(f'actor    = "{ACTOR}"\n', "")))
    assert len(commands.plan_requests(c)) == 3
    assert "missing authentication only" in "\n".join(commands._plan_lines(c))
    assert "no-login>" in commands._key(c)


# --- the proof ------------------------------------------------------------

class Scope:
    def match(self, host):
        return type("M", (), {"allowed": True, "rule": "*.test"})()


def load_item(tmp_path, solo=False):
    text = CASE_TOML.replace(f'actor    = "{ACTOR}"\n', "") if solo else CASE_TOML
    c = case_mod.load(write(tmp_path, text))
    sessions = {OWNER: {"Authorization": "Bearer BOB"}, ACTOR: {"Cookie": "sid=ALICE"}}
    return {"id": "A1", "targets": {"case": c, "passwords": {k: v for k, v in sessions.items()
                                                             if k in c.accounts}}}


def run(tmp_path, responses, solo=False):
    calls, queue = [], list(responses)

    def send(method, url, headers, body):
        calls.append({"method": method, "url": url, "body": json.loads(body) if body else None,
                      "auth": headers.get("Authorization"), "cookie": headers.get("Cookie"),
                      "ctype": headers.get("Content-Type")})
        return queue.pop(0)
    v = access.prove(load_item(tmp_path, solo), scope=Scope(), send=send, sleep=lambda s: None)
    return v, calls


def test_bola_over_graphql_is_confirmed_and_every_request_is_the_fixed_query(tmp_path):
    v, calls = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH), F(200, ME),
                              F(200, json.dumps({"data": {"note": {"owner": "bob", "text": "secret", "id": "2"}},
                                                 "extensions": {"tracing": 41}}))])
    assert v.status == CONFIRMED and "(GetNote)" in v.headline
    assert all(c["method"] == "POST" and c["url"] == "https://app.41xlab.test/graphql" for c in calls)
    assert all(c["ctype"] == "application/json" for c in calls)
    ops = [c["body"]["operationName"] for c in calls]
    assert ops == ["Me", "GetNote", "GetNote", "Me", "GetNote"]
    assert all(c["body"]["query"] in (NOTE_Q, ME_Q) for c in calls)        # never a different text
    assert calls[2]["auth"] is None and calls[2]["cookie"] is None          # the no-login request


def test_a_200_refusal_is_ruled_out(tmp_path):
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH), F(200, ME), F(200, FORBIDDEN)])
    assert v.status == RULED_OUT and "FORBIDDEN" in v.headline


def test_a_partial_answer_is_never_called_either_way(tmp_path):
    half = answer({"note": {"id": "2", "text": None, "owner": "bob"}}, [{"message": "text is private"}])
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH), F(200, ME), F(200, half)])
    assert v.status == INCONCLUSIVE and v.reason == access.PARTIAL and "check by hand" in v.headline


def test_a_rate_limited_actor_is_not_a_refusal(tmp_path):
    busy = answer(None, [{"message": "slow down", "extensions": {"code": "RATE_LIMITED"}}])
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH), F(200, ME), F(200, busy)])
    assert v.status == INCONCLUSIVE and v.reason == access.RATE_LIMITED


def test_an_owner_that_gets_a_refusal_has_no_baseline(tmp_path):
    v, calls = run(tmp_path, [F(200, ME), F(200, FORBIDDEN)])
    assert v.status == INCONCLUSIVE and "did not get the resource" in v.headline   # hunter's "wrong id"
    assert len(calls) == 2


def test_a_viewer_check_that_refuses_is_an_expired_session(tmp_path):
    v, calls = run(tmp_path, [F(200, UNAUTH)])     # a 200, but no viewer: the session is gone
    assert v.status == INCONCLUSIVE and v.reason == access.SESSION_EXPIRED
    assert "UNAUTHENTICATED" in v.headline and len(calls) == 1


def test_a_busy_viewer_check_is_rate_limited_not_expired(tmp_path):
    busy = answer(None, [{"message": "x", "extensions": {"code": "TOO_MANY_REQUESTS"}}])
    v, _ = run(tmp_path, [F(200, busy)])
    assert v.status == INCONCLUSIVE and v.reason == access.RATE_LIMITED


def test_the_same_data_with_no_login_is_public(tmp_path):
    public = json.dumps({"extensions": {"cost": 2}, "data": {"note": {"id": "2", "text": "secret", "owner": "bob"}}})
    v, calls = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, public)])
    assert v.status == INCONCLUSIVE and "public resource" in v.headline and len(calls) == 3


def test_owner_email_with_no_login_is_missing_authentication(tmp_path):
    leak = answer({"note": {"id": "2", "author": {"email": OWNER}}})
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, leak)])
    assert v.status == CONFIRMED and v.reason == access.NO_LOGIN


def test_a_password_field_in_a_partial_answer_still_counts(tmp_path):
    leak = answer({"user": {"email": OWNER, "password": "hunter2hunter2"}, "x": None}, [{"message": "x denied"}])
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, leak)])
    assert v.status == CONFIRMED and v.reason == access.SECRET_EXPOSED
    assert "hunter2" not in json.dumps([v.headline, v.evidence])


def test_no_data_or_session_leaks_into_the_verdict(tmp_path):
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH), F(200, ME), F(200, NOTE)])
    text = json.dumps([v.headline, v.evidence, v.fix])
    assert "secret" not in text and "BOB" not in text and "ALICE" not in text


# --- solo -----------------------------------------------------------------

def test_solo_confirms_missing_auth_in_three_requests(tmp_path):
    leak = answer({"note": {"id": "2", "author": {"email": OWNER}}})
    v, calls = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, leak)], solo=True)
    assert v.status == CONFIRMED and v.reason == access.NO_LOGIN and len(calls) == 3


def test_solo_refused_with_no_login_needs_a_login_only(tmp_path):
    v, calls = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH)], solo=True)
    assert v.status == RULED_OUT and v.reason == access.NEEDS_LOGIN
    assert "says nothing about other accounts" in v.headline and len(calls) == 3


def test_solo_on_a_plain_path(tmp_path):
    text = ('type = "access_between_accounts"\nbase = "https://app.41xlab.test"\nresource = "/api/notes/2"\n'
            'owner = "bob"\nlogin = { session = "recorded", check = "/api/me" }\n')
    c = case_mod.load(write(tmp_path, text))
    it = {"id": "A1", "targets": {"case": c, "passwords": {"bob": {"Authorization": "Bearer B"}}}}
    calls = []

    def send(method, url, headers, body):
        calls.append(method)
        return [F(200, "{}"), F(200, '{"id": 2}'), F(401, "")][len(calls) - 1]
    v = access.prove(it, scope=Scope(), send=send, sleep=lambda s: None)
    assert v.status == RULED_OUT and v.reason == access.NEEDS_LOGIN and calls == ["GET"] * 3


# --- v0.13.1: listed_in for GraphQL reads -----------------------------------

SHARED_Q = "query GetShared($id: ID!) { sharedNote(id: $id) { id owner text } }"
LIST_Q = "query SharedNotes { sharedNotes { id owner text } }"
LISTED_TOML = CASE_TOML.replace(NOTE_Q, SHARED_Q).replace('"GetNote"', '"GetShared"') + f"""
[[graphql.listed_in]]
operation = "SharedNotes"
query     = '''{LIST_Q}'''
"""
SHARED = answer({"sharedNote": {"id": "2", "owner": "bob", "text": "for everyone"}})


def run_listed(tmp_path, responses, text=LISTED_TOML):
    c = case_mod.load(write(tmp_path, text))
    it = {"id": "A1", "targets": {"case": c, "passwords": {OWNER: {"Authorization": "Bearer BOB"},
                                                           ACTOR: {"Cookie": "sid=ALICE"}}}}
    calls, queue = [], list(responses)

    def send(method, url, headers, body):
        calls.append({"method": method, "body": json.loads(body)})
        return queue.pop(0)
    return access.prove(it, scope=Scope(), send=send, sleep=lambda s: None), calls, c


def test_a_graphql_case_loads_its_list_queries(tmp_path):
    c = case_mod.load(write(tmp_path, LISTED_TOML))
    assert [q.operation for q in c.graphql_listed] == ["SharedNotes"]
    lines = "\n".join(commands._plan_lines(c))
    assert "query SharedNotes, only if" in lines and "6 requests at most" in lines


@pytest.mark.parametrize("old, new, msg", [
    (LIST_Q, "mutation SharedNotes { wipe }", "holds a mutation"),
    ('operation = "SharedNotes"', 'operation = "SharedNotes"\nmethod = "x"', "doesn't take method"),
])
def test_bad_list_queries_are_refused(tmp_path, old, new, msg):
    with pytest.raises(case_mod.CaseError, match=msg):
        case_mod.load(write(tmp_path, LISTED_TOML.replace(old, new, 1)))


def test_at_most_three_list_queries(tmp_path):
    more = LISTED_TOML + "".join(f"""
[[graphql.listed_in]]
operation = "L{i}"
query = "query L{i} {{ a }}"
""" for i in range(3))
    with pytest.raises(case_mod.CaseError, match="at most 3"):
        case_mod.load(write(tmp_path, more))


def test_a_path_listed_in_on_a_graphql_read_is_refused(tmp_path):
    text = LISTED_TOML.replace("[graphql]", 'listed_in = ["/api/notes"]\n\n[graphql]', 1)
    with pytest.raises(case_mod.CaseError, match=r"\[\[graphql.listed_in\]\] queries, not paths"):
        case_mod.load(write(tmp_path, text))


def test_shared_by_design_is_ruled_out_through_the_list_query(tmp_path):
    feed = answer({"sharedNotes": [{"id": "1", "owner": ACTOR}, {"id": "2", "owner": OWNER, "text": "x"}]})
    v, calls, _ = run_listed(tmp_path, [F(200, ME), F(200, SHARED), F(200, UNAUTH), F(200, ME), F(200, SHARED),
                                        F(200, feed)])
    assert v.status == RULED_OUT and v.reason == access.SHARED and "SharedNotes" in v.headline
    assert calls[-1]["method"] == "POST" and calls[-1]["body"]["query"] == LIST_Q     # A's exact list text
    assert calls[-1]["body"]["operationName"] == "SharedNotes"


def test_a_list_that_doesnt_hold_the_object_leaves_it_confirmed(tmp_path):
    feed = answer({"sharedNotes": [{"id": "9", "owner": "alice"}]})
    v, calls, _ = run_listed(tmp_path, [F(200, ME), F(200, SHARED), F(200, UNAUTH), F(200, ME), F(200, SHARED),
                                        F(200, feed)])
    assert v.status == CONFIRMED and len(calls) == 6


def test_a_numeric_id_in_a_list_needs_the_owner_named_beside_it(tmp_path):
    # "2" appears everywhere; only an object whose own id is 2 AND names the owner counts
    feed = answer({"sharedNotes": [{"id": "2", "owner": "someone-else"}]})
    v, _, _ = run_listed(tmp_path, [F(200, ME), F(200, SHARED), F(200, UNAUTH), F(200, ME), F(200, SHARED),
                                    F(200, feed)])
    assert v.status == CONFIRMED


def test_a_refused_list_query_proves_nothing_shared(tmp_path):
    no = answer(None, [{"message": "x", "extensions": {"code": "FORBIDDEN"}}])
    v, _, _ = run_listed(tmp_path, [F(200, ME), F(200, SHARED), F(200, UNAUTH), F(200, ME), F(200, SHARED),
                                    F(200, no)])
    assert v.status == CONFIRMED


def test_list_queries_are_only_sent_when_the_actor_got_the_object(tmp_path):
    v, calls, _ = run_listed(tmp_path, [F(200, ME), F(200, SHARED), F(200, UNAUTH), F(200, ME), F(200, FORBIDDEN)])
    assert v.status == RULED_OUT and len(calls) == 5


def test_a_solo_case_cant_have_list_queries(tmp_path):
    with pytest.raises(case_mod.CaseError, match="needs an actor"):
        case_mod.load(write(tmp_path, LISTED_TOML.replace(f'actor    = "{ACTOR}"\n', "")))


# --- v0.13.2: empty answers, and GET cases checked with a viewer query ----------

EMPTY = answer({"note": None})


def test_an_empty_answer_to_the_actor_is_ruled_out(tmp_path):
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, UNAUTH), F(200, ME), F(200, EMPTY)])
    assert v.status == RULED_OUT and "200 (empty)" in v.headline


def test_an_empty_answer_with_no_login_needs_a_login(tmp_path):
    v, _ = run(tmp_path, [F(200, ME), F(200, NOTE), F(200, EMPTY)], solo=True)
    assert v.status == RULED_OUT and v.reason == access.NEEDS_LOGIN


def test_an_empty_owner_answer_is_still_no_baseline(tmp_path):
    v, calls = run(tmp_path, [F(200, ME), F(200, EMPTY)])
    assert v.status == INCONCLUSIVE and "did not get the resource" in v.headline and len(calls) == 2


def test_an_empty_viewer_answer_is_a_dead_session(tmp_path):
    v, _ = run(tmp_path, [F(200, answer({"me": None}))])
    assert v.status == INCONCLUSIVE and v.reason == access.SESSION_EXPIRED


CHECK_ONLY = (
    'type     = "access_between_accounts"\n'
    'base     = "https://app.41xlab.test"\n'
    'resource = "/api/orders/7"\n'
    f'owner    = "{OWNER}"\n'
    'login    = { session = "recorded", check = "/graphql" }\n\n'
    '[graphql.check]\n'
    'operation = "Me"\n'
    f'query     = "{ME_Q}"\n')


def test_a_get_case_can_be_checked_with_a_viewer_query(tmp_path):
    c = case_mod.load(write(tmp_path, CHECK_ONLY))
    assert c.method == "GET" and c.graphql is None and c.graphql_check.operation == "Me"
    reqs = commands.plan_requests(c)
    assert [m for m, _, _ in reqs] == ["POST", "GET", "GET"]
    assert reqs[0][1] == "https://app.41xlab.test/graphql"
    assert "POST only for the session check" in "\n".join(commands._plan_lines(c))
    it = {"id": "A1", "targets": {"case": c, "passwords": {OWNER: {"Authorization": "Bearer BOB"}}}}
    calls, queue = [], [F(200, ME), F(200, '{"id": 7}'), F(401, "")]

    def send(method, url, headers, body):
        calls.append((method, url.split(".test")[1]))
        return queue.pop(0)
    v = access.prove(it, scope=Scope(), send=send, sleep=lambda s: None)
    assert calls == [("POST", "/graphql"), ("GET", "/api/orders/7"), ("GET", "/api/orders/7")]
    assert v.status == RULED_OUT and v.reason == access.NEEDS_LOGIN


def test_a_check_only_graphql_table_still_refuses_a_mutation(tmp_path):
    with pytest.raises(case_mod.CaseError, match="holds a mutation"):
        case_mod.load(write(tmp_path, CHECK_ONLY.replace(ME_Q, "mutation Me { logout }")))
