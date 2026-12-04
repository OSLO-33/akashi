"""
GraphQL reads (v0.13.0): one fixed GraphQL query as a case's resource.

Many apps serve every user's data through one endpoint (POST /graphql) with
the question in the body. AKASHI sends such a query the way it sends a GET:
one exact request, the same for the owner, for no login and for the actor,
never a pattern. Three rules make that safe:

  1. Queries only. The text is parsed with graphql-core, the reference
     parser, so the operation type is read the way the server reads it. A
     document holding any mutation or subscription is refused when the case
     loads, before anything is sent. A regex on the word "mutation" can't do
     this: it can't tell an operation from a field or a fragment name.
  2. One object, no batching: the body is {"operationName", "query",
     "variables"}, never a list of operations.
  3. The answer is read by what it holds, not only its status. GraphQL often
     refuses with a 200 that carries "errors" and null data; reading that
     200 as success would call a refusal a leak, or a leak public.

Every answer is sorted into one of five kinds (classify):

  ok       200, "data" with at least one non-null top-level field, no errors
  refused  401 / 403 / 404, or a 200 whose data is null or whose top-level
           fields are all null, with errors: nothing of the object came back
  partial  some fields came back AND errors: a half answer, checked by hand
  empty    (v0.13.2) a 200 whose top-level fields are all null with NO
           errors: how many APIs answer a stranger (Whatnot's banner query
           with no login). Nothing came back, so for the no-login and actor
           tries it counts as a refusal: no data, no leak. For the owner's
           baseline and the session check it is no answer at all
  busy     an error code or message about rate limits, or 408 / 429 / 503
  other    anything else: not JSON, a 5xx, a validation error

Answers are compared by a hash of "data" alone (canonical JSON, sorted keys):
"extensions" (tracing, query cost) changes on every request and would hide a
real match. AKASHI still keeps no copy of the data.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field

from graphql import GraphQLError, OperationDefinitionNode, OperationType, parse

MAX_QUERY = 64 * 1024        # bytes of query text: a page's query, never a dump
BUSY_STATUS = {408, 429, 503}
REFUSING_STATUS = {401, 403, 404}
BUSY_CODES = re.compile(r"rate.?limit|too.?many.?requests|throttl", re.I)


class GraphQLRefused(ValueError):
    """The query can't be sent as a read; the message says why."""


@dataclass(frozen=True)
class Request:
    """One fixed GraphQL request: the exact text, its operation name and
    variables (a dict, as JSON allows: strings, numbers, nested objects)."""
    operation: str
    query: str
    variables: dict = field(default_factory=dict)

    def body(self) -> bytes:
        return json.dumps({"operationName": self.operation, "query": self.query,
                           "variables": self.variables}).encode()

    @property
    def sha(self) -> str:
        return query_sha(self.query)


def query_sha(query: str) -> str:
    """The SHA-256 of the exact query text: how Hunter's guard knows the
    text is one A's browser sent."""
    return hashlib.sha256(query.encode()).hexdigest()


def check_read(query: str, operation: str) -> list:
    """Parse the query and return the top-level field names of `operation`,
    or raise GraphQLRefused. Refused: text that doesn't parse, a document
    with anything but query operations in it (a mutation anywhere, even one
    not named by operationName), or no operation called `operation`."""
    if not isinstance(query, str) or not query.strip():
        raise GraphQLRefused("the query text is empty")
    if len(query.encode()) > MAX_QUERY:
        raise GraphQLRefused(f"the query text is over {MAX_QUERY // 1024} KB")
    try:
        doc = parse(query, no_location=True)
    except GraphQLError as e:
        raise GraphQLRefused(f"the query doesn't parse ({e.message})")
    ops = [d for d in doc.definitions if isinstance(d, OperationDefinitionNode)]
    if not ops:
        raise GraphQLRefused("the document holds no operation")
    for op in ops:
        if op.operation != OperationType.QUERY:
            name = op.name.value if op.name else "(unnamed)"
            raise GraphQLRefused(f"the document holds a {op.operation.value} ({name}): "
                                 "AKASHI only sends queries")
    named = [op for op in ops if op.name and op.name.value == operation]
    if not named and len(ops) == 1 and ops[0].name is None and not operation:
        named = ops
    if len(named) != 1:
        raise GraphQLRefused(f"the document has no single query named {operation!r}")
    return [s.name.value for s in named[0].selection_set.selections if hasattr(s, "name")]


def _json(body: str):
    try:
        return json.loads(body or "")
    except (ValueError, TypeError):
        return None


def error_codes(data) -> list:
    """The errors' codes (extensions.code), or their messages cut short."""
    out = []
    errors = data.get("errors") if isinstance(data, dict) else None
    for err in errors if isinstance(errors, list) else []:
        if not isinstance(err, dict):
            continue
        code = (err.get("extensions") or {}).get("code") if isinstance(err.get("extensions"), dict) else None
        out.append(str(code) if code else str(err.get("message") or "error")[:60])
    return out


def classify(status, body: str) -> tuple[str, list]:
    """(kind, error codes) for one answer: ok, refused, partial, busy, other."""
    data = _json(body)
    codes = error_codes(data)
    if status in BUSY_STATUS or any(BUSY_CODES.search(c) for c in codes):
        return "busy", codes
    if status in REFUSING_STATUS:
        return "refused", codes
    if status != 200 or not isinstance(data, dict):
        return "other", codes
    payload = data.get("data")
    has_errors = bool(data.get("errors"))
    if payload is None:
        return ("refused" if has_errors else "other"), codes
    if not isinstance(payload, dict) or not payload:
        return "other", codes
    filled = [v for v in payload.values() if v is not None]
    if not filled:
        return ("refused" if has_errors else "empty"), codes
    return ("partial" if has_errors else "ok"), codes


def fingerprint(body: str) -> str:
    """A hash of the answer's "data" alone, as canonical JSON. Equal data,
    equal hash, whatever extensions or key order the server added."""
    data = _json(body)
    payload = data.get("data") if isinstance(data, dict) else None
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def describe(status, body: str) -> str:
    """For evidence: '200 (refused: FORBIDDEN)', '200 (ok)'. No data."""
    kind, codes = classify(status, body)
    return f"{status} ({kind}{': ' + ', '.join(codes[:3]) if codes else ''})"
