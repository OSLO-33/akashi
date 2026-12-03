"""
AKASHI as a library (v0.2): what the s33k pipeline (`s33k vet`) calls.

Three functions, all quiet (they print nothing). They use the same scope
loading, plan and proofs as the `akashi` command, so the two can't drift:

    from akashi import api
    p = api.plan("scan.json", scope_path="scope.txt")        # sends nothing
    out = api.prove_passive("scan.json")                      # DNS/registry only
    out = api.prove_active("scan.json", "scope.txt", approved_ids=["L2"])

Since v0.3.1, app-logic cases (a case file instead of a scan):

    p = api.app_plan("notes-idor.toml", scope_path="scope.txt")   # sends nothing
    out = api.prove_app("notes-idor.toml", "scope.txt", "creds.json", kind="verify")

The safety rules, and where they live:
- prove_passive() runs without asking: its checks only query public DNS
  resolvers and domain registries, never the target. (The `akashi verify`
  command still asks first; the pipeline is what decides to run these.)
- prove_active() never decides anything on its own. It needs a usable scope
  file, and it runs only the leads the caller lists in approved_ids, which
  must be ones the plan marked ready. The caller is responsible for showing
  the plan and getting a person's yes first; the s33k command does that.
- Every verdict is recorded in the proof history, like `akashi verify`, so
  `akashi recheck` works on leads proven through here.
- prove_app() is active too, with the same rule: the caller shows app_plan()
  and gets a person's yes first. It needs a usable scope file and a creds
  file only its owner can read; passwords never appear in what it returns.

What these return is a contract: tests/test_api.py locks the keys. Add keys
freely; renaming or removing one needs API_VERSION bumped and the pipeline
updated.
"""

from dataclasses import asdict

from akashi import __version__, activelog, plan as plan_mod, state, verify
from akashi.cli import _load_research, _load_scope
from akashi.scan import load_scan, provable, scan_version, unhandled

API_VERSION = 1


def _header(scan: dict) -> dict:
    return {"akashi_version": __version__, "api_version": API_VERSION,
            "target": scan.get("target", "unknown"),
            "monomi_version": ".".join(map(str, scan_version(scan)))}


def _unhandled(scan: dict) -> list:
    return [{"id": it.get("id", "?"), "rule": it.get("rule", "?"), "where": it.get("where", "lead")}
            for it in unhandled(scan)]


def plan(scan_path: str, scope_path: str | None = None) -> dict:
    """What AKASHI would check for each lead. Sends nothing.

    Returns the header (akashi_version, api_version, target, monomi_version)
    plus "scope" {"loaded", "problem"}, "steps" (one per provable lead: id,
    rule, where, kind, summary, looks_up, requests, ready, blocked, active)
    and "unhandled" (leads AKASHI can't prove yet, so none is dropped
    silently). Raises akashi.scan.ScanError for a scan it can't use.
    """
    scan = load_scan(scan_path)
    scope, problem = _load_scope(scope_path)
    steps = [dict(asdict(s), active=s.active) for s in plan_mod.build(provable(scan), scope)]
    return {**_header(scan), "scope": {"loaded": scope is not None, "problem": problem},
            "steps": steps, "unhandled": _unhandled(scan)}


def _run(target: str, verdicts: list, record: bool) -> dict:
    history = None
    for v in verdicts:
        if record:
            history = state.record(target, v)
    tally = {"confirmed": 0, "ruled_out": 0, "inconclusive": 0}
    for v in verdicts:
        tally[v.status] = tally.get(v.status, 0) + 1
    return {"verdicts": [asdict(v) for v in verdicts], "tally": tally, "history": history}


def prove_passive(scan_path: str, record: bool = True) -> dict:
    """Run every passive proof in the scan (DNS / registry, never the target).

    Returns the header plus "verdicts" (each as recorded in the proof history:
    id, rule, status, headline, evidence, fix, owner, key, reason, facts...),
    "tally" and "history" (the history file written, or None).
    """
    scan = load_scan(scan_path)
    items = [it for it in provable(scan) if verify.is_passive(it)]
    verdicts = [verify.prove(it) for it in items]
    return {**_header(scan), **_run(scan.get("target", "unknown"), verdicts, record)}


def prove_active(scan_path: str, scope_path: str, approved_ids: list,
                 research_path: str | None = None, record: bool = True,
                 via: str = "cli", approval: str | None = None) -> dict:
    """Run the active proofs a person approved, inside scope.

    via / approval go into every active.log line of this run: "mcp" plus the
    approval id when s33k runs a proof a person approved in a terminal for an
    agent; the default "cli" otherwise.

    Only leads that are both in approved_ids AND marked ready by the plan
    (active, in scope) run; any other approved id is returned in "skipped"
    with the reason. Without a usable scope file nothing runs: ValueError.
    Returns the same keys as prove_passive() plus "skipped".
    """
    scan = load_scan(scan_path)
    scope, problem = _load_scope(scope_path)
    if scope is None:
        raise ValueError(f"active proofs need a usable scope file ({problem or 'none given'})")
    research, research_problem = _load_research(research_path)
    if research_path and research is None:
        raise ValueError(f"the research header file isn't usable: {research_problem}")

    items = provable(scan)
    steps = {s.id: s for s in plan_mod.build(items, scope)}
    approved = list(dict.fromkeys(approved_ids or []))
    run, skipped = [], []
    for lead_id in approved:
        step = steps.get(lead_id)
        if step is None:
            skipped.append({"id": lead_id, "reason": "no provable lead with this id in the scan"})
        elif not step.active:
            skipped.append({"id": lead_id, "reason": "passive: use prove_passive()"})
        elif not step.ready:
            skipped.append({"id": lead_id, "reason": step.blocked or "not ready"})
        else:
            run.append(next(it for it in items if it.get("id") == lead_id))

    with activelog.context(via=via, approval=approval):
        verdicts = [verify.prove_active(it, scope=scope, research=research) for it in run]
    return {**_header(scan), **_run(scan.get("target", "unknown"), verdicts, record), "skipped": skipped}


# --- app-logic cases (v0.3.1) ---------------------------------------------------

APP_KINDS = ("verify", "recheck")


def _sha256(path: str) -> str:
    import hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def app_plan(case_path: str, scope_path: str | None = None) -> dict:
    """What an app-logic case would send. Sends nothing; needs no creds.

    Returns akashi_version, api_version, target (the case's host), "case"
    {path, sha256, type, host, resource, owner, actor}, "requests" (each
    {method, url, purpose}, in order), and "scope" {loaded, problem,
    in_scope}. Raises akashi.app.case.CaseError for a case file it can't use.
    """
    from akashi.app import case as case_mod
    from akashi.app import commands
    case = case_mod.load(case_path)
    scope, problem = _load_scope(scope_path)
    return {
        "akashi_version": __version__, "api_version": API_VERSION, "target": case.host,
        "case": {"path": case_path, "sha256": _sha256(case_path), "type": case.type, "host": case.host,
                 "resource": case.resource, "owner": case.owner, "actor": case.actor,
                 "session": case.login.session},
        "requests": [{"method": m, "url": u, "purpose": p} for m, u, p in commands.plan_requests(case)],
        "scope": {"loaded": scope is not None, "problem": problem,
                  "in_scope": bool(scope is not None and scope.match(case.host).allowed)},
    }


def prove_app(case_path: str, scope_path: str, creds_path: str, kind: str = "verify",
              research_path: str | None = None, record: bool = True,
              via: str = "cli", approval: str | None = None) -> dict:
    """Run one app-logic case a person approved, inside scope.

    kind "verify" proves it; "recheck" re-runs a previously confirmed case
    after its fix and adds "transition" (fixed / still_open / unclear).
    via / approval go into every active.log line, like prove_active().
    Raises ValueError without a usable scope, for a recheck with nothing
    confirmed to re-check, or for an unknown kind; CaseError / CredsError
    for a case or creds file it can't use. Returns the same keys as
    prove_passive() (verdicts, tally, history), plus "kind" and, for a
    recheck, "transition". Passwords are never in the result.
    """
    from akashi.app import case as case_mod
    from akashi.app import commands
    from akashi.app import creds as creds_mod
    from akashi.proofs import access
    from akashi.verdict import CONFIRMED, RULED_OUT

    if kind not in APP_KINDS:
        raise ValueError(f"kind must be one of {APP_KINDS}, not {kind!r}")
    case = case_mod.load(case_path)
    scope, problem = _load_scope(scope_path)
    if scope is None:
        raise ValueError(f"app-logic checks need a usable scope file ({problem or 'none given'})")
    research, research_problem = _load_research(research_path)
    if research_path and research is None:
        raise ValueError(f"the research header file isn't usable: {research_problem}")
    if kind == "recheck":
        before = state.latest(case.host, case.type, "A1", commands._key(case))
        if not before or before.get("status") != CONFIRMED:
            raise ValueError(f"no confirmed finding to re-check for {case.resource} on {case.host}")
    passwords = creds_mod.load_for(creds_path, case)   # passwords, or recorded sessions (v0.12.0)

    with activelog.context(via=via, approval=approval):
        verdict = commands.proof_for(case)(commands._build_item(case, passwords), scope=scope,
                                           research=research, log=commands._make_log(scope, case.type))
    verdict.key = commands._key(case)
    out = {"akashi_version": __version__, "api_version": API_VERSION, "target": case.host, "kind": kind,
           **_run(case.host, [verdict], record)}
    if kind == "recheck":
        out["transition"] = ("fixed" if verdict.status == RULED_OUT
                             else "still_open" if verdict.status == CONFIRMED else "unclear")
    return out
