"""Operator CLI: the only place signatures and the passphrase are used. Never called by an agent."""
import argparse
import getpass
import json
import sys
from pathlib import Path

from sentinel.core import approvals, audit, assessment_state as st
from sentinel.core.engine import Engine
from sentinel.core.orchestrator import Orchestrator
from sentinel.core.policy import keys

HOME = Path.home() / ".sentinel"


def cmd_setup(args):
    passphrase = getpass.getpass("New passphrase: ")
    if passphrase != getpass.getpass("Confirm: "):
        print("passphrases did not match"); return 1
    print("Fingerprint:", keys.setup(HOME, passphrase))


def cmd_approve(args):
    o = Orchestrator(HOME)
    scope = o.scope(args.assessment_id)
    if "signature" not in scope:
        print(json.dumps(scope["targets"] or {"repository": scope["repository_path"]}, indent=2))
        print("Profile:", scope["profile"], " Environment:", scope["environment"])
        print("Excluded:", scope["excluded_paths"])
        mode = input("What may the AI agent see? [1] local_only  [2] metadata_only  [3] source_assisted\n> ").strip()
        data_mode = {"1": "local_only", "2": "metadata_only", "3": "source_assisted"}.get(mode, "local_only")
        if data_mode == "source_assisted":
            print("This sends file paths, routes and redacted code excerpts to your agent's provider.")
            if input("Type SHARE SOURCE to confirm: ") != "SHARE SOURCE":
                print("not confirmed"); return 1
        confirm = input("I own this application or have permission to test it. Type YES to continue: ")
        if confirm != "YES":
            print("not confirmed"); return 1
        not_before = args.not_before or _now()
        not_after = args.not_after or _plus_hours(24)
        passphrase = getpass.getpass("Passphrase: ")
        key = keys.unlock(HOME, passphrase)
        fingerprint = keys.fingerprint(HOME)
        try:
            o.sign_scope(args.assessment_id, key, {"data_mode": data_mode}, not_before, not_after, fingerprint)
        except Exception as e:
            print("Could not sign:", e); return 1
        print("Scope signed. Valid until", not_after)
        return 0
    engine = Engine(o)
    try:
        plan = engine.plan(args.assessment_id)
    except Exception as e:
        print("Could not plan:", e); return 1
    pending = [c for c in plan if c["approval_status"] == "required"]
    if not pending:
        print("Nothing needs approval."); return 0
    passphrase = getpass.getpass("Passphrase: ")
    key = keys.unlock(HOME, passphrase)
    for check in pending:
        print(f"Check {check['check_id']}  {check['category']}  {check['operation']}  "
              f"side effect: {check['side_effect']}  max requests: {check['max_requests']}")
        if input("Approve? [y/N] ").lower() != "y":
            continue
        record = engine.draft_approval(args.assessment_id, check, keys.fingerprint(HOME))
        signed = approvals.sign(HOME, key, record)
        approvals.accept(o.db, HOME, o.installation_id, signed)
        print("Approved", check["check_id"])
    return 0


def cmd_stop(args):
    o = Orchestrator(HOME)
    if args.all:
        ids = [r[0] for r in o.db.conn.execute(
            "SELECT id FROM assessments WHERE state NOT IN ('completed','failed','stopped','cancelled')")]
    elif args.assessment_id:
        ids = [args.assessment_id]
    else:
        print("specify an assessment_id or --all"); return 1
    for aid in ids:
        before, after = st.stop(o.db, aid, "operator", "user_request")
        print(aid, before, "->", after)


def cmd_show(args):
    o = Orchestrator(HOME)
    print(json.dumps(o.status(args.assessment_id), indent=2))
    for f in o.findings(args.assessment_id):
        print(f"  {f['finding_id']}  {f['severity']:<9} {f['status']:<12} {f['title']}")


def cmd_audit(args):
    o = Orchestrator(HOME)
    engine = Engine(o)
    engine.audit_repository(args.assessment_id)
    print("done")


def cmd_doctor(args):
    from sentinel.integrations import tools
    for name in tools.LOCK:
        path = HOME / "tools" / name
        print(name, "present" if path.exists() else "MISSING")


def cmd_install(args):
    from sentinel.integrations import tools
    targets = list(tools.LOCK) if args.all else [args.tool]
    for name in targets:
        if name not in tools.LOCK:
            print(f"unknown tool: {name}"); return 1
        print(f"Installing {name} ({tools.LOCK[name]['version']})...")
        tools.install(HOME, name)
        print(f"  installed {name}")


def _now():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _plus_hours(h):
    import datetime
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=h)).isoformat()


def main(argv=None):
    p = argparse.ArgumentParser(prog="sentinel")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup").set_defaults(func=cmd_setup)
    sub.add_parser("doctor").set_defaults(func=cmd_doctor)
    inst = sub.add_parser("install"); inst.add_argument("tool", nargs="?"); inst.add_argument("--all", action="store_true")
    inst.set_defaults(func=cmd_install)
    a = sub.add_parser("approve"); a.add_argument("assessment_id"); a.add_argument("--not-before"); a.add_argument("--not-after")
    a.set_defaults(func=cmd_approve)
    s = sub.add_parser("stop"); s.add_argument("assessment_id", nargs="?"); s.add_argument("--all", action="store_true")
    s.set_defaults(func=cmd_stop)
    w = sub.add_parser("show"); w.add_argument("assessment_id"); w.set_defaults(func=cmd_show)
    d = sub.add_parser("audit"); d.add_argument("assessment_id"); d.set_defaults(func=cmd_audit)
    args = p.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
