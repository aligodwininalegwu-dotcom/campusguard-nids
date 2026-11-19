"""Command line entry point:  campusguard-nids <command> [options]

Central server:  init-db | create-user | server | purge | gen-token
Sensor:          agent | rules sync | rules rollback | rules setup
Anywhere:        rules lint | demo-events | demo-live"""

import argparse
import getpass
import logging
import os
import secrets
import sys

from . import __version__, config


def _cfg(args):
    return config.load(args.config)


def cmd_init_db(args):
    from .db import Database
    cfg = _cfg(args)
    Database(cfg["server"]["database"]).init()
    os.makedirs(cfg["server"]["policy_dir"], exist_ok=True)
    print(f"database ready: {cfg['server']['database']}")


def cmd_create_user(args):
    from werkzeug.security import generate_password_hash
    from .db import Database
    cfg = _cfg(args)
    password = os.environ.get("CAMPUSGUARD_NIDS_NEW_PASSWORD") or getpass.getpass(f"Password for {args.username}: ")
    if len(password) < 10:
        sys.exit("password must be at least 10 characters")
    if not os.environ.get("CAMPUSGUARD_NIDS_NEW_PASSWORD") and getpass.getpass("Repeat password: ") != password:
        sys.exit("passwords do not match")
    db = Database(cfg["server"]["database"])
    db.init()
    db.add_user(args.username, generate_password_hash(password), args.role)
    db.audit("cli", "add-user", f"{args.username} ({args.role})")
    print(f"user {args.username} saved with role {args.role}")


def cmd_server(args):
    from .web.app import create_app
    cfg = _cfg(args)
    app = create_app(cfg)
    host = args.host or cfg["server"]["bind"]
    port = args.port or int(cfg["server"]["port"])
    if args.dev:
        app.run(host=host, port=port, debug=False)
        return
    from waitress import serve
    logging.getLogger("campusguard_nids").info("dashboard on http://%s:%s", host, port)
    serve(app, host=host, port=port, threads=8, ident="campusguard-nids")


def cmd_test_email(args):
    from .db import Database
    from .notifier import EmailNotifier
    cfg = _cfg(args)
    notifier = EmailNotifier(cfg, Database(cfg["server"]["database"]))
    try:
        notifier.send_test("the command line")
    except Exception as exc:
        sys.exit(f"ERROR: test e-mail failed: {exc}")
    print("test e-mail sent to " + ", ".join(cfg["notify"]["email"]["recipients"]))


def cmd_purge(args):
    from .db import Database
    cfg = _cfg(args)
    n = Database(cfg["server"]["database"]).purge(int(cfg["server"]["alert_retention_days"]))
    print(f"removed {n} alerts older than {cfg['server']['alert_retention_days']} days")


def cmd_gen_token(args):
    print(secrets.token_urlsafe(32))


def cmd_agent(args):
    from . import agent
    ok = agent.run(_cfg(args), once=args.once)
    sys.exit(0 if ok in (None, True) else 1)


def _rule_manager(args):
    from .agent import ServerClient
    from .rulemgr import RuleManager
    cfg = _cfg(args)
    return RuleManager(cfg), ServerClient.from_config(cfg["agent"])


def cmd_rules(args):
    from .rulemgr import RuleError
    if args.action == "lint":
        return _lint(args)
    mgr, client = _rule_manager(args)
    try:
        if args.action == "setup":
            mgr.setup_sources()
            print("rule sources enabled; now run: campusguard-nids rules sync --force")
        elif args.action == "sync":
            status, version = mgr.sync(client, force=args.force)
            print(f"policy {version}: {status}")
        elif args.action == "rollback":
            print(f"rolled back to ruleset archived at {mgr.rollback()}")
    except RuleError as exc:
        sys.exit(f"ERROR: {exc}")


def _lint(args):
    from . import rulelint
    path = args.file or os.path.join(_cfg(args)["server"]["policy_dir"], "campus-local.rules")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    known = rulelint.vars_from_suricata_yaml(args.vars) if args.vars else None
    rules, issues = rulelint.lint(text, known_vars=known)
    for issue in issues:
        print(f"{path}:{issue.line_no}: {issue.level}: {issue.text}")
    errors = sum(i.level == "error" for i in issues)
    print(f"{len(rules)} rules checked, {errors} error(s), {len(issues) - errors} warning(s)")
    sys.exit(1 if errors else 0)


def _rules_path(args):
    if args.rules:
        return args.rules
    return os.path.join(_cfg(args)["server"]["policy_dir"], "campus-local.rules")


def cmd_demo_events(args):
    from . import demo
    events = demo.generate(_rules_path(args), count=args.count, hours=args.hours, seed=args.seed)
    demo.write(args.out, events)
    print(f"appended {len(events)} synthetic events to {args.out}")


def cmd_demo_live(args):
    from . import demo
    print(f"writing synthetic events to {args.out} (Ctrl+C to stop)")
    try:
        demo.live(args.out, _rules_path(args), per_minute=args.rate)
    except KeyboardInterrupt:
        pass


def main(argv=None):
    p = argparse.ArgumentParser(prog="campusguard-nids", description="Campus signature-based NIDS")
    p.add_argument("-c", "--config", help="config file (default $CAMPUSGUARD_NIDS_CONFIG or /etc/campusguard-nids/campusguard-nids.yaml)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="create the database (server)").set_defaults(fn=cmd_init_db)
    s = sub.add_parser("create-user", help="add or reset a dashboard user (server)")
    s.add_argument("username")
    s.add_argument("--role", choices=["admin", "analyst"], default="analyst")
    s.set_defaults(fn=cmd_create_user)
    s = sub.add_parser("server", help="run the dashboard + sensor API (server)")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.add_argument("--dev", action="store_true", help="use Flask's development server")
    s.set_defaults(fn=cmd_server)
    sub.add_parser("test-email", help="send a test e-mail to the security mailbox (server)").set_defaults(fn=cmd_test_email)
    sub.add_parser("purge", help="delete alerts past the retention period (server)").set_defaults(fn=cmd_purge)
    sub.add_parser("gen-token", help="print a random secret for tokens / secret_key").set_defaults(fn=cmd_gen_token)

    s = sub.add_parser("agent", help="ship eve.json events to the server (sensor)")
    s.add_argument("--once", action="store_true", help="send what is there now, then exit")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("rules", help="rule management")
    s.add_argument("action", choices=["sync", "rollback", "setup", "lint"])
    s.add_argument("--force", action="store_true", help="sync: rebuild and re-download vendor rules now")
    s.add_argument("--file", help="lint: rules file to check")
    s.add_argument("--vars", help="lint: suricata yaml whose vars must define every $VARIABLE")
    s.set_defaults(fn=cmd_rules)

    for name, fn, help_text in (("demo-events", cmd_demo_events, "write a batch of synthetic EVE events"),
                                ("demo-live", cmd_demo_live, "keep writing synthetic EVE events")):
        s = sub.add_parser(name, help=help_text)
        s.add_argument("--out", required=True, help="eve.json file to append to")
        s.add_argument("--rules", help="campus-local.rules (default: server policy_dir)")
        if name == "demo-events":
            s.add_argument("--count", type=int, default=400)
            s.add_argument("--hours", type=float, default=24)
            s.add_argument("--seed", type=int)
        else:
            s.add_argument("--rate", type=float, default=20, help="alerts per minute")
        s.set_defaults(fn=fn)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args.fn(args)


if __name__ == "__main__":
    main()
