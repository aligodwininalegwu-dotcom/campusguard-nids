"""Rule manager - runs on each sensor.

    pull policy from server -> lint campus rules -> suricata-update (vendor +
    campus rules) into a staging folder -> suricata -T test -> archive the
    live ruleset -> install -> live reload (no restart, no packet loss)

If any step fails the live ruleset is left untouched, and `rollback`
restores the previous archived set."""

import json
import logging
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone

from . import policy, rulelint

log = logging.getLogger("campusguard_nids.rules")

RULESET_FILES = ("suricata.rules", "threshold.config", "classification.config", "reference.config")


class RuleError(RuntimeError):
    pass


def _run(cmd, timeout=900):
    log.info("$ %s", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


class RuleManager:
    def __init__(self, cfg, runner=_run):
        self.r = dict(cfg["rules"])
        # suricata-update insists on a full path to Suricata, so turn bare names into full paths
        for key in ("suricata_bin", "suricata_update_bin", "suricatasc_bin"):
            name = self.r.get(key)
            if name and not os.path.isabs(name):
                self.r[key] = shutil.which(name) or name
        self.run = runner
        self.policy_dir = self.r["local_policy_dir"]
        self.live = self.r["live_rules_dir"]
        self.archive = self.r["archive_dir"]
        self.staging = os.path.join(os.path.dirname(os.path.abspath(self.archive)), "rule-staging")
        self.state_file = os.path.join(self.policy_dir, ".sync-state.json")

    # ------------------------------------------------------------ state
    def state(self):
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _save_state(self, **values):
        state = self.state()
        state.update(values)
        os.makedirs(self.policy_dir, exist_ok=True)
        with open(self.state_file, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)

    # ------------------------------------------------------------ steps
    def setup_sources(self):
        """One-time: refresh the source index and enable configured sources."""
        code, out = self.run([self.r["suricata_update_bin"], "update-sources"])
        if code != 0:
            raise RuleError("update-sources failed:\n" + out[-2000:])
        for source in self.r.get("sources") or []:
            code, out = self.run([self.r["suricata_update_bin"], "enable-source"] + source.split())
            if code != 0:
                raise RuleError(f"enable-source {source} failed:\n" + out[-2000:])

    def write_policy(self, bundle):
        os.makedirs(self.policy_dir, exist_ok=True)
        for name, content in bundle["files"].items():
            if name not in policy.POLICY_FILES:
                continue
            with open(os.path.join(self.policy_dir, name), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)

    def lint_local(self):
        path = os.path.join(self.policy_dir, "campus-local.rules")
        with open(path, encoding="utf-8") as fh:
            _, issues = rulelint.lint(fh.read())
        errors = [i for i in issues if i.level == "error"]
        if errors:
            raise RuleError("campus-local.rules has errors:\n" + "\n".join(map(repr, errors)))
        return issues

    def build(self, offline=False):
        shutil.rmtree(self.staging, ignore_errors=True)
        os.makedirs(self.staging)
        p = lambda name: os.path.join(self.policy_dir, name)
        cmd = [self.r["suricata_update_bin"],
               "--suricata", self.r["suricata_bin"],
               "--suricata-conf", self.r["suricata_conf"],
               "--output", self.staging,
               "--local", p("campus-local.rules"),
               "--disable-conf", p("disable.conf"),
               "--enable-conf", p("enable.conf"),
               "--modify-conf", p("modify.conf"),
               "--no-test", "--no-reload"]
        if offline:
            cmd.append("--offline")
        code, out = self.run(cmd)
        if code != 0 or not os.path.exists(os.path.join(self.staging, "suricata.rules")):
            raise RuleError("suricata-update failed:\n" + out[-3000:])
        shutil.copy2(p("threshold.config"), os.path.join(self.staging, "threshold.config"))
        return out

    def test(self, folder=None):
        folder = folder or self.staging
        cmd = [self.r["suricata_bin"], "-T", "-c", self.r["suricata_conf"],
               "-S", os.path.join(folder, "suricata.rules"),
               "--set", f"threshold-file={os.path.join(folder, 'threshold.config')}"]
        for key, name in (("classification-file", "classification.config"),
                          ("reference-config-file", "reference.config")):
            if os.path.exists(os.path.join(folder, name)):
                cmd += ["--set", f"{key}={os.path.join(folder, name)}"]
        code, out = self.run(cmd)
        if code != 0:
            raise RuleError("suricata -T rejected the new ruleset:\n" + out[-3000:])
        return out

    def install(self):
        """Archive what is live now, then move the staged set into place."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        if os.path.exists(os.path.join(self.live, "suricata.rules")):
            dest = os.path.join(self.archive, stamp)
            os.makedirs(dest, exist_ok=True)
            for name in RULESET_FILES:
                src = os.path.join(self.live, name)
                if os.path.exists(src):
                    shutil.copy2(src, dest)
        os.makedirs(self.live, exist_ok=True)
        for name in RULESET_FILES:
            src = os.path.join(self.staging, name)
            if os.path.exists(src):
                tmp = os.path.join(self.live, name + ".new")
                shutil.copy2(src, tmp)
                os.replace(tmp, os.path.join(self.live, name))
        self._prune_archives()

    def _prune_archives(self):
        if not os.path.isdir(self.archive):
            return
        sets = sorted(os.listdir(self.archive))
        for old in sets[:-int(self.r.get("keep_archives", 14))]:
            shutil.rmtree(os.path.join(self.archive, old), ignore_errors=True)

    def reload(self):
        code, out = self.run([self.r["suricatasc_bin"], "-c", "reload-rules"], 300)
        if code != 0 or '"return": "NOK"' in out:
            raise RuleError("Suricata did not accept reload-rules:\n" + out[-1500:])
        return out

    # ------------------------------------------------------------ workflows
    def apply(self, offline=False):
        self.lint_local()
        self.build(offline=offline)
        self.test()
        self.install()
        try:
            self.reload()
        except RuleError as exc:
            # Files are installed; Suricata will pick them up on next restart.
            log.warning("%s", exc)
            return "installed, reload failed - restart suricata"
        return "applied"

    def rollback(self):
        sets = sorted(os.listdir(self.archive)) if os.path.isdir(self.archive) else []
        if not sets:
            raise RuleError("no archived ruleset to roll back to")
        src = os.path.join(self.archive, sets[-1])
        self.test(src)
        for name in RULESET_FILES:
            if os.path.exists(os.path.join(src, name)):
                shutil.copy2(os.path.join(src, name), os.path.join(self.live, name))
        shutil.rmtree(src)
        self.reload()
        return sets[-1]

    def sync(self, client, force=False):
        """Pull policy; rebuild if it changed or vendor rules are due."""
        bundle = client.get_policy()
        state = self.state()
        version = bundle["version"]
        full_due = time.time() - state.get("last_full_update", 0) > \
            float(self.r.get("full_update_hours", 24)) * 3600
        if not force and version == state.get("version") and not full_due:
            return "unchanged", version
        self.write_policy(bundle)
        try:
            status = self.apply(offline=not (full_due or force))
        except RuleError as exc:
            client.report_rules(version, "failed", str(exc)[:4000])
            raise
        values = {"version": version}
        if full_due or force:
            values["last_full_update"] = time.time()
        self._save_state(**values)
        client.report_rules(version, "ok" if status == "applied" else "warning", status)
        return status, version
