import os

import pytest

from campusguard_nids import policy
from campusguard_nids.rulemgr import RuleError, RuleManager


class FakeSuricata:
    """Stands in for suricata-update / suricata -T / suricatasc."""

    def __init__(self, test_ok=True, reload_ok=True):
        self.calls, self.test_ok, self.reload_ok = [], test_ok, reload_ok

    def __call__(self, cmd, timeout=900):
        self.calls.append(cmd)
        tool = os.path.basename(cmd[0])
        if "suricata-update" in tool:
            out = cmd[cmd.index("--output") + 1]
            local = cmd[cmd.index("--local") + 1]
            with open(local, encoding="utf-8") as fh:
                rules = fh.read()
            with open(os.path.join(out, "suricata.rules"), "w", encoding="utf-8") as fh:
                fh.write('alert ip any any -> any any (msg:"ET vendor"; sid:2000001; rev:1;)\n' + rules)
            return 0, "ok"
        if tool.startswith("suricatasc"):
            return (0, '{"message": "done", "return": "OK"}') if self.reload_ok else (1, "socket error")
        if "-T" in cmd:
            return (0, "Configuration provided was successfully loaded") if self.test_ok else (1, "E: bad rule")
        return 0, ""


class FakeClient:
    def __init__(self, bundle):
        self.bundle, self.reports = bundle, []

    def get_policy(self):
        return self.bundle

    def report_rules(self, version, status, message):
        self.reports.append((version, status, message))


def test_sync_builds_tests_installs_and_reloads(cfg):
    fake = FakeSuricata()
    mgr = RuleManager(cfg, runner=fake)
    client = FakeClient(policy.read_bundle(cfg["server"]["policy_dir"]))
    status, version = mgr.sync(client)
    assert status == "applied"
    live = cfg["rules"]["live_rules_dir"]
    with open(os.path.join(live, "suricata.rules"), encoding="utf-8") as fh:
        assert "sid:1000010" in fh.read()
    assert os.path.exists(os.path.join(live, "threshold.config"))
    assert any("-T" in c for c in fake.calls) and any("reload-rules" in c for c in fake.calls)
    assert client.reports[-1][:2] == (version, "ok")
    # same policy, vendor rules not yet due -> nothing to do
    assert mgr.sync(client)[0] == "unchanged"


def test_failed_test_keeps_live_rules_and_reports(cfg):
    good = RuleManager(cfg, runner=FakeSuricata())
    client = FakeClient(policy.read_bundle(cfg["server"]["policy_dir"]))
    good.sync(client)
    live_file = os.path.join(cfg["rules"]["live_rules_dir"], "suricata.rules")
    before = open(live_file, encoding="utf-8").read()
    bad = RuleManager(cfg, runner=FakeSuricata(test_ok=False))
    with pytest.raises(RuleError):
        bad.sync(client, force=True)
    assert open(live_file, encoding="utf-8").read() == before
    assert client.reports[-1][1] == "failed"


def test_lint_errors_stop_the_build(cfg):
    policy.write_file(cfg["server"]["policy_dir"], "campus-local.rules",
                      'alert tcp any any -> any 80 (msg:"broken"; sid:1000001;)\n')
    fake = FakeSuricata()
    client = FakeClient(policy.read_bundle(cfg["server"]["policy_dir"]))
    with pytest.raises(RuleError, match="rev"):
        RuleManager(cfg, runner=fake).sync(client)
    assert fake.calls == []        # suricata-update never ran


def test_rollback_restores_previous_set(cfg):
    fake = FakeSuricata()
    mgr = RuleManager(cfg, runner=fake)
    pdir = cfg["server"]["policy_dir"]
    mgr.sync(FakeClient(policy.read_bundle(pdir)))
    policy.add_disabled_sid(pdir, 1000040, "tester", "trial")
    policy.write_file(pdir, "campus-local.rules",
                      'alert tcp any any -> any 80 (msg:"only rule"; flow:established; classtype:misc-activity; sid:1000500; rev:1;)\n')
    mgr.sync(FakeClient(policy.read_bundle(pdir)))
    live_file = os.path.join(cfg["rules"]["live_rules_dir"], "suricata.rules")
    assert "sid:1000010" not in open(live_file, encoding="utf-8").read()
    mgr.rollback()
    assert "sid:1000010" in open(live_file, encoding="utf-8").read()


def test_policy_helpers(cfg):
    pdir = cfg["server"]["policy_dir"]
    v1 = policy.read_bundle(pdir)["version"]
    line = policy.add_suppression(pdir, 1000040, "by_src", "10.60.1.5", "alice", "lab test")
    assert line == "suppress gen_id 1, sig_id 1000040, track by_src, ip 10.60.1.5"
    assert line in policy.suppressions(pdir)
    assert policy.read_bundle(pdir)["version"] != v1
    with pytest.raises(ValueError):
        policy.add_suppression(pdir, 1000040, "by_src", "10.0.0.1; rm -rf /", "x", "y")
    with pytest.raises(ValueError):
        policy.write_file(pdir, "../evil", "x")


def test_bare_binary_names_become_full_paths(cfg):
    """suricata-update refuses a bare 'suricata'; the manager must pass a full path."""
    import os
    import sys
    from campusguard_nids.rulemgr import RuleManager
    cfg["rules"]["suricata_bin"] = os.path.basename(sys.executable)
    mgr = RuleManager(cfg)
    assert os.path.isabs(mgr.r["suricata_bin"])
    cfg["rules"]["suricata_bin"] = "/usr/bin/suricata"
    assert RuleManager(cfg).r["suricata_bin"] == "/usr/bin/suricata"
