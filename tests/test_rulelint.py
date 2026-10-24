import os

from campusguard_nids import rulelint

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_parse_header_and_options():
    rule = rulelint.parse_rule(
        'alert tcp $EXTERNAL_NET any -> [10.0.0.1, 10.0.0.2] 22 '
        '(msg:"SSH \\; test"; flow:to_server; sid:1000001; rev:2;)')
    assert rule.action == "alert" and rule.proto == "tcp"
    assert rule.dst == "[10.0.0.1, 10.0.0.2]"
    assert rule.sid == 1000001
    assert rule.msg == "SSH ; test"
    assert ("flow", "to_server") in rule.options


def test_lint_catches_common_mistakes():
    text = "\n".join([
        'alert tcp any any -> any 80 (msg:"one"; flow:established; classtype:misc-activity; sid:1000001; rev:1;)',
        'alert tcp any any -> any 80 (msg:"dup"; flow:established; classtype:misc-activity; sid:1000001; rev:1;)',
        'alert tcp any any -> any 80 (msg:"vendor range"; flow:established; sid:2000001; rev:1;)',
        'alert tcp any any -> any 80 (msg:"no rev"; flow:established; classtype:misc-activity; sid:1000003;)',
        'alert foo any any -> any 80 (msg:"bad proto"; sid:1000004; rev:1; classtype:misc-activity;)',
        'alert tcp $NOT_DEFINED any -> any 80 (msg:"var"; flow:established; classtype:misc-activity; sid:1000005; rev:1;)',
        'alert tcp any any -> any 80 (msg:"unterminated; sid:1000006; rev:1;)',
        '# alert tcp any any -> any 80 (msg:"disabled is fine"; sid:5; rev:1;)',
    ])
    rules, issues = rulelint.lint(text, known_vars={"EXTERNAL_NET", "HOME_NET"})
    texts = [(i.line_no, i.text) for i in issues if i.level == "error"]
    assert any(n == 2 and "duplicate sid" in t for n, t in texts)
    assert any(n == 3 and "outside the local range" in t for n, t in texts)
    assert any(n == 4 and "'rev'" in t for n, t in texts)
    assert any(n == 5 and "unknown protocol" in t for n, t in texts)
    assert any(n == 6 and "$NOT_DEFINED" in t for n, t in texts)
    assert any(n == 7 and "unterminated" in t for n, t in texts)
    assert not any(n == 8 for n, _ in texts)
    assert [r for r in rules if not r.enabled][0].sid == 5


def test_shipped_campus_rules_are_clean():
    with open(os.path.join(ROOT, "policy", "campus-local.rules"), encoding="utf-8") as fh:
        text = fh.read()
    known = rulelint.vars_from_suricata_yaml(os.path.join(ROOT, "suricata", "campusguard-nids.yaml"))
    rules, issues = rulelint.lint(text, known_vars=known)
    errors = [i for i in issues if i.level == "error"]
    assert errors == []
    assert len(rules) >= 25
