"""Parser and linter for Snort/Suricata rule syntax.

A rule is   <action> <proto> <src> <sport> <dir> <dst> <dport> (<options>)
and options are  name[:value];  pairs. This module splits a rule into those
parts and checks the campus conventions before Suricata ever sees it."""

import re

ACTIONS = {"alert", "pass", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}
INLINE_ONLY = {"drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}
PROTOCOLS = {
    "ip", "tcp", "udp", "icmp", "icmpv4", "icmpv6", "sctp", "pkthdr",
    "http", "http1", "http2", "ftp", "ftp-data", "tls", "smb", "dcerpc", "dns",
    "smtp", "imap", "ssh", "nfs", "ntp", "dhcp", "snmp", "sip", "rdp", "mqtt",
    "krb5", "ike", "tftp", "modbus", "dnp3", "enip", "rfb", "quic", "pop3",
    "tcp-pkt", "tcp-stream", "websocket", "ldap",
}
DIRECTIONS = {"->", "<>", "=>"}
REQUIRED = ("msg", "sid", "rev")
LOCAL_SID_RANGE = (1000000, 1999999)
VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


class Rule:
    def __init__(self, line_no, raw, enabled=True):
        self.line_no = line_no
        self.raw = raw
        self.enabled = enabled
        self.action = self.proto = self.src = self.sport = None
        self.direction = self.dst = self.dport = None
        self.options = []          # list of (name, value or None), in order

    def opt(self, name):
        for key, value in self.options:
            if key == name:
                return value
        return None

    @property
    def sid(self):
        try:
            return int(self.opt("sid"))
        except (TypeError, ValueError):
            return None

    @property
    def msg(self):
        value = self.opt("msg")
        return _unquote(value) if value else ""

    def as_dict(self):
        return {
            "line": self.line_no, "enabled": self.enabled, "action": self.action,
            "proto": self.proto, "sid": self.sid, "rev": self.opt("rev"),
            "msg": self.msg, "classtype": self.opt("classtype"),
            "header": " ".join(filter(None, [self.action, self.proto, self.src, self.sport,
                                             self.direction, self.dst, self.dport])),
        }


class Issue:
    def __init__(self, line_no, level, text):
        self.line_no, self.level, self.text = line_no, level, text

    def __repr__(self):
        return f"line {self.line_no}: {self.level}: {self.text}"


class RuleSyntaxError(ValueError):
    pass


def _unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value.replace('\\"', '"').replace("\\;", ";").replace("\\\\", "\\")


def _split_header(text):
    """Split the header on whitespace, keeping [a, b] lists together."""
    tokens, buf, depth = [], "", 0
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch.isspace() and depth == 0:
            if buf:
                tokens.append(buf)
                buf = ""
        else:
            buf += ch
    if buf:
        tokens.append(buf)
    if depth != 0:
        raise RuleSyntaxError("unbalanced [ ] in rule header")
    return tokens


def _split_options(body):
    """Split 'a:1; b:"x\\;y"; c;' into [(a,'1'), (b,'"x\\;y"'), (c,None)]."""
    options, buf, in_quote, escaped = [], "", False, False
    for ch in body:
        if escaped:
            buf += ch
            escaped = False
            continue
        if ch == "\\":
            buf += ch
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
        if ch == ";" and not in_quote:
            item = buf.strip()
            if item:
                name, sep, value = item.partition(":")
                options.append((name.strip(), value.strip() if sep else None))
            buf = ""
            continue
        buf += ch
    if in_quote:
        raise RuleSyntaxError("unterminated quoted string in options")
    if buf.strip():
        raise RuleSyntaxError("last option is not terminated with ';'")
    return options


def parse_rule(raw, line_no=0, enabled=True):
    text = raw.strip()
    start = text.find("(")
    if start < 0 or not text.endswith(")"):
        raise RuleSyntaxError("rule must end with an option block '( ... )'")
    header = _split_header(text[:start])
    if len(header) != 7:
        raise RuleSyntaxError(f"header needs 7 fields, found {len(header)}")
    rule = Rule(line_no, text, enabled)
    (rule.action, rule.proto, rule.src, rule.sport,
     rule.direction, rule.dst, rule.dport) = header
    rule.options = _split_options(text[start + 1:-1])
    return rule


def _looks_like_rule(text):
    return text.split(" ", 1)[0] in ACTIONS


def parse_file(text):
    """Return (rules, issues). Commented-out rules are parsed as disabled."""
    rules, issues = [], []
    for no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        enabled = True
        if stripped.startswith("#"):
            candidate = stripped.lstrip("#").strip()
            if not _looks_like_rule(candidate):
                continue
            stripped, enabled = candidate, False
        try:
            rules.append(parse_rule(stripped, no, enabled))
        except RuleSyntaxError as exc:
            if enabled:
                issues.append(Issue(no, "error", str(exc)))
    return rules, issues


def lint(text, known_vars=None, local_range=LOCAL_SID_RANGE):
    """Check a campus rules file. Returns (rules, issues)."""
    rules, issues = parse_file(text)
    seen = {}
    for rule in rules:
        if not rule.enabled:
            continue
        n = rule.line_no
        if rule.action not in ACTIONS:
            issues.append(Issue(n, "error", f"unknown action '{rule.action}'"))
        elif rule.action in INLINE_ONLY:
            issues.append(Issue(n, "warning", f"'{rule.action}' has no effect on a passive IDS sensor"))
        if rule.proto not in PROTOCOLS:
            issues.append(Issue(n, "error", f"unknown protocol '{rule.proto}'"))
        if rule.direction not in DIRECTIONS:
            issues.append(Issue(n, "error", f"direction must be -> or <>, got '{rule.direction}'"))
        names = [k for k, _ in rule.options]
        for req in REQUIRED:
            if req not in names:
                issues.append(Issue(n, "error", f"missing required option '{req}'"))
        if rule.action == "alert" and "classtype" not in names:
            issues.append(Issue(n, "warning", "no classtype: alert priority will default to 3"))
        sid = rule.sid
        if "sid" in names and sid is None:
            issues.append(Issue(n, "error", "sid must be a whole number"))
        elif sid is not None:
            if not local_range[0] <= sid <= local_range[1]:
                issues.append(Issue(n, "error", f"sid {sid} is outside the local range "
                                                f"{local_range[0]}-{local_range[1]}"))
            if sid in seen:
                issues.append(Issue(n, "error", f"duplicate sid {sid} (also on line {seen[sid]})"))
            seen[sid] = n
        msg = rule.opt("msg")
        if msg is not None and not (msg.startswith('"') and msg.endswith('"')):
            issues.append(Issue(n, "error", "msg must be in double quotes"))
        for key, value in rule.options:
            if key == "content" and value is not None and not value.lstrip("!").startswith('"'):
                issues.append(Issue(n, "error", "content must be in double quotes"))
            if key == "pcre" and value is not None:
                inner = value.lstrip("!").strip('"')
                if not re.match(r"^/.*/[a-zA-Z]*$", inner, re.S):
                    issues.append(Issue(n, "error", "pcre must look like \"/regex/flags\""))
                else:
                    try:
                        re.compile(inner[1:inner.rfind("/")])
                    except re.error as exc:
                        issues.append(Issue(n, "warning", f"pcre may be invalid: {exc}"))
        if rule.proto in ("tcp", "http", "tls", "smb", "ftp", "ssh") and "flow" not in names \
                and "flags" not in names and rule.action == "alert":
            issues.append(Issue(n, "warning", "TCP rule without flow: keyword is slower and noisier"))
        if known_vars is not None:
            header = " ".join([rule.src, rule.sport, rule.dst, rule.dport])
            for var in VAR_RE.findall(header):
                if var not in known_vars:
                    issues.append(Issue(n, "error", f"variable ${var} is not defined in suricata vars"))
    issues.sort(key=lambda i: i.line_no)
    return rules, issues


def vars_from_suricata_yaml(path):
    """Collect address-group and port-group names from a Suricata yaml file."""
    import yaml

    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    # Suricata files start with a %YAML directive PyYAML handles, but strip it
    # defensively in case of a BOM or odd spacing.
    data = yaml.safe_load(text.split("---", 1)[-1]) or {}
    found = set()
    for group in ("address-groups", "port-groups"):
        found.update((data.get("vars") or {}).get(group, {}) or {})
    return found
