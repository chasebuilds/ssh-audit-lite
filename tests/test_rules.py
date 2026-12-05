import pytest

from ssh_audit_lite.audit import AuditRequest, run_audit
from ssh_audit_lite.checks import parse_time, risk
from ssh_audit_lite.generate import SAFE_SSHD
from ssh_audit_lite.matching import Context
from ssh_audit_lite.rules import RULES

HARDENED = "\n".join(f"{k} {v}" for k, v in SAFE_SSHD) + "\n"


def audit_sshd(write, text, contexts=()):
    p = write("sshd_config", text)
    return run_audit(AuditRequest(sshd=p, contexts=[Context.parse(c) for c in contexts]))


def ids(result):
    return sorted({f.rule_id for f in result.findings})


def test_hardened_config_is_clean(write):
    assert audit_sshd(write, HARDENED).findings == []


def test_empty_config_reports_upstream_defaults(write):
    r = audit_sshd(write, "# nothing set\n")
    assert ids(r) == ["SSHD001", "SSHD002", "SSHD003", "SSHD010", "SSHD011", "SSHD014", "SSHD015", "SSHD017", "SSHD018"]
    root = next(f for f in r.findings if f.rule_id == "SSHD001")
    assert root.severity.label == "low" and "upstream default" in root.message
    assert root.source.line == 0


@pytest.mark.parametrize("line,rule_id", [
    ("PermitRootLogin yes", "SSHD001"),
    ("PasswordAuthentication yes", "SSHD002"),
    ("KbdInteractiveAuthentication yes", "SSHD003"),
    ("ChallengeResponseAuthentication yes", "SSHD003"),
    ("PermitEmptyPasswords yes", "SSHD004"),
    ("KexAlgorithms +diffie-hellman-group1-sha1", "SSHD005"),
    ("KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1", "SSHD005"),
    ("Ciphers aes256-ctr,aes128-cbc", "SSHD006"),
    ("Ciphers ^arcfour", "SSHD006"),
    ("Ciphers *-cbc", "SSHD006"),
    ("MACs hmac-sha1", "SSHD007"),
    ("MACs hmac-md5-etm@openssh.com", "SSHD007"),
    ("HostKeyAlgorithms +ssh-rsa", "SSHD008"),
    ("PubkeyAcceptedKeyTypes ssh-dss", "SSHD008"),
    ("CASignatureAlgorithms ssh-rsa", "SSHD008"),
    ("X11Forwarding yes", "SSHD009"),
    ("AllowAgentForwarding yes", "SSHD010"),
    ("AllowTcpForwarding remote", "SSHD011"),
    ("PermitTunnel ethernet", "SSHD012"),
    ("GatewayPorts clientspecified", "SSHD013"),
    ("MaxAuthTries 5", "SSHD014"),
    ("LoginGraceTime 1m30s", "SSHD015"),
    ("LoginGraceTime 0", "SSHD015"),
    ("ClientAliveInterval 0", "SSHD017"),
    ("ClientAliveInterval 20m", "SSHD017"),
    ("PermitUserEnvironment LANG,LC_*", "SSHD019"),
    ("StrictModes no", "SSHD020"),
])
def test_single_fault_fires_one_rule(write, line, rule_id):
    r = audit_sshd(write, line + "\n" + HARDENED)
    assert ids(r) == [rule_id]
    assert r.findings[0].source.line == 1


@pytest.mark.parametrize("line", [
    "KexAlgorithms -diffie-hellman-group1-sha1",
    "Ciphers -*-cbc",
    "MACs hmac-sha2-256-etm@openssh.com",
    "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256",
    "PermitRootLogin forced-commands-only",
    "MaxAuthTries 4",
    "LoginGraceTime 1m",
    "ClientAliveInterval 15m",
])
def test_safe_values_do_not_fire(write, line):
    assert audit_sshd(write, line + "\n" + HARDENED).findings == []


def test_pam_interplay(write):
    r = audit_sshd(write, "KbdInteractiveAuthentication yes\nUsePAM yes\n" + HARDENED)
    assert ids(r) == ["SSHD003", "SSHD016"]
    assert next(f for f in r.findings if f.rule_id == "SSHD003").severity.label == "medium"
    r = audit_sshd(write, "KbdInteractiveAuthentication yes\n" + HARDENED)
    assert next(f for f in r.findings if f.rule_id == "SSHD003").severity.label == "low"


def test_empty_passwords_critical_with_password_auth(write):
    r = audit_sshd(write, "PermitEmptyPasswords yes\nPasswordAuthentication yes\n" + HARDENED)
    assert next(f for f in r.findings if f.rule_id == "SSHD004").severity.label == "critical"


def test_disable_forwarding_suppresses_forwarding_rules(write):
    r = audit_sshd(write, "DisableForwarding yes\nX11Forwarding yes\nAllowAgentForwarding yes\nAllowTcpForwarding yes\n" + HARDENED)
    assert r.findings == []


def test_no_allow_list(write):
    text = "\n".join(line for line in HARDENED.splitlines() if not line.startswith("AllowGroups"))
    assert ids(audit_sshd(write, text + "\nDenyUsers guest\n")) == ["SSHD018"]
    assert audit_sshd(write, text + "\nAllowUsers alice\n").findings == []


def test_match_weakening_is_static_and_contextual(write):
    text = HARDENED + "Match Address 192.0.2.0/24,!192.0.2.9\n    PasswordAuthentication yes\n    PermitRootLogin yes\n"
    r = audit_sshd(write, text)
    weak = [f for f in r.findings if f.rule_id == "SSHD021"]
    assert len(weak) == 2 and ids(r) == ["SSHD021"]
    assert "weaker than no" in weak[0].message
    r = audit_sshd(write, text, ["user=a,addr=192.0.2.4", "user=a,addr=192.0.2.9"])
    assert ids(r) == ["SSHD001", "SSHD002", "SSHD021"]
    pw = next(f for f in r.findings if f.rule_id == "SSHD002")
    assert pw.context == "user=a,address=192.0.2.4"
    assert pw.source.line == len(SAFE_SSHD) + 2


def test_match_tightening_is_not_reported(write):
    text = "MaxAuthTries 3\n" + HARDENED + "Match User x\n    MaxAuthTries 2\n    PubkeyAcceptedAlgorithms ssh-ed25519\n"
    assert audit_sshd(write, text).findings == []


def test_match_enabling_weak_algorithm(write):
    r = audit_sshd(write, HARDENED + "Match User legacy\n    PubkeyAcceptedAlgorithms +ssh-rsa\n")
    assert ids(r) == ["SSHD021"]


def test_findings_merge_contexts(write):
    r = audit_sshd(write, "X11Forwarding yes\n" + HARDENED, ["user=a", "user=b"])
    [f] = r.findings
    assert f.context == "user=a; user=b"


SSH_BAD = """
ForwardAgent yes
Host bastion.example.com
    ForwardAgent yes
Host *.example.net !trusted.example.net
    StrictHostKeyChecking no
    ForwardAgent yes
Host lab-?.test
    UserKnownHostsFile /dev/null
    GlobalKnownHostsFile none
Match host *.example.org
    ForwardAgent yes
Match all
    MACs +hmac-md5
    StrictHostKeyChecking accept-new
"""


def test_client_rules(write):
    p = write("ssh_config", SSH_BAD)
    r = run_audit(AuditRequest(ssh=p))
    got = [(f.rule_id, f.source.line) for f in r.findings]
    assert sorted(got) == [("SSHC001", 5), ("SSHC002", 8), ("SSHC002", 9), ("SSHC003", 1), ("SSHC003", 6),
                           ("SSHC003", 11), ("SSHC004", 13)]
    assert ("SSHC003", 3) not in got  # a named host is fine


def test_risk_and_time_helpers():
    assert parse_time("1h30m") == 5400
    assert parse_time("90") == 90
    assert parse_time("abc") is None
    assert risk("permitrootlogin", "yes") > risk("permitrootlogin", "prohibit-password") > risk("permitrootlogin", "no")
    assert risk("clientaliveinterval", "0") > risk("clientaliveinterval", "3600")


def test_every_rule_has_text():
    for r in RULES.values():
        assert r.title and r.explanation and r.fix
        assert chr(0x2014) not in r.explanation + r.fix + r.title
        for ref in r.references:
            assert ref.startswith("https://")
