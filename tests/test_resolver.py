import pytest

from ssh_audit_lite.matching import Context
from ssh_audit_lite.parser import parse_config
from ssh_audit_lite.resolver import resolve

SSHD = """
    Include conf.d/*.conf
    PasswordAuthentication no
    PasswordAuthentication yes
    PermitRootLogin no
    AllowUsers alice
    AllowUsers bob carol
    X11Forwarding no

    Match Address 192.0.2.0/24,!192.0.2.9
        PasswordAuthentication yes
        X11Forwarding yes
    Match User deploy Address 198.51.100.0/24
        PermitRootLogin forced-commands-only
    Match Group admins,!contractors
        AllowTcpForwarding no
        PasswordAuthentication no
    Match LocalPort 2222
        MaxAuthTries 2
    Match User svc-*
        AllowUsers svc-backup
"""


@pytest.fixture
def cfg(write):
    write("conf.d/10-first.conf", "MaxAuthTries 4\nClientAliveInterval 300\n")
    return parse_config(write("sshd_config", SSHD), "sshd")


def eff(cfg, spec):
    return resolve(cfg, Context.parse(spec))


def test_first_value_wins_in_global(cfg):
    e = eff(cfg, "global")
    s = e.settings["passwordauthentication"]
    assert s.value == "no"
    assert str(s.sources[0]) == "sshd_config:2"
    assert [str(x) for x in s.ignored] == ["sshd_config:3"]


def test_include_before_global_line_wins(cfg):
    e = eff(cfg, "global")
    assert e.settings["maxauthtries"].provenance == "conf.d/10-first.conf:1"


def test_accumulating_keyword_collects_lines(cfg):
    s = eff(cfg, "global").settings["allowusers"]
    assert s.args == ["alice", "bob", "carol"]
    assert [str(x) for x in s.sources] == ["sshd_config:5", "sshd_config:6"]


def test_match_overrides_global_with_provenance(cfg):
    e = eff(cfg, "user=alice,addr=192.0.2.5")
    assert e.get("passwordauthentication") == "yes"
    assert e.settings["passwordauthentication"].origin == "match"
    assert str(e.settings["passwordauthentication"].sources[0]) == "sshd_config:10"
    assert e.get("x11forwarding") == "yes"
    assert [b.header for b in e.matched_blocks] == ["Match Address 192.0.2.0/24,!192.0.2.9"]


def test_cidr_negation_excludes_one_host(cfg):
    e = eff(cfg, "user=alice,addr=192.0.2.9")
    assert e.get("passwordauthentication") == "no"
    assert e.matched_blocks == []


def test_first_satisfied_match_block_wins(cfg):
    # Address block (line 10) and Group block (line 16) both set PasswordAuthentication; the first wins.
    e = eff(cfg, "user=alice,groups=admins,addr=192.0.2.5")
    assert e.get("passwordauthentication") == "yes"
    assert str(e.settings["passwordauthentication"].sources[0]) == "sshd_config:10"
    assert "sshd_config:16" in [str(x) for x in e.settings["passwordauthentication"].ignored]
    assert e.get("allowtcpforwarding") == "no"


def test_all_criteria_on_a_line_must_match(cfg):
    assert eff(cfg, "user=deploy,addr=198.51.100.7").get("permitrootlogin") == "forced-commands-only"
    assert eff(cfg, "user=deploy,addr=203.0.113.7").get("permitrootlogin") == "no"
    assert eff(cfg, "user=other,addr=198.51.100.7").get("permitrootlogin") == "no"


def test_group_negation(cfg):
    assert eff(cfg, "user=x,groups=admins").get("allowtcpforwarding") == "no"
    assert eff(cfg, "user=x,groups=admins+contractors").get("allowtcpforwarding") == "yes"  # default


def test_localport(cfg):
    assert eff(cfg, "port=2222").get("maxauthtries") == "2"
    assert eff(cfg, "port=22").get("maxauthtries") == "4"


def test_match_replaces_accumulated_list(cfg):
    s = eff(cfg, "user=svc-backup").settings["allowusers"]
    assert s.args == ["svc-backup"]
    assert s.origin == "match"


def test_missing_context_field_does_not_match_and_is_noted(cfg):
    e = eff(cfg, "user=alice")
    assert e.get("passwordauthentication") == "no"
    assert any("no address" in n for n in e.notes)


def test_defaults_are_labelled(cfg):
    s = eff(cfg, "global").settings["permitemptypasswords"]
    assert s.origin == "default"
    assert s.provenance == "default"


def test_match_all_and_invalid_cidr(write):
    cfg = parse_config(write("sshd_config", """
        X11Forwarding no
        Match Address 10.0.0.1/8
            X11Forwarding yes
        Match all
            X11Forwarding yes
            GatewayPorts yes
        Match all User x
            PermitTunnel yes
    """), "sshd")
    e = resolve(cfg, Context.parse("user=x,addr=10.1.2.3"))
    assert e.settings["x11forwarding"].provenance == "sshd_config:5"
    assert e.get("gatewayports") == "yes"
    assert e.get("permittunnel") == "no"  # 'all' must stand alone
    assert any("invalid CIDR" in n for n in e.notes)


def test_user_patterns_are_case_sensitive_host_is_not(write):
    cfg = parse_config(write("sshd_config", """
        Match User Alice
            X11Forwarding yes
        Match Host *.EXAMPLE.com
            GatewayPorts yes
    """), "sshd")
    e = resolve(cfg, Context.parse("user=alice,host=ws1.example.COM"))
    assert e.get("x11forwarding") == "no"
    assert e.get("gatewayports") == "yes"


def test_disallowed_keyword_in_match_is_ignored(write):
    cfg = parse_config(write("sshd_config", "Ciphers aes256-ctr\nMatch all\n  Ciphers aes128-cbc\n"), "sshd")
    assert resolve(cfg, Context()).get("ciphers") == "aes256-ctr"


SSH = """
    Host bastion.example.com
        User ops
        ForwardAgent yes
    Host *.example.com !secret.example.com
        IdentitiesOnly yes
        User dev
    Match host *.example.net user admin
        Port 2200
    Match !host *.example.org
        Compression yes
    Host *
        User nobody
        IdentityFile ~/.ssh/id_a
        IdentityFile ~/.ssh/id_b
        ForwardAgent no
"""


@pytest.fixture
def ssh_cfg(write):
    return parse_config(write("ssh_config", SSH), "ssh")


def test_ssh_first_obtained_value_wins(ssh_cfg):
    e = resolve(ssh_cfg, Context.parse("host=bastion.example.com"))
    assert e.get("user") == "ops"
    assert e.get("forwardagent") == "yes"
    assert e.settings["user"].origin == "host"
    assert [str(x) for x in e.settings["user"].ignored] == ["ssh_config:6", "ssh_config:12"]


def test_ssh_host_negation(ssh_cfg):
    assert resolve(ssh_cfg, Context.parse("host=web.example.com")).get("user") == "dev"
    assert resolve(ssh_cfg, Context.parse("host=secret.example.com")).get("user") == "nobody"
    assert resolve(ssh_cfg, Context.parse("host=WEB.Example.COM")).get("user") == "dev"


def test_ssh_match_criteria_and_negation(ssh_cfg):
    assert resolve(ssh_cfg, Context.parse("host=a.example.net,user=admin")).get("port") == "2200"
    assert resolve(ssh_cfg, Context.parse("host=a.example.net,user=bob")).get("port") is None
    assert resolve(ssh_cfg, Context.parse("host=a.example.net")).get("compression") == "yes"
    assert resolve(ssh_cfg, Context.parse("host=a.example.org")).get("compression") is None


def test_ssh_identityfile_accumulates(ssh_cfg):
    s = resolve(ssh_cfg, Context.parse("host=x.test")).settings["identityfile"]
    assert s.args == ["~/.ssh/id_a", "~/.ssh/id_b"]


def test_ssh_unsupported_match_is_noted(write):
    cfg = parse_config(write("ssh_config", "Match exec \"true\"\n  User x\n"), "ssh")
    e = resolve(cfg, Context.parse("host=a.test"))
    assert e.get("user") is None
    assert any("not evaluated offline" in n for n in e.notes)


def test_context_parse_errors():
    with pytest.raises(ValueError):
        Context.parse("user")
    with pytest.raises(ValueError):
        Context.parse("colour=blue")
    with pytest.raises(ValueError):
        Context.parse("port=abc")
    c = Context.parse("user=a,groups=x+y,addr=192.0.2.1,port=22,host=h.test")
    assert c.groups == ["x", "y"] and c.port == 22
    assert c.name == "user=a,address=192.0.2.1,host=h.test,port=22,groups=x+y"
