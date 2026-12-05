from pathlib import Path

import pytest

from ssh_audit_lite.parser import MAX_INCLUDE_DEPTH, parse_config
from ssh_audit_lite.paths import is_absolute_any, strip_anchor


def kws(cfg):
    return [(d.keyword, d.value, str(d.source)) for d in cfg.directives]


def test_keywords_are_case_insensitive_and_aliases_fold(write):
    p = write("sshd_config", """
        PERMITROOTLOGIN no
        challengeResponseAuthentication no
        PubkeyAcceptedKeyTypes ssh-ed25519
    """)
    cfg = parse_config(p, "sshd")
    assert [d.keyword for d in cfg.directives] == [
        "permitrootlogin", "kbdinteractiveauthentication", "pubkeyacceptedalgorithms"]


def test_include_glob_sorted_relative_to_config_dir(write):
    main = write("etc/sshd_config", """
        Include conf.d/*.conf
        Port 22
    """)
    write("etc/conf.d/b.conf", "PermitRootLogin no\n")
    write("etc/conf.d/a.conf", "PermitRootLogin yes\n")
    write("etc/conf.d/Z.conf", "X11Forwarding yes\n")  # uppercase sorts before lowercase, on every OS
    write("etc/conf.d/.hidden.conf", "GatewayPorts yes\n")  # glob(3) skips dotfiles
    write("etc/conf.d/c.CONF", "MaxAuthTries 9\n")  # case-sensitive match on every OS
    cfg = parse_config(main, "sshd")
    assert cfg.files == ["sshd_config", "conf.d/Z.conf", "conf.d/a.conf", "conf.d/b.conf"]
    assert [d.keyword for d in cfg.directives] == ["x11forwarding", "permitrootlogin", "permitrootlogin", "port"]


def test_nested_include_resolves_against_top_level_dir(write):
    main = write("cfg/sshd_config", "Include sub/one.conf\n")
    write("cfg/sub/one.conf", "Include two.conf\n")  # relative to cfg/, not cfg/sub/
    write("cfg/two.conf", "Port 2222\n")
    write("cfg/sub/two.conf", "Port 9999\n")
    cfg = parse_config(main, "sshd")
    assert [d.value for d in cfg.directives] == ["2222"]


def test_include_cycle_is_reported(write):
    main = write("sshd_config", "Include a.conf\nPort 22\n")
    write("a.conf", "Include b.conf\nX11Forwarding no\n")
    write("b.conf", "Include a.conf\nInclude sshd_config\n")
    cfg = parse_config(main, "sshd")
    cycles = [i for i in cfg.issues if "cycle" in i.message]
    assert len(cycles) == 2
    assert all(i.level == "error" for i in cycles)
    assert [d.keyword for d in cfg.directives] == ["x11forwarding", "port"]


def test_include_self_glob_is_a_cycle_not_a_loop(write):
    main = write("sshd_config", "Include *\nPort 22\n")
    cfg = parse_config(main, "sshd")
    assert any("cycle" in i.message for i in cfg.issues)
    assert [d.value for d in cfg.directives] == ["22"]


def test_include_depth_limit(write):
    n = MAX_INCLUDE_DEPTH + 3
    main = write("sshd_config", "Include d1.conf\n")
    for i in range(1, n):
        write(f"d{i}.conf", f"Include d{i + 1}.conf\nMaxSessions {i}\n")
    write(f"d{n}.conf", "MaxSessions last\n")
    cfg = parse_config(main, "sshd")
    assert any("depth" in i.message for i in cfg.issues)
    assert len(cfg.files) == MAX_INCLUDE_DEPTH + 1


def test_missing_include_is_info(write):
    cfg = parse_config(write("sshd_config", "Include nothing/*.conf\n"), "sshd")
    assert [i.level for i in cfg.issues] == ["info"]


@pytest.mark.parametrize("text,absolute", [
    ("/etc/ssh/sshd_config.d/*.conf", True),
    ("C:\\ProgramData\\ssh\\x.conf", True),
    ("C:/ProgramData/ssh/x.conf", True),
    ("\\\\server\\share\\x.conf", True),
    ("~/.ssh/config.d/*", True),
    ("conf.d/*.conf", False),
    ("conf.d\\x.conf", False),
])
def test_is_absolute_any(text, absolute):
    assert is_absolute_any(text) is absolute


def test_strip_anchor():
    assert strip_anchor("/etc/ssh/x.conf") == ["etc", "ssh", "x.conf"]
    assert strip_anchor("C:\\ProgramData\\ssh\\x.conf") == ["ProgramData", "ssh", "x.conf"]


def test_absolute_include_not_followed_without_sysroot(write):
    main = write("sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
    cfg = parse_config(main, "sshd")
    assert any("not followed" in i.message for i in cfg.issues)
    assert [d.keyword for d in cfg.directives] == ["port"]


@pytest.mark.parametrize("include", ["/etc/ssh/sshd_config.d/*.conf", "C:\\etc\\ssh\\sshd_config.d\\*.conf"])
def test_absolute_include_with_sysroot(write, tmp_path, include):
    main = write("cfg/sshd_config", f"Include {include}\n")
    write("root/etc/ssh/sshd_config.d/10-x.conf", "PermitRootLogin no\n")
    cfg = parse_config(main, "sshd", sysroot=tmp_path / "root")
    assert [d.value for d in cfg.directives] == ["no"]


def test_match_block_tracks_lines_and_disallowed_keywords(write):
    p = write("sshd_config", """
        PasswordAuthentication no
        Match User alice
            PasswordAuthentication yes
            Ciphers aes128-cbc
        Match all
            X11Forwarding no
    """)
    cfg = parse_config(p, "sshd")
    blocks = [d.block.header if d.block else None for d in cfg.directives]
    assert blocks == [None, "Match User alice", "Match User alice", "Match all"]
    assert [d.allowed for d in cfg.directives] == [True, True, False, True]
    assert any("not allowed inside a Match" in i.message for i in cfg.issues)


def test_include_inside_match_is_conditional(write):
    main = write("sshd_config", """
        Match User deploy
            Include deploy.conf
        Match all
            Include all.conf
    """)
    write("deploy.conf", "AllowTcpForwarding yes\nMatch Address 192.0.2.0/24\nX11Forwarding yes\n")
    write("all.conf", "MaxAuthTries 3\n")
    cfg = parse_config(main, "sshd")
    d = {x.keyword: x for x in cfg.directives}
    assert d["allowtcpforwarding"].block.header == "Match User deploy"
    nested = d["x11forwarding"].block
    assert nested.header == "Match Address 192.0.2.0/24"
    assert nested.parent.header == "Match User deploy"
    assert d["maxauthtries"].block.header == "Match all"


def test_unreadable_lines_become_issues(write):
    p = write("sshd_config", 'Banner "oops\nPort 22\nPasswordAuthentication\n')
    cfg = parse_config(p, "sshd")
    assert [d.keyword for d in cfg.directives] == ["port", "passwordauthentication"]
    assert any("unterminated" in i.message for i in cfg.issues)
    assert any("no value" in i.message for i in cfg.issues)


def test_display_paths_are_relative(write, tmp_path):
    main = write("a/b/sshd_config", "Include conf.d/*.conf\n")
    write("a/b/conf.d/x.conf", "Port 22\n")
    cfg = parse_config(main, "sshd")
    for f in cfg.files:
        assert not Path(f).is_absolute()
        assert str(tmp_path) not in f
