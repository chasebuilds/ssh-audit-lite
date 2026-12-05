import pytest

from ssh_audit_lite.lexer import LexError, lex_line, split_args
from ssh_audit_lite.patterns import (
    AddressError,
    match_address_list,
    match_group_list,
    match_pattern_list,
    wildcard,
)


@pytest.mark.parametrize("line,kw,args", [
    ("PermitRootLogin no", "PermitRootLogin", ["no"]),
    ("PermitRootLogin=no", "PermitRootLogin", ["no"]),
    ("PermitRootLogin = no", "PermitRootLogin", ["no"]),
    ("  PermitRootLogin\tno  ", "PermitRootLogin", ["no"]),
    ('Banner "/etc/issue net"', "Banner", ["/etc/issue net"]),
    ("Banner '/etc/a b'", "Banner", ["/etc/a b"]),
    ('ForceCommand echo "a \\" b"', "ForceCommand", ["echo", 'a " b']),
    ("AllowUsers alice bob # trailing comment", "AllowUsers", ["alice", "bob"]),
    ('AllowUsers "#notcomment" x', "AllowUsers", ["#notcomment", "x"]),
    ("Subsystem sftp internal-sftp", "Subsystem", ["sftp", "internal-sftp"]),
    ("﻿Port 22", "Port", ["22"]),
])
def test_lex_line(line, kw, args):
    got = lex_line(line)
    assert got.keyword == kw
    assert got.args == args


@pytest.mark.parametrize("line", ["", "   ", "# comment", "   # indented comment"])
def test_blank_and_comment(line):
    assert lex_line(line) is None


def test_unterminated_quote():
    with pytest.raises(LexError):
        lex_line('Banner "oops')


def test_hash_inside_token_is_not_comment():
    assert split_args("a#b c") == ["a#b", "c"]


def test_wildcard_has_no_character_classes():
    assert wildcard("a[1]", "a[1]")
    assert not wildcard("a1", "a[1]")
    assert wildcard("db7.example.com", "db?.example.com")
    assert wildcard("anything", "*")


def test_pattern_list_negation():
    assert match_pattern_list("alice", "alice,bob") == 1
    assert match_pattern_list("carol", "*,!carol") == -1
    assert match_pattern_list("carol", "!carol,*") == -1
    assert match_pattern_list("dave", "!carol") == 0  # a negation alone never matches
    assert match_pattern_list("Host.Example.COM", "*.example.com", fold_case=True) == 1
    assert match_pattern_list("Host.Example.COM", "*.example.com") == 0


@pytest.mark.parametrize("addr,pat,want", [
    ("192.0.2.5", "192.0.2.0/24", 1),
    ("192.0.2.9", "192.0.2.0/24,!192.0.2.9", -1),
    ("192.0.2.9", "!192.0.2.8/30,192.0.2.0/24", -1),
    ("192.0.2.12", "!192.0.2.8/30,192.0.2.0/24", 1),
    ("198.51.100.1", "192.0.2.0/24", 0),
    ("198.51.100.1", "!192.0.2.0/24", 0),
    ("198.51.100.77", "198.51.100.*", 1),
    ("2001:db8::5", "2001:db8::/32", 1),
    ("2001:db8::5", "192.0.2.0/24", 0),
    ("192.0.2.5", "2001:db8::/32", 0),
])
def test_address_list(addr, pat, want):
    assert match_address_list(addr, pat) == want


def test_address_list_rejects_host_bits_and_bad_addr():
    with pytest.raises(AddressError):
        match_address_list("10.0.0.1", "10.0.0.1/8")
    with pytest.raises(AddressError):
        match_address_list("not-an-ip", "10.0.0.0/8")


def test_group_list():
    assert match_group_list(["dev", "wheel"], "wheel") == 1
    assert match_group_list(["dev", "contractors"], "dev,!contractors") == -1
    assert match_group_list([], "wheel") == 0
