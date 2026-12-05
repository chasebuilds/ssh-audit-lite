import base64
import datetime as dt
import hashlib
import hmac
import random

import pytest

from ssh_audit_lite.checks import check_authorized_keys, check_known_hosts
from ssh_audit_lite.generate import synth_dss, synth_ecdsa, synth_ed25519, synth_rsa
from ssh_audit_lite.sshkeys import (
    WireError,
    decode_blob,
    encode_ecdsa,
    encode_ed25519,
    encode_rsa,
    encode_sk_ecdsa,
    encode_sk_ed25519,
    hash_host,
    parse_authorized_keys,
    parse_known_hosts,
    split_options,
    to_line,
)

NOW = dt.datetime(2026, 6, 1)


def u32(n):
    return n.to_bytes(4, "big")


def s(b):
    return u32(len(b)) + b


# ---- hand-built blobs: every byte written out, sizes worked out by hand

def test_rsa_1024_with_mpint_sign_byte():
    # n = 2^1023: one 0x80 byte then 127 zero bytes, so the mpint needs a leading 0x00 (129 bytes).
    n_bytes = b"\x00\x80" + b"\x00" * 127
    blob = s(b"ssh-rsa") + s(b"\x01\x00\x01") + u32(129) + n_bytes
    info = decode_blob(blob)
    assert (info.keytype, info.bits, info.family) == ("ssh-rsa", 1024, "RSA")
    assert encode_rsa(2**1023) == blob


def test_rsa_1023_bits_without_sign_byte():
    # n = 2^1023 - 1: 128 bytes, top byte 0x7f, no sign byte; 1023 bits.
    blob = s(b"ssh-rsa") + s(b"\x01\x00\x01") + s(b"\x7f" + b"\xff" * 127)
    assert decode_blob(blob).bits == 1023


def test_rsa_2048_and_4096():
    for bits in (2048, 3072, 4096):
        blob = s(b"ssh-rsa") + s(b"\x03") + s(b"\x00" + b"\xff" * (bits // 8))
        assert decode_blob(blob).bits == bits


def test_ed25519_hand_blob():
    pk = bytes(range(32))
    blob = s(b"ssh-ed25519") + s(pk)
    assert blob == encode_ed25519(pk)
    info = decode_blob(blob)
    assert (info.bits, info.family) == (256, "ED25519")
    assert info.fingerprint == "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


@pytest.mark.parametrize("curve,bits,plen", [("nistp256", 256, 65), ("nistp384", 384, 97), ("nistp521", 521, 133)])
def test_ecdsa_curves(curve, bits, plen):
    point = b"\x04" + b"\x11" * (plen - 1)
    blob = s(f"ecdsa-sha2-{curve}".encode()) + s(curve.encode()) + s(point)
    assert blob == encode_ecdsa(curve, point)
    info = decode_blob(blob)
    assert (info.bits, info.curve, info.family) == (bits, curve, "ECDSA")


def test_sk_keys():
    point = b"\x04" + b"\x22" * 64
    info = decode_blob(encode_sk_ecdsa(point, "ssh:"))
    assert (info.family, info.bits, info.application) == ("ECDSA-SK", 256, "ssh:")
    info = decode_blob(encode_sk_ed25519(b"\x33" * 32, "ssh:login"))
    assert (info.family, info.bits, info.application) == ("ED25519-SK", 256, "ssh:login")


def test_dss_size_from_p():
    rng = random.Random(5)
    assert decode_blob(synth_dss(rng)).bits == 1024


def test_certificate_skips_nonce():
    pk = b"\x44" * 32
    blob = s(b"ssh-ed25519-cert-v01@openssh.com") + s(b"N" * 32) + s(pk) + u32(0) * 3
    info = decode_blob(blob)
    assert info.certificate and info.bits == 256 and info.family == "ED25519"


@pytest.mark.parametrize("blob,msg", [
    (s(b"ssh-ed25519") + s(b"\x00" * 31), "32"),
    (s(b"ecdsa-sha2-nistp256") + s(b"nistp384") + s(b"\x04" + b"\x00" * 64), "does not match"),
    (s(b"ecdsa-sha2-nistp256") + s(b"nistp256") + s(b"\x02" + b"\x00" * 32), "uncompressed"),
    (s(b"ssh-rsa") + s(b"\x01\x00\x01"), "truncated"),
    (s(b"ssh-rsa") + u32(99) + b"\x01", "past end"),
    (s(b"ssh-ed25519") + s(b"\x00" * 32) + b"junk", "trailing"),
    (s(b"ssh-foo") + s(b"x"), "unknown"),
    (s(b"ssh-rsa") + s(b"\x01\x00\x01") + s(b"\x80\x01"), "negative"),
])
def test_wire_errors(blob, msg):
    with pytest.raises(WireError, match=msg):
        decode_blob(blob)


def test_against_cryptography():
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    keys = [rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 1024),
            ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP521R1()),
            ed25519.Ed25519PrivateKey.generate()]
    for k in keys:
        line = k.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        [ak] = parse_authorized_keys(line + " test@example.com", "u", "ak")
        assert ak.error is None
        want = 256 if isinstance(k, ed25519.Ed25519PrivateKey) else k.key_size
        assert ak.info.bits == want


# ---- authorized_keys

def test_option_parsing():
    opts, rest = split_options('command="echo a,b \\"q\\"",from="192.0.2.0/24,!192.0.2.9",no-pty,restrict ssh-ed25519 AAAA c')
    assert opts == [("command", 'echo a,b "q"'), ("from", "192.0.2.0/24,!192.0.2.9"), ("no-pty", None), ("restrict", None)]
    assert rest == "ssh-ed25519 AAAA c"


def test_authorized_keys_line_parsing():
    rng = random.Random(1)
    blob = synth_ed25519(rng)
    text = "\n".join([
        "# comment",
        "",
        to_line(blob, "laptop key", 'from="198.51.100.0/24",no-agent-forwarding'),
        to_line(synth_rsa(rng, 3072), "rsa@workstation.test"),
        'command="oops ssh-ed25519 AAAA',
    ])
    keys = parse_authorized_keys(text, "alice", "authorized_keys/alice")
    assert len(keys) == 3
    assert keys[0].comment == "laptop key" and keys[0].option("from") == "198.51.100.0/24"
    assert keys[1].info.bits == 3072 and keys[1].options == []
    assert "unterminated" in keys[2].error
    assert keys[0].source.line == 3


def _rules(findings):
    return sorted({f.rule_id for f in findings})


def test_key_checks():
    rng = random.Random(2)
    shared = synth_ed25519(rng)
    alice = "\n".join([
        to_line(shared, "shared@workstation.test", 'from="192.0.2.1"'),
        to_line(synth_rsa(rng, 1024), "old@workstation.test", 'from="192.0.2.1"'),
        to_line(synth_ed25519(rng), "", 'from="192.0.2.1",environment="A=b"'),
        to_line(synth_ed25519(rng), "x@workstation.test", 'from="192.0.2.1",permitopen="*:*"'),
        to_line(synth_ed25519(rng), "y@workstation.test", 'from="192.0.2.1",expiry-time="20200101"'),
        to_line(synth_ed25519(rng), "z@workstation.test", 'from="192.0.2.1",no-ptty'),
        to_line(synth_ecdsa(rng), "z@workstation.test", 'from="192.0.2.1"'),
        to_line(synth_ed25519(rng), "nofrom@workstation.test"),
        to_line(synth_ed25519(rng), "bad@workstation.test").replace("ssh-ed25519 ", "ssh-rsa ", 1),
    ])
    bob = to_line(shared, "shared@workstation.test", 'from="192.0.2.2"')
    keys = parse_authorized_keys(alice, "alice", "ak/alice") + parse_authorized_keys(bob, "bob", "ak/bob")
    f = check_authorized_keys(keys, NOW)
    assert _rules(f) == ["AK001", "AK002", "AK003", "AK004", "AK005", "AK006", "AK007", "AK008", "AK009"]
    dup = [x for x in f if x.rule_id == "AK003"]
    assert len(dup) == 1 and "alice, bob" in dup[0].message and dup[0].severity.label == "medium"
    assert sum(x.rule_id == "AK004" for x in f) == 2  # missing comment + reused comment


def test_clean_keys_have_no_findings():
    rng = random.Random(3)
    text = "\n".join(to_line(synth_ed25519(rng), f"k{i}@workstation.test", 'from="192.0.2.0/24",expiry-time="20991231"')
                     for i in range(3))
    assert check_authorized_keys(parse_authorized_keys(text, "u", "ak"), NOW) == []


# ---- known_hosts

def test_hash_host_matches_hmac_sha1():
    salt = bytes(range(20))
    want = base64.b64encode(hmac.new(salt, b"git.example.com", hashlib.sha1).digest()).decode()
    assert hash_host("git.example.com", salt) == f"|1|{base64.b64encode(salt).decode()}|{want}"


def test_known_hosts_checks():
    rng = random.Random(4)
    k1, k2, k3 = (to_line(synth_ed25519(rng)) for _ in range(3))
    revoked = to_line(synth_ed25519(rng))
    weak = to_line(synth_rsa(rng, 1024))
    hashed_git = hash_host("git.example.com", rng.randbytes(20))
    text = "\n".join([
        f"{hashed_git} {k1}",
        f"git.example.com {k2}",            # conflicts with the hashed entry for the same host
        f"db.example.com,192.0.2.7 {k3}",
        f"db.example.com {k3}",             # duplicate
        f"@cert-authority * {k1}",
        f"@cert-authority *.example.com {k2}",
        f"@revoked * {revoked}",
        f"old.example.net {revoked}",       # revoked key still trusted
        f"weak.example.net {weak}",
        "@bogus host ssh-ed25519 AAAA",
        "short line",
    ])
    entries = parse_known_hosts(text, "known_hosts")
    f = check_known_hosts(entries)
    assert _rules(f) == ["KH001", "KH002", "KH003", "KH004", "KH005", "KH006", "KH007"]
    conflict = [x for x in f if x.rule_id == "KH003"]
    assert len(conflict) == 1 and "git.example.com" in conflict[0].message
    assert entries[0].hashed and not entries[1].hashed
    assert entries[0].to_dict()["hosts"] == ["(hashed)"]


def test_known_hosts_clean():
    rng = random.Random(6)
    text = "\n".join(f"{hash_host(h, rng.randbytes(20))} {to_line(synth_ed25519(rng))}" for h in ("a.test", "b.test"))
    assert check_known_hosts(parse_known_hosts(text, "kh")) == []


@pytest.mark.parametrize("curve", ["nistp256", "nistp384", "nistp521"])
def test_synthetic_ecdsa_points_are_on_the_curve(curve):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ec

    from ssh_audit_lite.generate import curve_point

    named = {"nistp256": ec.SECP256R1(), "nistp384": ec.SECP384R1(), "nistp521": ec.SECP521R1()}[curve]
    rng = random.Random(11)
    for _ in range(3):
        ec.EllipticCurvePublicKey.from_encoded_point(named, curve_point(rng, curve))
