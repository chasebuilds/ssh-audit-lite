"""Synthetic config sets with seeded misconfigurations.

Every case folder holds sshd_config (plus sshd_config.d/ drop-ins),
ssh_config, authorized_keys/<user>, known_hosts and labels.json, which lists
the rule ids the seeded faults should trigger. Hardened cases have no faults.

All keys are synthetic public-key blobs built by sshkeys' encoder from seeded
random bytes. They are not real keys and have no private half.
Host names use example.com, example.net and .test; addresses use the
documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path

from .keywords import canonical
from .sshkeys import (
    encode_dss,
    encode_ecdsa,
    encode_ed25519,
    encode_rsa,
    encode_sk_ed25519,
    hash_host,
    to_line,
)

# ---------------------------------------------------------------- key helpers


def synth_rsa(rng: random.Random, bits: int) -> bytes:
    n = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
    return encode_rsa(n)


def synth_dss(rng: random.Random) -> bytes:
    p = rng.getrandbits(1024) | (1 << 1023) | 1
    q = rng.getrandbits(160) | (1 << 159) | 1
    return encode_dss(p, q, rng.getrandbits(1020) | 2, rng.getrandbits(1020) | 2)


def synth_ed25519(rng: random.Random) -> bytes:
    return encode_ed25519(rng.randbytes(32))


# (field prime p, curve constant b, coordinate bytes) for y^2 = x^3 - 3x + b. Checked against
# cryptography's point validation. Every p here is 3 mod 4, so sqrt is v^((p+1)/4).
_CURVES = {
    "nistp256": (2**256 - 2**224 + 2**192 + 2**96 - 1,
                 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B, 32),
    "nistp384": (2**384 - 2**128 - 2**96 + 2**32 - 1,
                 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF, 48),
    "nistp521": (2**521 - 1,
                 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00, 66),
}


def curve_point(rng: random.Random, curve: str) -> bytes:
    """A random point on the curve, uncompressed. Nobody knows its discrete log, so no private key exists."""
    p, b, size = _CURVES[curve]
    while True:
        x = rng.randrange(p)
        v = (x * x * x - 3 * x + b) % p
        y = pow(v, (p + 1) // 4, p)
        if y * y % p == v:
            return b"\x04" + x.to_bytes(size, "big") + y.to_bytes(size, "big")


def synth_ecdsa(rng: random.Random, curve: str = "nistp256") -> bytes:
    return encode_ecdsa(curve, curve_point(rng, curve))


def synth_good(rng: random.Random) -> bytes:
    pick = rng.randrange(4)
    if pick == 0:
        return synth_rsa(rng, rng.choice([3072, 4096]))
    if pick == 1:
        return synth_ecdsa(rng, rng.choice(["nistp256", "nistp384", "nistp521"]))
    if pick == 2:
        return encode_sk_ed25519(rng.randbytes(32))
    return synth_ed25519(rng)


# ---------------------------------------------------------------- case model

SAFE_SSHD = [
    ("PermitRootLogin", "no"),
    ("PasswordAuthentication", "no"),
    ("KbdInteractiveAuthentication", "no"),
    ("PermitEmptyPasswords", "no"),
    ("UsePAM", "no"),
    ("PubkeyAuthentication", "yes"),
    ("X11Forwarding", "no"),
    ("AllowAgentForwarding", "no"),
    ("AllowTcpForwarding", "no"),
    ("PermitTunnel", "no"),
    ("GatewayPorts", "no"),
    ("MaxAuthTries", "3"),
    ("LoginGraceTime", "30"),
    ("ClientAliveInterval", "300"),
    ("ClientAliveCountMax", "3"),
    ("PermitUserEnvironment", "no"),
    ("StrictModes", "yes"),
    ("AllowGroups", "ssh-users"),
    ("KexAlgorithms", "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512"),
    ("Ciphers", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr"),
    ("MACs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"),
    ("HostKeyAlgorithms", "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"),
    ("PubkeyAcceptedAlgorithms", "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,sk-ssh-ed25519@openssh.com"),
]


@dataclass
class Case:
    rng: random.Random
    sshd: dict[str, str] = field(default_factory=lambda: dict(SAFE_SSHD))
    sshd_dropin: list[tuple[str, str]] = field(default_factory=list)
    sshd_match: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)
    ssh_lines: list[str] = field(default_factory=list)
    ssh_global: list[str] = field(default_factory=list)
    keys: dict[str, list[str]] = field(default_factory=dict)
    known: list[str] = field(default_factory=list)
    expected: set[str] = field(default_factory=set)
    faults: list[str] = field(default_factory=list)
    host_salts: dict[str, str] = field(default_factory=dict)

    def set_sshd(self, keyword: str, value: str) -> None:
        """Put a value in place, either by editing the main file or with a drop-in that wins by coming first."""
        if self.rng.random() < 0.4:
            self.sshd_dropin.append((keyword, value))
        else:
            for k in [k for k in self.sshd if canonical(k, "sshd") == canonical(keyword, "sshd")]:
                del self.sshd[k]
            self.sshd[keyword] = value


def _key_line(rng: random.Random, blob: bytes, comment: str, options: str = "") -> str:
    return to_line(blob, comment, options)


def baseline(rng: random.Random) -> Case:
    c = Case(rng=rng)
    c.ssh_lines = [
        "# synthetic client config",
        "Host bastion.example.com",
        "    User ops",
        "    ForwardAgent yes",
        "Host *.example.net !legacy.example.net",
        "    IdentitiesOnly yes",
        "Host *",
        "    StrictHostKeyChecking ask",
        "    HashKnownHosts yes",
        "    ForwardAgent no",
        "    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
    ]
    c.sshd_match.append(("Group sftp-only", [("ForceCommand", "internal-sftp"), ("ChrootDirectory", "/srv/sftp/%u")]))
    for user, net in (("alice", "198.51.100.0/24"), ("bob", "203.0.113.0/24"), ("deploy", "192.0.2.10")):
        c.keys[user] = [
            _key_line(rng, synth_good(rng), f"{user}-{i}@workstation.test", f'from="{net}"')
            for i in range(rng.randint(1, 3))
        ]
    for host in ("git.example.com", "build.example.net", "db1.example.com"):
        salt = rng.randbytes(20)
        hashed = hash_host(host, salt)
        c.host_salts[host] = hashed
        c.known.append(f"{hashed} {_key_line(rng, synth_ed25519(rng), '').strip()}")
    c.known.append(f"@cert-authority *.example.com {_key_line(rng, synth_ed25519(rng), '').strip()}")
    c.known.append(f"@revoked * {_key_line(rng, synth_ed25519(rng), '').strip()}")
    return c


# ---------------------------------------------------------------- faults

def f_root(c):
    c.set_sshd("PermitRootLogin", "yes")
    c.expected.add("SSHD001")


def f_password(c):
    c.set_sshd("PasswordAuthentication", "yes")
    c.expected.add("SSHD002")


def f_kbd(c):
    c.set_sshd("KbdInteractiveAuthentication", c.rng.choice(["yes", "YES"]))
    c.expected.add("SSHD003")


def f_empty(c):
    c.set_sshd("PermitEmptyPasswords", "yes")
    c.expected.add("SSHD004")


def f_kex(c):
    c.set_sshd("KexAlgorithms", c.rng.choice([
        "+diffie-hellman-group1-sha1",
        "curve25519-sha256,diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1,curve25519-sha256",
    ]))
    c.expected.add("SSHD005")


def f_cipher(c):
    c.set_sshd("Ciphers", c.rng.choice([
        "aes128-ctr,aes128-cbc", "+3des-cbc", "chacha20-poly1305@openssh.com,arcfour256", "^aes256-cbc",
    ]))
    c.expected.add("SSHD006")


def f_mac(c):
    c.set_sshd("MACs", c.rng.choice([
        "hmac-sha2-256,hmac-sha1", "+hmac-md5", "umac-64@openssh.com,hmac-sha2-512", "hmac-sha1-96-etm@openssh.com",
    ]))
    c.expected.add("SSHD007")


def f_hostkey(c):
    kw, val = c.rng.choice([
        ("HostKeyAlgorithms", "+ssh-rsa"),
        ("PubkeyAcceptedAlgorithms", "ssh-ed25519,ssh-dss"),
        ("CASignatureAlgorithms", "ssh-rsa,rsa-sha2-512"),
        ("PubkeyAcceptedKeyTypes", "+ssh-rsa"),
    ])
    c.set_sshd(kw, val)
    c.expected.add("SSHD008")


def f_x11(c):
    c.set_sshd("X11Forwarding", "yes")
    c.expected.add("SSHD009")


def f_agent(c):
    c.set_sshd("AllowAgentForwarding", "yes")
    c.expected.add("SSHD010")


def f_tcp(c):
    c.set_sshd("AllowTcpForwarding", c.rng.choice(["yes", "all", "local"]))
    c.expected.add("SSHD011")


def f_tunnel(c):
    c.set_sshd("PermitTunnel", c.rng.choice(["yes", "point-to-point", "ethernet"]))
    c.expected.add("SSHD012")


def f_gateway(c):
    c.set_sshd("GatewayPorts", c.rng.choice(["yes", "clientspecified"]))
    c.expected.add("SSHD013")


def f_maxauth(c):
    c.set_sshd("MaxAuthTries", str(c.rng.choice([5, 6, 10])))
    c.expected.add("SSHD014")


def f_grace(c):
    c.set_sshd("LoginGraceTime", c.rng.choice(["2m", "0", "90", "1h"]))
    c.expected.add("SSHD015")


def f_pam(c):
    c.set_sshd("KbdInteractiveAuthentication", "yes")
    c.set_sshd("UsePAM", "yes")
    c.expected |= {"SSHD003", "SSHD016"}


def f_alive(c):
    c.set_sshd("ClientAliveInterval", c.rng.choice(["0", "3600", "1h"]))
    c.expected.add("SSHD017")


def f_noallow(c):
    c.sshd.pop("AllowGroups", None)
    c.expected.add("SSHD018")


def f_userenv(c):
    c.set_sshd("PermitUserEnvironment", c.rng.choice(["yes", "LANG,LC_*"]))
    c.expected.add("SSHD019")


def f_strict(c):
    c.set_sshd("StrictModes", "no")
    c.expected.add("SSHD020")


def f_match(c):
    crit = c.rng.choice(["Address 192.0.2.0/24,!192.0.2.9", "User deploy", "Group contractors", "LocalPort 2222"])
    kw, val = c.rng.choice([
        ("PasswordAuthentication", "yes"), ("X11Forwarding", "yes"), ("AllowTcpForwarding", "yes"),
        ("PermitRootLogin", "yes"), ("MaxAuthTries", "8"), ("PubkeyAcceptedAlgorithms", "+ssh-rsa"),
    ])
    c.sshd_match.append((crit, [(kw, val)]))
    c.expected.add("SSHD021")


def f_shkc(c):
    c.ssh_lines[1:1] = ["Host *.example.net", f"    StrictHostKeyChecking {c.rng.choice(['no', 'off'])}"]
    c.expected.add("SSHC001")


def f_knownnull(c):
    c.ssh_lines[1:1] = ["Host lab-*.test", f"    UserKnownHostsFile {c.rng.choice(['/dev/null', 'none'])}"]
    c.expected.add("SSHC002")


def f_fwdagent(c):
    if c.rng.random() < 0.5:
        c.ssh_global.append("ForwardAgent yes")
    else:
        c.ssh_lines[1:1] = ["Host * !bastion.example.com", "    ForwardAgent yes"]
    c.expected.add("SSHC003")


def f_clientweak(c):
    c.ssh_lines[1:1] = ["Host legacy.example.net", f"    {c.rng.choice(['Ciphers +aes128-cbc', 'MACs +hmac-md5', 'KexAlgorithms +diffie-hellman-group1-sha1', 'HostKeyAlgorithms +ssh-rsa'])}"]
    c.expected.add("SSHC004")


def _add_key(c, user, line):
    c.keys.setdefault(user, []).append(line)


def f_weakkey(c):
    blob = synth_rsa(c.rng, c.rng.choice([1024, 1536])) if c.rng.random() < 0.6 else synth_dss(c.rng)
    _add_key(c, "alice", _key_line(c.rng, blob, "old-laptop@workstation.test", 'from="198.51.100.0/24"'))
    c.expected.add("AK001")


def f_nofrom(c):
    _add_key(c, "bob", _key_line(c.rng, synth_ed25519(c.rng), "bob-phone@workstation.test", c.rng.choice(["", "no-pty"])))
    c.expected.add("AK002")


def f_dupusers(c):
    line = c.keys["alice"][0]
    _opts, rest = line.split(" ", 1)
    _add_key(c, "deploy", f'from="192.0.2.10" {rest}')
    c.expected.add("AK003")


def f_nocomment(c):
    _add_key(c, "deploy", _key_line(c.rng, synth_ed25519(c.rng), "", 'from="192.0.2.10",restrict'))
    c.expected.add("AK004")


def f_envopt(c):
    _add_key(c, "bob", _key_line(c.rng, synth_ed25519(c.rng), "bob-ci@workstation.test",
                                 'from="203.0.113.0/24",environment="LD_PRELOAD=/tmp/x.so"'))
    c.expected.add("AK005")


def f_wideopen(c):
    _add_key(c, "deploy", _key_line(c.rng, synth_ed25519(c.rng), "tunnel@workstation.test",
                                    'from="192.0.2.10",permitopen="*:*"' if c.rng.random() < .5 else 'from="192.0.2.10",permitlisten="*:8080"'))
    c.expected.add("AK006")


def f_expired(c):
    _add_key(c, "alice", _key_line(c.rng, synth_ed25519(c.rng), "contractor@workstation.test",
                                   f'from="198.51.100.0/24",expiry-time="20{c.rng.randint(10, 24):02d}0101"'))
    c.expected.add("AK007")


def f_malformed(c):
    blob = synth_ed25519(c.rng)
    good = _key_line(c.rng, blob, "broken@workstation.test", 'from="198.51.100.0/24"')
    if c.rng.random() < 0.5:
        bad = good.replace("ssh-ed25519 AAAA", "ssh-ed25519 AAAA!!", 1)
    else:
        bad = good.replace(" ssh-ed25519 ", " ssh-rsa ", 1)
    _add_key(c, "alice", bad)
    c.expected.add("AK008")


def f_unknownopt(c):
    _add_key(c, "bob", _key_line(c.rng, synth_ed25519(c.rng), "bob-tablet@workstation.test", 'from="203.0.113.0/24",no-ptty'))
    c.expected.add("AK009")


def f_plainhost(c):
    c.known.append(f"plain.example.com,192.0.2.44 {_key_line(c.rng, synth_ed25519(c.rng), '').strip()}")
    c.expected.add("KH001")


def f_dupentry(c):
    c.known.append(c.known[0])
    c.expected.add("KH002")


def f_conflict(c):
    host_field = c.known[1].split()[0]
    c.known.append(f"{host_field} {_key_line(c.rng, synth_ed25519(c.rng), '').strip()}")
    c.expected.add("KH003")


def f_broadca(c):
    c.known.append(f"@cert-authority * {_key_line(c.rng, synth_ed25519(c.rng), '').strip()}")
    c.expected.add("KH004")


def f_revtrusted(c):
    revoked = next(x for x in c.known if x.startswith("@revoked"))
    keypart = revoked.split(None, 2)[2]
    salt = c.rng.randbytes(20)
    c.known.append(f"{hash_host('ci.example.net', salt)} {keypart}")
    c.expected.add("KH005")


def f_weakhost(c):
    salt = c.rng.randbytes(20)
    c.known.append(f"{hash_host('old.example.net', salt)} {_key_line(c.rng, synth_rsa(c.rng, 1024), '').strip()}")
    c.expected.add("KH006")


def f_badline(c):
    c.known.append(c.rng.choice(["this line is not valid", "@weird host.example.com ssh-ed25519 AAAA", "onlyhost"]))
    c.expected.add("KH007")


# name -> (function, keywords/resources it touches; faults sharing one are not combined)
FAULTS = {
    "root": (f_root, {"permitrootlogin"}),
    "password": (f_password, {"passwordauthentication"}),
    "kbd": (f_kbd, {"kbd", "usepam"}),
    "empty": (f_empty, {"permitemptypasswords"}),
    "kex": (f_kex, {"kexalgorithms"}),
    "cipher": (f_cipher, {"ciphers"}),
    "mac": (f_mac, {"macs"}),
    "hostkey": (f_hostkey, {"hostkeyalgs"}),
    "x11": (f_x11, {"x11forwarding"}),
    "agent": (f_agent, {"allowagentforwarding"}),
    "tcp": (f_tcp, {"allowtcpforwarding"}),
    "tunnel": (f_tunnel, {"permittunnel"}),
    "gateway": (f_gateway, {"gatewayports"}),
    "maxauth": (f_maxauth, {"maxauthtries"}),
    "grace": (f_grace, {"logingracetime"}),
    "pam": (f_pam, {"kbd", "usepam", "passwordauthentication"}),  # SSHD016 needs PasswordAuthentication no
    "alive": (f_alive, {"clientaliveinterval"}),
    "noallow": (f_noallow, {"allowgroups"}),
    "userenv": (f_userenv, {"permituserenvironment"}),
    "strict": (f_strict, {"strictmodes"}),
    "match": (f_match, {"match", "passwordauthentication", "x11forwarding", "allowtcpforwarding", "permitrootlogin",
                         "maxauthtries", "hostkeyalgs"}),
    "shkc": (f_shkc, {"c-shkc"}),
    "knownnull": (f_knownnull, {"c-known"}),
    "fwdagent": (f_fwdagent, {"c-fwd"}),
    "clientweak": (f_clientweak, {"c-weak"}),
    "weakkey": (f_weakkey, {"k-weak"}),
    "nofrom": (f_nofrom, {"k-nofrom"}),
    "dupusers": (f_dupusers, {"k-dup"}),
    "nocomment": (f_nocomment, {"k-comment"}),
    "envopt": (f_envopt, {"k-env"}),
    "wideopen": (f_wideopen, {"k-open"}),
    "expired": (f_expired, {"k-exp"}),
    "malformed": (f_malformed, {"k-bad"}),
    "unknownopt": (f_unknownopt, {"k-opt"}),
    "plainhost": (f_plainhost, {"h-plain"}),
    "dupentry": (f_dupentry, {"h-dup"}),
    "conflict": (f_conflict, {"h-conflict"}),
    "broadca": (f_broadca, {"h-ca"}),
    "revtrusted": (f_revtrusted, {"h-rev"}),
    "weakhost": (f_weakhost, {"h-weak"}),
    "badline": (f_badline, {"h-bad"}),
}


# ---------------------------------------------------------------- writing

def _style_kw(rng: random.Random, kw: str) -> str:
    r = rng.random()
    if r < 0.15:
        return kw.lower()
    if r < 0.2:
        return kw.upper()
    return kw


def _style_line(rng: random.Random, kw: str, val: str, indent: str = "") -> str:
    kw = _style_kw(rng, kw)
    r = rng.random()
    if r < 0.15:
        line = f"{kw}={val}"
    elif r < 0.25:
        line = f'{kw} "{val}"'
    elif r < 0.3:
        line = f"{kw}\t{val}"
    else:
        line = f"{kw} {val}"
    if rng.random() < 0.1:
        line += "  # set by config management"
    return indent + line


def write_case(c: Case, folder: Path, meta: dict) -> None:
    rng = c.rng
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "sshd_config.d").mkdir(exist_ok=True)
    main = ["# synthetic sshd_config, generated by ssh-audit-lite", "Include sshd_config.d/*.conf", ""]
    items = list(c.sshd.items())
    rng.shuffle(items)
    for kw, val in items:
        if rng.random() < 0.08:
            main.append("# " + rng.choice(["hardening", "see policy doc", "managed block"]))
        main.append(_style_line(rng, kw, val))
    for crit, body in c.sshd_match:
        main.append("")
        main.append(f"Match {crit}")
        for kw, val in body:
            main.append(_style_line(rng, kw, val, "    "))
    (folder / "sshd_config").write_text("\n".join(main) + "\n", encoding="utf-8", newline="\n")
    if rng.random() < 0.5:
        (folder / "sshd_config.d" / "10-banner.conf").write_text("Banner none\n", encoding="utf-8", newline="\n")
    if c.sshd_dropin:
        lines = ["# drop-in: read before the main file's settings, so these values win"]
        lines += [_style_line(rng, kw, val) for kw, val in c.sshd_dropin]
        (folder / "sshd_config.d" / "50-local.conf").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (folder / "ssh_config").write_text("\n".join(c.ssh_lines[:1] + c.ssh_global + c.ssh_lines[1:]) + "\n", encoding="utf-8", newline="\n")
    ak = folder / "authorized_keys"
    ak.mkdir(exist_ok=True)
    for user, lines in sorted(c.keys.items()):
        (ak / user).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (folder / "known_hosts").write_text("\n".join(c.known) + "\n", encoding="utf-8", newline="\n")
    labels = {**meta, "faults": c.faults, "expected": sorted(c.expected)}
    (folder / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8", newline="\n")


def build_case(rng: random.Random, n_faults: int) -> Case:
    c = baseline(rng)
    names = list(FAULTS)
    rng.shuffle(names)
    used: set[str] = set()
    for name in names:
        if len(c.faults) >= n_faults:
            break
        fn, touches = FAULTS[name]
        if touches & used:
            continue
        used |= touches
        fn(c)
        c.faults.append(name)
    return c


def generate(out: Path, seed: int, cases: int = 40, hardened: int = 10, max_faults: int = 6) -> list[Path]:
    rng = random.Random(seed)
    out.mkdir(parents=True, exist_ok=True)
    made = []
    for i in range(cases + hardened):
        is_hard = i >= cases
        n = 0 if is_hard else rng.randint(1, max_faults)
        c = build_case(random.Random(rng.getrandbits(64)), n)
        folder = out / f"{'hardened' if is_hard else 'case'}-{i:03d}"
        write_case(c, folder, {"seed": seed, "case": i, "hardened": is_hard, "synthetic": True})
        made.append(folder)
    return made
