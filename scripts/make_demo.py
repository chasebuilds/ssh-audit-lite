"""Rebuild examples/demo: a small hand-written config set with synthetic keys.

Run from the repo root: python scripts/make_demo.py
All keys are synthetic public-key blobs from a fixed seed; none has a private half.
"""

from __future__ import annotations

import random
import textwrap
from pathlib import Path

from ssh_audit_lite.generate import synth_dss, synth_ecdsa, synth_ed25519, synth_rsa
from ssh_audit_lite.sshkeys import encode_sk_ed25519, hash_host, to_line

ROOT = Path(__file__).resolve().parent.parent / "examples" / "demo"


def put(rel: str, text: str) -> None:
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8", newline="\n")


def main() -> None:
    rng = random.Random(2026)
    put("sshd_config", """
        # Demo sshd_config (synthetic). Drop-ins are read first, so their values win.
        Include sshd_config.d/*.conf

        Port 22
        PermitRootLogin no
        PasswordAuthentication no
        KbdInteractiveAuthentication yes
        UsePAM yes
        X11Forwarding no
        AllowAgentForwarding no
        AllowTcpForwarding no
        MaxAuthTries 3
        LoginGraceTime 30
        ClientAliveInterval 300
        AllowGroups ssh-users admins
        KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
        Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
        MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
        HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
        Subsystem sftp internal-sftp

        # Build agents on the lab subnet, except the jump host
        Match Address 192.0.2.0/24,!192.0.2.9
            PasswordAuthentication yes
            AllowTcpForwarding yes

        Match Group admins User *,!intern-*
            PermitRootLogin prohibit-password
            MaxAuthTries 6

        Match User legacy-backup
            PubkeyAcceptedAlgorithms +ssh-rsa
            Ciphers aes128-cbc
    """)
    put("sshd_config.d/10-vendor.conf", """
        # vendor drop-in
        X11Forwarding yes
        MaxAuthTries 4
    """)
    put("sshd_config.d/20-local.conf", """
        PermitUserEnvironment no
        StrictModes yes
    """)
    put("ssh_config", """
        # Demo client config (synthetic)
        Host bastion.example.com
            User ops
            ForwardAgent yes

        Host *.lab.example.net !bastion.example.com
            StrictHostKeyChecking no
            UserKnownHostsFile /dev/null

        Host legacy.example.net
            HostKeyAlgorithms +ssh-rsa
            KexAlgorithms +diffie-hellman-group1-sha1

        Host *
            ForwardAgent yes
            HashKnownHosts yes
    """)
    shared = synth_ed25519(rng)
    put("authorized_keys/alice", "\n".join([
        to_line(synth_ed25519(rng), "alice-laptop@workstation.test", 'from="198.51.100.0/24"'),
        to_line(shared, "shared-ci@workstation.test", 'from="203.0.113.10"'),
        to_line(synth_rsa(rng, 1024), "old-rsa@workstation.test"),
        to_line(encode_sk_ed25519(rng.randbytes(32)), "alice-yubikey@workstation.test", 'from="198.51.100.0/24",verify-required'),
    ]) + "\n")
    put("authorized_keys/deploy", "\n".join([
        to_line(shared, "shared-ci@workstation.test", 'from="203.0.113.10",command="/usr/local/bin/deploy",restrict'),
        to_line(synth_ecdsa(rng, "nistp384"), "", 'restrict,permitopen="*:*",port-forwarding'),
        to_line(synth_dss(rng), "ancient@workstation.test", 'from="192.0.2.0/24",expiry-time="20240101"'),
        to_line(synth_rsa(rng, 4096), "release@workstation.test", 'from="192.0.2.5",environment="PATH=/opt/bin"'),
    ]) + "\n")
    k_git = to_line(synth_ed25519(rng))
    revoked = to_line(synth_ed25519(rng))
    put("known_hosts", "\n".join([
        f"{hash_host('git.example.com', rng.randbytes(20))} {k_git}",
        f"git.example.com {to_line(synth_ed25519(rng))}",
        f"db1.example.com,192.0.2.21 {to_line(synth_ecdsa(rng))}",
        f"db1.example.com,192.0.2.21 {to_line(synth_ecdsa(rng))}",
        f"@cert-authority * {to_line(synth_ed25519(rng))}",
        f"@revoked * {revoked}",
        f"old-ci.example.net {revoked}",
        f"printer.example.net {to_line(synth_rsa(rng, 1024))}",
    ]) + "\n")
    print(f"wrote {ROOT.name}/")


if __name__ == "__main__":
    main()
