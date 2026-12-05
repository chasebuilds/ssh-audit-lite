"""Rule catalog. Each rule has an id, a default severity, an explanation and a fix.

References are only given where the source was checked: the OpenBSD manual
pages, the OpenSSH 8.8 release notes, RFC 8758 and RFC 9142.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity

MAN_SSHD = "https://man.openbsd.org/sshd_config"
MAN_SSH = "https://man.openbsd.org/ssh_config"
REL_88 = "https://www.openssh.org/txt/release-8.8"
RFC8758 = "https://www.rfc-editor.org/rfc/rfc8758"
RFC9142 = "https://www.rfc-editor.org/rfc/rfc9142"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    target: str  # sshd, ssh, authorized_keys, known_hosts
    title: str
    explanation: str
    fix: str
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity.label,
            "target": self.target,
            "title": self.title,
            "explanation": self.explanation,
            "fix": self.fix,
            "references": list(self.references),
        }


H, M, L, I_ = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO

_RULES = [
    # ---- sshd_config
    Rule("SSHD001", "root-login", H, "sshd", "Root can log in over SSH",
         "PermitRootLogin yes lets anyone who has or guesses root's password or key log in as root directly. "
         "prohibit-password (the default) still allows root with a key and is reported at low severity.",
         "Set PermitRootLogin no and use a normal account plus sudo. Use forced-commands-only if root must run one command.",
         (MAN_SSHD,)),
    Rule("SSHD002", "password-auth", M, "sshd", "Password authentication is enabled",
         "Passwords can be guessed, reused or phished. The upstream default is yes.",
         "Set PasswordAuthentication no once every user has a key.", (MAN_SSHD,)),
    Rule("SSHD003", "kbd-interactive", L, "sshd", "Keyboard-interactive authentication is enabled",
         "Keyboard-interactive usually ends up asking for a password through PAM. Medium when UsePAM is yes.",
         "Set KbdInteractiveAuthentication no unless you use it for a second factor.", (MAN_SSHD,)),
    Rule("SSHD004", "empty-passwords", H, "sshd", "Accounts with empty passwords may log in",
         "PermitEmptyPasswords yes lets an account with an empty password log in. Critical when password login is on.",
         "Set PermitEmptyPasswords no.", (MAN_SSHD,)),
    Rule("SSHD005", "weak-kex", M, "sshd", "Weak key exchange algorithms enabled",
         "SHA-1 based Diffie-Hellman key exchange. RFC 9142 says SHOULD NOT for group1-sha1 and group-exchange-sha1 "
         "and demotes group14-sha1 to MAY.",
         "Remove the listed names from KexAlgorithms, or use a '-' list to drop them from the default.", (RFC9142, MAN_SSHD)),
    Rule("SSHD006", "weak-ciphers", M, "sshd", "Weak ciphers enabled",
         "CBC-mode ciphers and RC4 (arcfour). RFC 8758 says arcfour MUST NOT be used.",
         "Use only chacha20-poly1305@openssh.com, aes*-gcm@openssh.com and aes*-ctr.", (RFC8758, MAN_SSHD)),
    Rule("SSHD007", "weak-macs", M, "sshd", "Weak MAC algorithms enabled",
         "MD5 and SHA-1 based MACs, RIPEMD-160 and 64-bit UMAC tags.",
         "Prefer hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com and umac-128-etm@openssh.com.", (MAN_SSHD,)),
    Rule("SSHD008", "weak-signature-algorithms", M, "sshd", "SHA-1 RSA or DSA signatures accepted",
         "ssh-rsa means RSA with SHA-1 signatures, disabled by default since OpenSSH 8.8; ssh-dss is DSA. "
         "Checked in HostKeyAlgorithms, PubkeyAcceptedAlgorithms, HostbasedAcceptedAlgorithms and CASignatureAlgorithms.",
         "Drop ssh-rsa and ssh-dss; RSA keys keep working with rsa-sha2-256 and rsa-sha2-512.", (REL_88, MAN_SSHD)),
    Rule("SSHD009", "x11-forwarding", L, "sshd", "X11 forwarding is enabled",
         "A client that forwards X11 exposes its display to the server side.",
         "Set X11Forwarding no unless users need it.", (MAN_SSHD,)),
    Rule("SSHD010", "agent-forwarding", L, "sshd", "Agent forwarding is allowed",
         "A root user or attacker on the server can use a forwarded agent socket. The upstream default is yes.",
         "Set AllowAgentForwarding no, or DisableForwarding yes.", (MAN_SSHD,)),
    Rule("SSHD011", "tcp-forwarding", L, "sshd", "TCP forwarding is allowed",
         "Users can tunnel traffic through the server. The upstream default is yes.",
         "Set AllowTcpForwarding no unless needed, or allow it only in a Match block for the users who need it.", (MAN_SSHD,)),
    Rule("SSHD012", "permit-tunnel", M, "sshd", "tun device forwarding is allowed",
         "PermitTunnel lets clients create layer 2 or 3 tunnels into the server's network.",
         "Set PermitTunnel no.", (MAN_SSHD,)),
    Rule("SSHD013", "gateway-ports", M, "sshd", "Remote forwards can bind to all interfaces",
         "GatewayPorts yes or clientspecified lets remote port forwards listen on non-loopback addresses.",
         "Set GatewayPorts no.", (MAN_SSHD,)),
    Rule("SSHD014", "max-auth-tries", L, "sshd", "MaxAuthTries is high",
         "More attempts per connection make online guessing cheaper. The upstream default is 6; this rule wants 4 or fewer.",
         "Set MaxAuthTries 3 or 4.", (MAN_SSHD,)),
    Rule("SSHD015", "login-grace-time", L, "sshd", "LoginGraceTime is long or unlimited",
         "Unauthenticated connections are held open for this long (0 means no limit). This rule wants 60 seconds or less.",
         "Set LoginGraceTime 30 or 60.", (MAN_SSHD,)),
    Rule("SSHD016", "pam-password-bypass", M, "sshd", "Passwords still accepted through PAM keyboard-interactive",
         "PasswordAuthentication no looks like passwords are off, but with UsePAM yes and keyboard-interactive on, "
         "PAM will still prompt for the password.",
         "Also set KbdInteractiveAuthentication no, or configure the PAM stack to not ask for passwords.", (MAN_SSHD,)),
    Rule("SSHD017", "client-alive", L, "sshd", "Idle sessions are not timed out",
         "ClientAliveInterval 0 (the default) or a very long interval leaves dead or idle sessions open.",
         "Set ClientAliveInterval 300 and ClientAliveCountMax 3 (or a policy value of 900 seconds or less).", (MAN_SSHD,)),
    Rule("SSHD018", "no-allow-list", L, "sshd", "No AllowUsers or AllowGroups",
         "Every local account with a usable credential can log in over SSH.",
         "Add AllowGroups (for example a dedicated ssh-users group) or AllowUsers.", (MAN_SSHD,)),
    Rule("SSHD019", "permit-user-environment", M, "sshd", "Users can set environment variables",
         "PermitUserEnvironment lets ~/.ssh/environment and environment= key options set variables such as LD_PRELOAD, "
         "which can bypass access restrictions.",
         "Set PermitUserEnvironment no.", (MAN_SSHD,)),
    Rule("SSHD020", "strict-modes-off", M, "sshd", "StrictModes is off",
         "sshd stops checking the ownership and permissions of users' files and home directory, so a world-writable "
         "authorized_keys file would be accepted.",
         "Set StrictModes yes.", (MAN_SSHD,)),
    Rule("SSHD021", "match-weakens-global", M, "sshd", "A Match block weakens a global setting",
         "A Match block sets a less safe value than the global section. Every connection that satisfies the block gets "
         "the weaker value, which is easy to miss when reading only the top of the file.",
         "Check that the exception is intended and that the Match criteria are narrow (for example an Address list).", (MAN_SSHD,)),
    # ---- ssh_config
    Rule("SSHC001", "strict-host-key-checking-off", H, "ssh", "Host keys are not verified",
         "StrictHostKeyChecking no (or off) adds unknown keys and continues past changed keys with restrictions, "
         "which removes protection against man-in-the-middle attacks.",
         "Use StrictHostKeyChecking ask (the default), yes, or accept-new.", (MAN_SSH,)),
    Rule("SSHC002", "known-hosts-discarded", H, "ssh", "Known host keys are thrown away",
         "UserKnownHostsFile /dev/null (or none) means no host key is ever remembered, so every connection trusts "
         "whatever key it is shown.",
         "Remove the line or point it at a real file.", (MAN_SSH,)),
    Rule("SSHC003", "forward-agent-wildcard", H, "ssh", "Agent forwarded to every host",
         "ForwardAgent on a wildcard Host (or globally) hands agent access to any server you connect to.",
         "Set ForwardAgent no globally and enable it only for named hosts, or use ProxyJump instead.", (MAN_SSH,)),
    Rule("SSHC004", "client-weak-algorithms", M, "ssh", "Client offers weak algorithms",
         "The client config enables CBC or RC4 ciphers, MD5 or SHA-1 MACs, SHA-1 key exchange, or ssh-rsa/ssh-dss "
         "signatures.",
         "Remove the weak names or use a '-' list.", (MAN_SSH, RFC8758, RFC9142, REL_88)),
    # ---- authorized_keys
    Rule("AK001", "weak-key", H, "authorized_keys", "Weak authorized key",
         "DSA keys, and RSA keys under 2048 bits, are below current minimums. Size comes from the decoded key, not the comment.",
         "Replace with an ed25519 key (or RSA of 3072 bits or more).", ()),
    Rule("AK002", "no-from-restriction", L, "authorized_keys", "Key usable from any address",
         "Without from=, a stolen key works from anywhere.",
         "Add from=\"203.0.113.0/24\"-style restrictions where the source is known.", ()),
    Rule("AK003", "duplicate-key", M, "authorized_keys", "Same key appears more than once",
         "The same public key in several accounts means the owner of one private key can log in as all of them. "
         "Within one file it is clutter and can hide which options apply.",
         "Give each person and account its own key; remove duplicates.", ()),
    Rule("AK004", "comment-hygiene", I_, "authorized_keys", "Key comment is missing or ambiguous",
         "Comments are how people find and revoke keys. Missing comments and one comment on several different keys make "
         "that hard.",
         "Give every key a unique comment naming the owner and device.", ()),
    Rule("AK005", "environment-option", L, "authorized_keys", "Key sets environment variables",
         "environment= only works when PermitUserEnvironment is on, and then it can set variables such as LD_PRELOAD.",
         "Remove environment= options and keep PermitUserEnvironment no.", ()),
    Rule("AK006", "wide-permitopen", M, "authorized_keys", "Key allows forwarding anywhere",
         "permitopen or permitlisten with a wildcard host and port allows forwarding to or from any address.",
         "List the exact host:port pairs needed.", ()),
    Rule("AK007", "expired-key", L, "authorized_keys", "Expired key still present",
         "The expiry-time has passed, so sshd refuses the key, but the line is clutter and may be re-enabled by mistake.",
         "Delete the line.", ()),
    Rule("AK008", "malformed-key", M, "authorized_keys", "Key line cannot be parsed",
         "The line has bad options, an unknown type, undecodable data, or a type that does not match the key data.",
         "Fix or remove the line.", ()),
    Rule("AK009", "unknown-option", L, "authorized_keys", "Unknown key option",
         "sshd rejects key lines with options it does not know, so the key may silently not work.",
         "Check the option spelling against sshd(8).", ()),
    # ---- known_hosts
    Rule("KH001", "unhashed-hosts", I_, "known_hosts", "Host names stored in clear text",
         "Plain host names show an attacker who reads the file where else this account connects.",
         "Run ssh-keygen -H on the file and set HashKnownHosts yes.", ()),
    Rule("KH002", "duplicate-entry", L, "known_hosts", "Duplicate known_hosts entry",
         "The same host and key appear on more than one line.",
         "Remove the extra lines.", ()),
    Rule("KH003", "conflicting-keys", M, "known_hosts", "Conflicting keys for one host",
         "One host has two different keys of the same type. One of them is stale or was planted.",
         "Verify the real key out of band and remove the other with ssh-keygen -R.", ()),
    Rule("KH004", "broad-cert-authority", M, "known_hosts", "Cert authority trusted for every host",
         "@cert-authority with a bare * pattern trusts the CA to vouch for any host at all.",
         "Limit the pattern to your own domain, for example *.example.com.", ()),
    Rule("KH005", "revoked-key-trusted", H, "known_hosts", "Revoked key is also trusted",
         "A key marked @revoked also appears on a normal line, which is a sign the revocation was not cleaned up.",
         "Remove the trusted line for that key.", ()),
    Rule("KH006", "weak-host-key", M, "known_hosts", "Weak host key",
         "A DSA host key or an RSA host key under 2048 bits.",
         "Have the server generate an ed25519 host key and update this entry.", ()),
    Rule("KH007", "malformed-entry", L, "known_hosts", "known_hosts line cannot be parsed",
         "ssh ignores lines it cannot parse.",
         "Fix or remove the line.", ()),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


def rule(rule_id: str) -> Rule:
    return RULES[rule_id]
