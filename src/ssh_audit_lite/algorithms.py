"""Weak algorithm names, spelled as OpenSSH spells them.

Current names were checked against `ssh -Q cipher|mac|kex|key|sig` output
of OpenSSH 9.5. Names marked historical were removed from OpenSSH in the 7.x
series and only show up in old configs.
"""

from __future__ import annotations

from .patterns import split_list, wildcard

WEAK_CIPHERS = {
    "3des-cbc": "CBC mode with a 64-bit block cipher",
    "aes128-cbc": "CBC mode",
    "aes192-cbc": "CBC mode",
    "aes256-cbc": "CBC mode",
    "blowfish-cbc": "CBC mode with a 64-bit block cipher (historical)",
    "cast128-cbc": "CBC mode with a 64-bit block cipher (historical)",
    "rijndael-cbc@lysator.liu.se": "CBC mode (historical alias of aes256-cbc)",
    "arcfour": "RC4, MUST NOT per RFC 8758 (historical)",
    "arcfour128": "RC4, MUST NOT per RFC 8758 (historical)",
    "arcfour256": "RC4, MUST NOT per RFC 8758 (historical)",
}

WEAK_MACS = {
    "hmac-md5": "MD5",
    "hmac-md5-96": "MD5, truncated",
    "hmac-md5-etm@openssh.com": "MD5",
    "hmac-md5-96-etm@openssh.com": "MD5, truncated",
    "hmac-sha1": "SHA-1",
    "hmac-sha1-96": "SHA-1, truncated",
    "hmac-sha1-etm@openssh.com": "SHA-1",
    "hmac-sha1-96-etm@openssh.com": "SHA-1, truncated",
    "umac-64@openssh.com": "64-bit tag",
    "umac-64-etm@openssh.com": "64-bit tag",
    "hmac-ripemd160": "RIPEMD-160 (historical)",
    "hmac-ripemd160@openssh.com": "RIPEMD-160 (historical)",
    "hmac-ripemd160-etm@openssh.com": "RIPEMD-160 (historical)",
}

WEAK_KEX = {
    "diffie-hellman-group1-sha1": "1024-bit group with SHA-1, SHOULD NOT per RFC 9142",
    "diffie-hellman-group14-sha1": "SHA-1, demoted to MAY by RFC 9142",
    "diffie-hellman-group-exchange-sha1": "SHA-1, SHOULD NOT per RFC 9142",
}

WEAK_HOSTKEY = {
    "ssh-rsa": "RSA with SHA-1 signatures, disabled by default since OpenSSH 8.8",
    "ssh-rsa-cert-v01@openssh.com": "RSA certificate with SHA-1 signatures",
    "ssh-dss": "DSA, 1024-bit and SHA-1",
    "ssh-dss-cert-v01@openssh.com": "DSA certificate",
}

# keyword -> table of weak names
ALGO_KEYWORDS = {
    "ciphers": WEAK_CIPHERS,
    "macs": WEAK_MACS,
    "kexalgorithms": WEAK_KEX,
    "hostkeyalgorithms": WEAK_HOSTKEY,
    "pubkeyacceptedalgorithms": WEAK_HOSTKEY,
    "hostbasedacceptedalgorithms": WEAK_HOSTKEY,
    "casignaturealgorithms": WEAK_HOSTKEY,
}


def enabled_weak(value_args: list[str], table: dict[str, str]) -> list[str]:
    """Weak algorithms this list turns on.

    A list starting with `-` only removes algorithms, so it enables nothing.
    `+` and `^` add the listed names to the default set. A plain list replaces
    the default set. Wildcards in the list are expanded against the table.
    """
    if not value_args:
        return []
    text = ",".join(value_args)
    if text.startswith("-"):
        return []
    if text[0] in "+^":
        text = text[1:]
    found: list[str] = []
    for entry in split_list(text):
        name = entry.lower()
        if "*" in name or "?" in name:
            found.extend(k for k in table if wildcard(k, name) and k not in found)
        elif name in table and name not in found:
            found.append(name)
    return found
