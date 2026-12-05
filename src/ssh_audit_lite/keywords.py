"""Keyword tables: aliases, accumulating keywords, defaults, Match permissions.

Defaults are the upstream values documented in sshd_config(5) and
ssh_config(5). Distributions often ship config files that change them (for
example a stock `UsePAM yes`), so a real `sshd -T` can differ; the resolver
labels every default it uses as "default".
"""

from __future__ import annotations

SERVER_ALIASES = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
    "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
    "hostbasedacceptedkeytypes": "hostbasedacceptedalgorithms",
}
CLIENT_ALIASES = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
    "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
    "hostbasedkeytypes": "hostbasedacceptedalgorithms",
    "hostbasedacceptedkeytypes": "hostbasedacceptedalgorithms",
}

# Keywords where every line adds to a list instead of first-value-wins.
# This is the set the resolver models; it is not every special case in OpenSSH.
SERVER_ACCUMULATE = frozenset({
    "acceptenv", "allowusers", "denyusers", "allowgroups", "denygroups",
    "hostkey", "hostcertificate", "listenaddress", "port", "subsystem", "setenv",
})
CLIENT_ACCUMULATE = frozenset({
    "identityfile", "certificatefile", "localforward", "remoteforward",
    "dynamicforward", "sendenv",
})

# Upstream defaults for the keywords the rules look at (sshd_config(5)).
# UsePAM is a portable-OpenSSH build option whose upstream default is "no".
SERVER_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitemptypasswords": "no",
    "pubkeyauthentication": "yes",
    "x11forwarding": "no",
    "allowagentforwarding": "yes",
    "allowtcpforwarding": "yes",
    "disableforwarding": "no",
    "permittunnel": "no",
    "gatewayports": "no",
    "maxauthtries": "6",
    "logingracetime": "120",
    "clientaliveinterval": "0",
    "clientalivecountmax": "3",
    "permituserenvironment": "no",
    "strictmodes": "yes",
    "usepam": "no",
}

CLIENT_DEFAULTS = {
    "stricthostkeychecking": "ask",
    "forwardagent": "no",
    "forwardx11": "no",
    "forwardx11trusted": "no",
    "userknownhostsfile": "~/.ssh/known_hosts ~/.ssh/known_hosts2",
}

# Keywords that sshd_config(5) allows inside a Match block.
SERVER_MATCH_ALLOWED = frozenset(k.lower() for k in """
AcceptEnv AllowAgentForwarding AllowGroups AllowStreamLocalForwarding AllowTcpForwarding AllowUsers
AuthenticationMethods AuthorizedKeysCommand AuthorizedKeysCommandUser AuthorizedKeysFile
AuthorizedPrincipalsCommand AuthorizedPrincipalsCommandUser AuthorizedPrincipalsFile Banner
CASignatureAlgorithms ChannelTimeout ChrootDirectory ClientAliveCountMax ClientAliveInterval DenyGroups
DenyUsers DisableForwarding ExposeAuthInfo ForceCommand GatewayPorts GSSAPIAuthentication
HostbasedAcceptedAlgorithms HostbasedAuthentication HostbasedUsesNameFromPacketOnly IgnoreRhosts Include
IPQoS KbdInteractiveAuthentication KerberosAuthentication LogLevel MaxAuthTries MaxSessions
PasswordAuthentication PermitEmptyPasswords PermitListen PermitOpen PermitRootLogin PermitTTY
PermitTunnel PermitUserRC PubkeyAcceptedAlgorithms PubkeyAuthentication PubkeyAuthOptions
RefuseConnection RekeyLimit RevokedKeys RDomain SetEnv StreamLocalBindMask StreamLocalBindUnlink
TrustedUserCAKeys UnusedConnectionTimeout X11DisplayOffset X11Forwarding X11UseLocalhost
""".split()) | {"challengeresponseauthentication", "pubkeyacceptedkeytypes", "hostbasedacceptedkeytypes"}


def canonical(keyword: str, kind: str) -> str:
    k = keyword.lower()
    aliases = SERVER_ALIASES if kind == "sshd" else CLIENT_ALIASES
    return aliases.get(k, k)


def accumulates(keyword: str, kind: str) -> bool:
    return keyword in (SERVER_ACCUMULATE if kind == "sshd" else CLIENT_ACCUMULATE)


def defaults(kind: str) -> dict[str, str]:
    return SERVER_DEFAULTS if kind == "sshd" else CLIENT_DEFAULTS
