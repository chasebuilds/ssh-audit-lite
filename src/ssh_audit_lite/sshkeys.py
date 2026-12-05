"""SSH public-key wire format, authorized_keys and known_hosts parsing.

The decoder reads the RFC 4253 public-key blob (string type, then the
algorithm fields as `string`/`mpint`), so sizes come from the key itself and
not from the type name or the comment. The encoder builds blobs for synthetic
test data; it never makes private keys.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import re
import struct
from dataclasses import dataclass, field

from .model import Source

CERT_SUFFIX = "-cert-v01@openssh.com"
ECDSA_CURVES = {"nistp256": (256, 65), "nistp384": (384, 97), "nistp521": (521, 133)}
BASE_TYPES = {
    "ssh-rsa", "ssh-dss", "ssh-ed25519",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ssh-ed25519@openssh.com",
}


def _cert_name(t: str) -> str:
    if t.endswith("@openssh.com"):
        return t[: -len("@openssh.com")] + CERT_SUFFIX
    return t + CERT_SUFFIX


KEY_TYPES = BASE_TYPES | {_cert_name(t) for t in BASE_TYPES}


def base_type(keytype: str) -> str:
    if keytype.endswith(CERT_SUFFIX):
        stem = keytype[: -len(CERT_SUFFIX)]
        return stem + "@openssh.com" if stem.startswith("sk-") else stem
    return keytype


# ---------------------------------------------------------------- wire format

class WireError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def u32(self) -> int:
        if self.pos + 4 > len(self.data):
            raise WireError("truncated length field")
        (n,) = struct.unpack(">I", self.data[self.pos : self.pos + 4])
        self.pos += 4
        return n

    def string(self) -> bytes:
        n = self.u32()
        if self.pos + n > len(self.data):
            raise WireError("string runs past end of blob")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def mpint(self) -> int:
        raw = self.string()
        if raw and raw[0] & 0x80:
            raise WireError("negative mpint")
        return int.from_bytes(raw, "big")

    def done(self) -> bool:
        return self.pos == len(self.data)


def _string(b: bytes | str) -> bytes:
    if isinstance(b, str):
        b = b.encode()
    return struct.pack(">I", len(b)) + b


def _mpint(v: int) -> bytes:
    if v < 0:
        raise ValueError("negative mpint")
    if v == 0:
        return _string(b"")
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _string(raw)


def encode_rsa(n: int, e: int = 65537) -> bytes:
    return _string("ssh-rsa") + _mpint(e) + _mpint(n)


def encode_dss(p: int, q: int, g: int, y: int) -> bytes:
    return _string("ssh-dss") + _mpint(p) + _mpint(q) + _mpint(g) + _mpint(y)


def encode_ed25519(pk: bytes) -> bytes:
    return _string("ssh-ed25519") + _string(pk)


def encode_ecdsa(curve: str, point: bytes) -> bytes:
    return _string(f"ecdsa-sha2-{curve}") + _string(curve) + _string(point)


def encode_sk_ecdsa(point: bytes, application: str = "ssh:") -> bytes:
    return _string("sk-ecdsa-sha2-nistp256@openssh.com") + _string("nistp256") + _string(point) + _string(application)


def encode_sk_ed25519(pk: bytes, application: str = "ssh:") -> bytes:
    return _string("sk-ssh-ed25519@openssh.com") + _string(pk) + _string(application)


def to_line(blob: bytes, comment: str = "", options: str = "") -> str:
    r = _Reader(blob)
    keytype = r.string().decode()
    parts = [p for p in (options, keytype, base64.b64encode(blob).decode(), comment) if p]
    return " ".join(parts)


@dataclass
class KeyInfo:
    keytype: str
    bits: int
    curve: str | None = None
    fingerprint: str = ""
    application: str | None = None
    certificate: bool = False

    @property
    def family(self) -> str:
        t = base_type(self.keytype)
        if t == "ssh-rsa":
            return "RSA"
        if t == "ssh-dss":
            return "DSA"
        if "ed25519" in t:
            return "ED25519-SK" if t.startswith("sk-") else "ED25519"
        return "ECDSA-SK" if t.startswith("sk-") else "ECDSA"


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def decode_blob(blob: bytes) -> KeyInfo:
    r = _Reader(blob)
    keytype = r.string().decode("ascii", errors="replace")
    cert = keytype.endswith(CERT_SUFFIX)
    t = base_type(keytype)
    if cert:
        r.string()  # nonce
    info = KeyInfo(keytype=keytype, bits=0, fingerprint=fingerprint(blob), certificate=cert)
    if t == "ssh-rsa":
        _e = r.mpint()
        n = r.mpint()
        info.bits = n.bit_length()
    elif t == "ssh-dss":
        p = r.mpint()
        for _ in range(3):
            r.mpint()
        info.bits = p.bit_length()
    elif t in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        pk = r.string()
        if len(pk) != 32:
            raise WireError(f"ed25519 key is {len(pk)} bytes, expected 32")
        info.bits = 256
        if t.startswith("sk-"):
            info.application = r.string().decode("utf-8", errors="replace")
    elif t.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")):
        curve = r.string().decode("ascii", errors="replace")
        want = t.split("-")[-1].split("@")[0]
        if curve != want:
            raise WireError(f"curve {curve!r} does not match key type {t!r}")
        if curve not in ECDSA_CURVES:
            raise WireError(f"unknown curve {curve!r}")
        bits, plen = ECDSA_CURVES[curve]
        q = r.string()
        if len(q) != plen or q[0] != 4:
            raise WireError(f"{curve} point has wrong length or is not uncompressed")
        info.bits, info.curve = bits, curve
        if t.startswith("sk-"):
            info.application = r.string().decode("utf-8", errors="replace")
    else:
        raise WireError(f"unknown key type {keytype!r}")
    if not cert and not r.done():
        raise WireError("trailing bytes after key fields")
    return info


def decode_b64(text: str) -> tuple[bytes, KeyInfo]:
    try:
        blob = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise WireError("key is not valid base64") from None
    return blob, decode_blob(blob)


# ------------------------------------------------------------ authorized_keys

KNOWN_OPTIONS = {
    "agent-forwarding", "cert-authority", "command", "environment", "expiry-time", "from",
    "no-agent-forwarding", "no-port-forwarding", "no-pty", "no-user-rc", "no-x11-forwarding",
    "permitlisten", "permitopen", "port-forwarding", "principals", "pty", "no-touch-required",
    "verify-required", "restrict", "tunnel", "user-rc", "x11-forwarding",
}
VALUE_OPTIONS = {"command", "environment", "expiry-time", "from", "permitlisten", "permitopen", "principals", "tunnel"}


class OptionError(ValueError):
    pass


def split_options(text: str) -> tuple[list[tuple[str, str | None]], str]:
    """Split the leading option string from the rest of an authorized_keys line."""
    opts: list[tuple[str, str | None]] = []
    i, n = 0, len(text)
    while i < n:
        m = re.match(r"[A-Za-z0-9_-]+", text[i:])
        if not m:
            raise OptionError(f"bad option at column {i + 1}")
        name = m.group(0).lower()
        i += len(m.group(0))
        value = None
        if i < n and text[i] == "=":
            i += 1
            if i >= n or text[i] != '"':
                raise OptionError(f"option {name} value must be quoted")
            i += 1
            buf = []
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n and text[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                buf.append(text[i])
                i += 1
            if i >= n:
                raise OptionError(f"unterminated quote in option {name}")
            i += 1
            value = "".join(buf)
        opts.append((name, value))
        if i < n and text[i] == ",":
            i += 1
            continue
        break
    return opts, text[i:].lstrip()


@dataclass
class AuthorizedKey:
    user: str
    source: Source
    options: list[tuple[str, str | None]] = field(default_factory=list)
    keytype: str = ""
    key_b64: str = ""
    comment: str = ""
    info: KeyInfo | None = None
    blob: bytes = b""
    error: str | None = None

    def option(self, name: str) -> str | None:
        for k, v in self.options:
            if k == name:
                return v if v is not None else ""
        return None

    def has(self, name: str) -> bool:
        return any(k == name for k, _ in self.options)

    def to_dict(self) -> dict:
        return {
            "user": self.user,
            "file": self.source.file,
            "line": self.source.line,
            "type": self.keytype,
            "family": self.info.family if self.info else None,
            "bits": self.info.bits if self.info else None,
            "fingerprint": self.info.fingerprint if self.info else None,
            "options": [k if v is None else f'{k}="{v}"' for k, v in self.options],
            "comment": self.comment,
            "error": self.error,
        }


def parse_authorized_keys(text: str, user: str, file: str) -> list[AuthorizedKey]:
    keys: list[AuthorizedKey] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip().lstrip("﻿")
        if not line or line.startswith("#"):
            continue
        ak = AuthorizedKey(user=user, source=Source(file, lineno))
        rest = line
        first = line.split(None, 1)[0]
        if first not in KEY_TYPES:
            try:
                ak.options, rest = split_options(line)
            except OptionError as exc:
                ak.error = str(exc)
                keys.append(ak)
                continue
        parts = rest.split(None, 2)
        if len(parts) < 2:
            ak.error = "missing key type or key data"
            keys.append(ak)
            continue
        ak.keytype, ak.key_b64 = parts[0], parts[1]
        ak.comment = parts[2].strip() if len(parts) > 2 else ""
        _fill_key(ak)
        keys.append(ak)
    return keys


def _fill_key(ak) -> None:
    if ak.keytype not in KEY_TYPES:
        ak.error = f"unknown key type {ak.keytype!r}"
        return
    try:
        ak.blob, ak.info = decode_b64(ak.key_b64)
    except WireError as exc:
        ak.error = str(exc)
        return
    if ak.info.keytype != ak.keytype:
        ak.error = f"line says {ak.keytype} but the key data is {ak.info.keytype}"


def parse_expiry(text: str) -> dt.datetime | None:
    """expiry-time="YYYYMMDD[HHMM[SS]]" in local time; compared naively."""
    for fmt in ("%Y%m%d%H%M%S", "%Y%m%d%H%M", "%Y%m%d"):
        try:
            return dt.datetime.strptime(text.strip().rstrip("Zz"), fmt)
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------- known_hosts

@dataclass
class KnownHost:
    source: Source
    marker: str | None = None
    hosts: list[str] = field(default_factory=list)
    keytype: str = ""
    key_b64: str = ""
    comment: str = ""
    info: KeyInfo | None = None
    blob: bytes = b""
    error: str | None = None

    @property
    def hashed(self) -> bool:
        return any(h.startswith("|1|") for h in self.hosts)

    def to_dict(self) -> dict:
        return {
            "file": self.source.file,
            "line": self.source.line,
            "marker": self.marker,
            "hosts": ["(hashed)" if h.startswith("|1|") else h for h in self.hosts],
            "hashed": self.hashed,
            "type": self.keytype,
            "bits": self.info.bits if self.info else None,
            "fingerprint": self.info.fingerprint if self.info else None,
            "error": self.error,
        }


def parse_known_hosts(text: str, file: str) -> list[KnownHost]:
    out: list[KnownHost] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip().lstrip("﻿")
        if not line or line.startswith("#"):
            continue
        kh = KnownHost(source=Source(file, lineno))
        parts = line.split()
        if parts[0].startswith("@"):
            kh.marker = parts[0].lower()
            parts = parts[1:]
            if kh.marker not in ("@cert-authority", "@revoked"):
                kh.error = f"unknown marker {kh.marker}"
        if len(parts) < 3:
            kh.error = kh.error or "expected hosts, key type and key data"
            out.append(kh)
            continue
        kh.hosts = [h for h in parts[0].split(",") if h]
        kh.keytype, kh.key_b64 = parts[1], parts[2]
        kh.comment = " ".join(parts[3:])
        if kh.error is None:
            _fill_key(kh)
        out.append(kh)
    return out


def hash_host(host: str, salt: bytes) -> str:
    """HashKnownHosts format: |1|base64(salt)|base64(HMAC-SHA1(salt, host))."""
    import hmac

    mac = hmac.new(salt, host.encode(), hashlib.sha1).digest()
    return f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(mac).decode()}"
