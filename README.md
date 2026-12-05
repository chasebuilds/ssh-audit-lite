# ssh-audit-lite

Offline OpenSSH configuration auditor. It reads `sshd_config`, `ssh_config`, `authorized_keys` and `known_hosts` files that you give it, works out the effective settings for a given connection the way `sshd -T -C` would, and reports risky settings with the file and line that caused them.

It never connects to a host, never scans a network, and never reads files you did not name (absolute `Include` paths are skipped unless you map them with `--sysroot`). No runtime dependencies beyond the Python standard library.

![Overview](docs/overview.png)

## What it does

- **Own parser** for `sshd_config` and `ssh_config`: case-insensitive keywords, `Keyword value` and `Keyword=value`, double and single quotes, backslash escapes, trailing `#` comments, `Include` with globs (sorted, case-sensitive, identical on Windows and Linux), a depth limit of 16, and explicit cycle detection.
- **Blocks**: `Match` in sshd (`User`, `Group`, `Host`, `Address` with CIDR and `!` negation, `LocalAddress`, `LocalPort`, `RDomain`, `All`, `Invalid-User`), and `Host` patterns with `!` negation plus `Match` (`host`, `originalhost`, `user`, `localuser`, `all`, with `!`) in ssh. Keywords that sshd does not allow inside `Match` are reported as errors.
- **Effective config with provenance**: first value wins; a satisfied sshd `Match` block overrides the global section, and the first satisfied block wins per keyword. Accumulating keywords (`AllowUsers`, `Port`, `IdentityFile`, ...) collect every line. Each setting shows the `file:line` that set it and the lines that were ignored.
- **41 rules** over sshd, ssh client, `authorized_keys` and `known_hosts` (list below, or run `ssh-audit-lite rules`).
- **Key decoding**: key type and size come from the base64 wire format (RSA modulus bits, DSA `p` bits, ed25519, ECDSA curve and point length, `sk-` security keys, `-cert-v01` certificates), not from the type name or the comment. SHA256 fingerprints use the `ssh-keygen -l` format; for the demo keys, bits and fingerprints were checked against `ssh-keygen -l` from OpenSSH 9.5.
- **Outputs**: text, JSON, SARIF 2.1.0, and a self-contained HTML report (light and dark, no web fonts, no CDN, a strict CSP) with an effective-config view per connection context.
- **Synthetic data generator and eval**: `generate` writes config sets with seeded faults and labels; `eval` scores precision and recall per rule.

## Install

```
python -m pip install -e ".[dev]"
```

Python 3.11 or newer. The `dev` extra adds pytest, ruff and `cryptography` (used only by one test that cross-checks the key decoder against real generated public keys).

## Usage

```
# everything in one folder: sshd_config, ssh_config, known_hosts, authorized_keys/<user>
ssh-audit-lite audit --dir examples/demo

# individual files, with connection contexts for Match evaluation
ssh-audit-lite audit --sshd examples/demo/sshd_config \
    --context user=ci,groups=ssh-users,addr=192.0.2.44 \
    --context user=root,groups=admins,addr=203.0.113.5

ssh-audit-lite audit --dir examples/demo --format html -o out/report.html
ssh-audit-lite audit --dir examples/demo --format sarif -o out/ssh.sarif --fail-on never

# effective settings, like sshd -T -C, with the line that set each one
ssh-audit-lite effective --sshd examples/demo/sshd_config --context user=ci,addr=192.0.2.44
ssh-audit-lite effective --ssh examples/demo/ssh_config --context host=db1.lab.example.net

ssh-audit-lite rules
ssh-audit-lite generate --out out/cases --seed 1
ssh-audit-lite eval --seeds 1 2 3          # or: python scripts/eval.py
```

`--authorized-keys` takes `[USER=]PATH` and can repeat; without `USER=` the user is taken from the path (`home/alice/.ssh/authorized_keys` gives `alice`). `--known-hosts PATH` can repeat. `--now YYYY-MM-DD` pins the date used for `expiry-time` checks.

**Contexts.** `--context` takes comma-separated `key=value` pairs: `user`, `groups` (joined with `+`), `addr`, `host`, `port` (the local port for sshd), `laddr`, `rdomain`, `localuser`, `label`. Contexts with a user, address, port or groups are used for sshd; contexts with a `host` are used for the ssh client view. Without any, sshd is evaluated with no `Match` block applied (`global`), and ssh as a connection to an unlisted host. A `Match` criterion that needs a field the context does not have does not match, and the report says so.

**Exit codes.** 0: no finding at or above `--fail-on` (default `high`; `never` disables). 1: at least one such finding. 2: usage or input error.

Example (text output, trimmed):

```
[HIGH    ] SSHC001 strict-host-key-checking-off  ssh_config:7
           StrictHostKeyChecking no for 'Host *.lab.example.net !bastion.example.com'
[MEDIUM  ] SSHD016 pam-password-bypass  sshd_config:7
           PasswordAuthentication is no, but KbdInteractiveAuthentication and UsePAM are yes
[MEDIUM  ] SSHD021 match-weakens-global  sshd_config:29
           'Match Group admins User *,!intern-*' sets MaxAuthTries 6, weaker than 4 (global sshd_config.d/10-vendor.conf:3)
```

```
$ ssh-audit-lite effective --sshd examples/demo/sshd_config --context user=ci,addr=192.0.2.44
# effective sshd config for user=ci,address=192.0.2.44
# matched: Match Address 192.0.2.0/24,!192.0.2.9 (sshd_config:23)
...
allowtcpforwarding yes        # sshd_config:25; ignored sshd_config:11
...
maxauthtries 4                # sshd_config.d/10-vendor.conf:3; ignored sshd_config:12
passwordauthentication yes    # sshd_config:24; ignored sshd_config:6
...
```

## Screenshots

| Findings | Effective config (light) | Effective config (dark) | Keys |
|---|---|---|---|
| ![Findings](docs/findings.png) | ![Effective](docs/effective.png) | ![Effective, dark](docs/effective-dark.png) | ![Keys](docs/keys.png) |

Rendered from `examples/demo` with headless Edge. All demo data is synthetic.

## Rules

| Id | Checks | Default severity |
|---|---|---|
| SSHD001 | `PermitRootLogin yes` (high); `prohibit-password`, the upstream default, is reported as low | high |
| SSHD002 | `PasswordAuthentication yes` | medium |
| SSHD003 | `KbdInteractiveAuthentication yes` (medium with `UsePAM yes`) | low |
| SSHD004 | `PermitEmptyPasswords yes` (critical when password login is reachable) | high |
| SSHD005 | Kex: `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1` | medium |
| SSHD006 | Ciphers: `*-cbc`, `3des-cbc`, `arcfour*`, `rijndael-cbc@lysator.liu.se` | medium |
| SSHD007 | MACs: `hmac-md5*`, `hmac-sha1*`, `umac-64*`, `hmac-ripemd160*` | medium |
| SSHD008 | `ssh-rsa`, `ssh-dss` (and their certs) in HostKey/PubkeyAccepted/HostbasedAccepted/CASignature algorithms | medium |
| SSHD009-011 | X11, agent and TCP forwarding (suppressed by `DisableForwarding yes`) | low |
| SSHD012 / 013 | `PermitTunnel`, `GatewayPorts yes|clientspecified` | medium |
| SSHD014 / 015 / 017 | `MaxAuthTries` over 4, `LoginGraceTime` over 60s or 0, `ClientAliveInterval` 0 or over 900s | low |
| SSHD016 | `PasswordAuthentication no` but keyboard-interactive plus `UsePAM yes` still prompts for passwords | medium |
| SSHD018 | No `AllowUsers` or `AllowGroups` | low |
| SSHD019 / 020 | `PermitUserEnvironment` not `no`; `StrictModes no` | medium |
| SSHD021 | A `Match` block sets a weaker value than the global section (static, independent of context) | medium |
| SSHC001 | `StrictHostKeyChecking no`/`off` | high |
| SSHC002 | `UserKnownHostsFile` or `GlobalKnownHostsFile` set to `/dev/null` or `none` | high |
| SSHC003 | `ForwardAgent` on globally or on a wildcard `Host` | high |
| SSHC004 | Weak algorithms added on the client | medium |
| AK001-009 | Weak key (DSA, RSA under 2048), no `from=`, duplicate key across or within users, missing or reused comment, `environment=`, wildcard `permitopen`/`permitlisten`, expired `expiry-time`, malformed line or type mismatch, unknown option | varies |
| KH001-007 | Clear-text host names, duplicate entries, conflicting keys for one host (hashed names are resolved against plain names in the same file), `@cert-authority *`, a `@revoked` key that is also trusted, weak host key, malformed line | varies |

Algorithm names were checked against `ssh -Q cipher|mac|kex|key|sig` from OpenSSH 9.5; names marked historical in `algorithms.py` (arcfour, blowfish-cbc, cast128-cbc, hmac-ripemd160) are from older releases. Rule references are given only where the source was read: the [sshd_config(5)](https://man.openbsd.org/sshd_config) and [ssh_config(5)](https://man.openbsd.org/ssh_config) manual pages, the [OpenSSH 8.8 release notes](https://www.openssh.org/txt/release-8.8) (ssh-rsa disabled by default), [RFC 8758](https://www.rfc-editor.org/rfc/rfc8758) (RC4 MUST NOT) and [RFC 9142](https://www.rfc-editor.org/rfc/rfc9142) (SHA-1 key exchange). Thresholds such as `MaxAuthTries 4` and `ClientAliveInterval 900` are this tool's choice, not a cited standard.

## Evaluation

**The data is synthetic, and the same author wrote the generator and the auditor.** The scores below only show that each check fires on the faults it was built to find and stays quiet on the hardened baseline. They say nothing about how the tool does on real-world configs, which have patterns the generator never produces.

Each case starts from a hardened baseline and gets 1 to 6 faults from 41 fault types (some faults need more than one rule, such as the PAM interplay). Faults go either into the main file or into a drop-in under `sshd_config.d/` that wins because it is included first, and keyword case, `=` syntax, quoting and comments vary at random. Scoring is per (case, rule id). `ssh-audit-lite eval --seeds 1 2 3` gives:

Seeds 1, 2, 3: 180 seeded cases, 60 hardened cases. Every rule: precision 100.0%, recall 100.0% (655 true positives, 0 false positives, 0 misses). False positives on the 60 hardened configs: 0. Per-rule counts are in [docs/eval.md](docs/eval.md).

The first full run had one miss on SSHD016. It was a labeling bug in the generator, not in the auditor: a case combined the PAM fault with `PasswordAuthentication yes`, where there is no "bypass" because passwords are plainly on. The generator no longer combines those two faults.

## Limits

- Offline only: it audits the files, not the running server. A distribution's compiled-in defaults, `sshd` command-line options and `ssh -o` options are not seen. Defaults are the upstream ones from the manual pages (for example `UsePAM no`, `PasswordAuthentication yes`); many distributions ship different values.
- Not modeled: `Match exec`, `canonical`, `final`, `localnetwork`, `tagged`, `command`, `version`, `sessiontype` in ssh_config (such blocks are treated as not matching, with a note); `Match Version` in sshd; `CanonicalizeHostname`; token expansion such as `%u`; DNS lookups; the default algorithm lists (a `+`, `-` or `^` list is judged only by the names it lists).
- Relative `Include` paths resolve against the folder of the top-level file you pass, standing in for `/etc/ssh` or `~/.ssh`. Absolute paths need `--sysroot`. Both `/` and `\` separate path parts in `Include`.
- The accumulating-keyword list covers the common cases (`AllowUsers`, `DenyUsers`, `AllowGroups`, `DenyGroups`, `AcceptEnv`, `HostKey`, `HostCertificate`, `ListenAddress`, `Port`, `Subsystem`, `SetEnv` for sshd; `IdentityFile`, `CertificateFile`, `LocalForward`, `RemoteForward`, `DynamicForward`, `SendEnv` for ssh). Other OpenSSH special cases are treated as first-value-wins.
- ssh_config client rules are checked per line and scope, not per destination host, so a line that is always shadowed by an earlier one is still reported.
- Hashed `known_hosts` entries can only be compared with names that also appear in clear text in the same file.
- `expiry-time` is compared as a naive date-time; time zones are ignored.

## Development

```
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
python scripts/make_demo.py     # rebuild examples/demo (synthetic keys, fixed seed)
```

Tests write only to pytest's `tmp_path`. CI runs ruff, pytest and a small eval on Ubuntu and Windows with Python 3.11 and 3.14. Locally the suite was run on Windows (Python 3.14) and on Ubuntu under WSL (Python 3.11); the eval gave identical numbers on both.

No private keys exist anywhere in this repository. Every key in `examples/` and in generated cases is a synthetic public-key blob built from seeded random bytes, with no private half: ed25519 keys are random 32-byte strings, ECDSA keys are random points on the curve (found by solving the curve equation for a random x, so no discrete log is known), and RSA and DSA values are random numbers of the right size, not real moduli. The RSA, ECDSA and ed25519 demo keys parse with `ssh-keygen -l`; ssh-keygen rejects the synthetic DSA key (its random parameters are not a valid DSA group; the reason was not investigated), which does not affect an auditor that only reads sizes. Host names use `example.com`, `example.net` and `.test`; addresses use the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.

## Related projects

- [sudoers-lint](https://github.com/chasebuilds/sudoers-lint): offline sudoers auditor with SARIF output
- [sshkey-audit](https://github.com/chasebuilds/sshkey-audit): offline SSH key inventory and authorized_keys auditor

## License

MIT, see [LICENSE](LICENSE).
