Synthetic data only. The same author wrote the generator and the auditor, so these scores only show that the checks fire on the faults they were built for, not how they do on real configs.

Seeds 1, 2, 3: 180 seeded cases, 60 hardened cases.

| Rule | Name | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| AK001 | weak-key | 17 | 0 | 0 | 100.0% | 100.0% |
| AK002 | no-from-restriction | 12 | 0 | 0 | 100.0% | 100.0% |
| AK003 | duplicate-key | 23 | 0 | 0 | 100.0% | 100.0% |
| AK004 | comment-hygiene | 12 | 0 | 0 | 100.0% | 100.0% |
| AK005 | environment-option | 19 | 0 | 0 | 100.0% | 100.0% |
| AK006 | wide-permitopen | 21 | 0 | 0 | 100.0% | 100.0% |
| AK007 | expired-key | 15 | 0 | 0 | 100.0% | 100.0% |
| AK008 | malformed-key | 15 | 0 | 0 | 100.0% | 100.0% |
| AK009 | unknown-option | 14 | 0 | 0 | 100.0% | 100.0% |
| KH001 | unhashed-hosts | 16 | 0 | 0 | 100.0% | 100.0% |
| KH002 | duplicate-entry | 14 | 0 | 0 | 100.0% | 100.0% |
| KH003 | conflicting-keys | 14 | 0 | 0 | 100.0% | 100.0% |
| KH004 | broad-cert-authority | 15 | 0 | 0 | 100.0% | 100.0% |
| KH005 | revoked-key-trusted | 11 | 0 | 0 | 100.0% | 100.0% |
| KH006 | weak-host-key | 17 | 0 | 0 | 100.0% | 100.0% |
| KH007 | malformed-entry | 26 | 0 | 0 | 100.0% | 100.0% |
| SSHC001 | strict-host-key-checking-off | 13 | 0 | 0 | 100.0% | 100.0% |
| SSHC002 | known-hosts-discarded | 16 | 0 | 0 | 100.0% | 100.0% |
| SSHC003 | forward-agent-wildcard | 15 | 0 | 0 | 100.0% | 100.0% |
| SSHC004 | client-weak-algorithms | 13 | 0 | 0 | 100.0% | 100.0% |
| SSHD001 | root-login | 17 | 0 | 0 | 100.0% | 100.0% |
| SSHD002 | password-auth | 12 | 0 | 0 | 100.0% | 100.0% |
| SSHD003 | kbd-interactive | 36 | 0 | 0 | 100.0% | 100.0% |
| SSHD004 | empty-passwords | 17 | 0 | 0 | 100.0% | 100.0% |
| SSHD005 | weak-kex | 17 | 0 | 0 | 100.0% | 100.0% |
| SSHD006 | weak-ciphers | 19 | 0 | 0 | 100.0% | 100.0% |
| SSHD007 | weak-macs | 18 | 0 | 0 | 100.0% | 100.0% |
| SSHD008 | weak-signature-algorithms | 15 | 0 | 0 | 100.0% | 100.0% |
| SSHD009 | x11-forwarding | 11 | 0 | 0 | 100.0% | 100.0% |
| SSHD010 | agent-forwarding | 13 | 0 | 0 | 100.0% | 100.0% |
| SSHD011 | tcp-forwarding | 13 | 0 | 0 | 100.0% | 100.0% |
| SSHD012 | permit-tunnel | 6 | 0 | 0 | 100.0% | 100.0% |
| SSHD013 | gateway-ports | 15 | 0 | 0 | 100.0% | 100.0% |
| SSHD014 | max-auth-tries | 14 | 0 | 0 | 100.0% | 100.0% |
| SSHD015 | login-grace-time | 11 | 0 | 0 | 100.0% | 100.0% |
| SSHD016 | pam-password-bypass | 22 | 0 | 0 | 100.0% | 100.0% |
| SSHD017 | client-alive | 20 | 0 | 0 | 100.0% | 100.0% |
| SSHD018 | no-allow-list | 20 | 0 | 0 | 100.0% | 100.0% |
| SSHD019 | permit-user-environment | 12 | 0 | 0 | 100.0% | 100.0% |
| SSHD020 | strict-modes-off | 16 | 0 | 0 | 100.0% | 100.0% |
| SSHD021 | match-weakens-global | 13 | 0 | 0 | 100.0% | 100.0% |
| all | | 655 | 0 | 0 | 100.0% | 100.0% |

False positives on 60 hardened configs: 0 (none).
