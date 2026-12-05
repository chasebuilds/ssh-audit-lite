import json
import random
import re
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from ssh_audit_lite.audit import AuditRequest, run_audit
from ssh_audit_lite.cli import _ak_arg, main
from ssh_audit_lite.evaluation import run_eval
from ssh_audit_lite.generate import generate, synth_ed25519
from ssh_audit_lite.matching import Context
from ssh_audit_lite.output import render, to_sarif
from ssh_audit_lite.rules import RULES
from ssh_audit_lite.sshkeys import to_line


@pytest.fixture
def case(write, tmp_path):
    write("site/sshd_config", """
        Include sshd_config.d/*.conf
        PermitRootLogin no
        PasswordAuthentication no
        Match Address 192.0.2.0/24
            PasswordAuthentication yes
    """)
    write("site/sshd_config.d/10-x.conf", "X11Forwarding yes\nCiphers +aes128-cbc\n")
    write("site/ssh_config", "Host *\n    StrictHostKeyChecking no\n")
    rng = random.Random(9)
    write("site/authorized_keys/alice", to_line(synth_ed25519(rng), "") + "\n")
    write("site/known_hosts", f"host.example.com {to_line(synth_ed25519(rng))}\n")
    return tmp_path / "site"


def result_for(folder):
    req = AuditRequest.from_dir(folder)
    req.contexts = [Context.parse("user=a,addr=192.0.2.5"), Context.parse("global")]
    return run_audit(req)


def _no_local_paths(text: str, tmp_path: Path):
    for form in {str(tmp_path), tmp_path.as_posix(), str(tmp_path).replace("\\", "\\\\")}:
        assert form not in text
    assert not re.search(r"(?<![A-Za-z])[A-Z]:[\\/]", text), "drive-letter path in output"
    assert "/home/" not in text and "/Users/" not in text


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "html"])
def test_outputs_never_leak_absolute_paths(case, tmp_path, fmt):
    _no_local_paths(render(result_for(case), fmt), tmp_path)


def test_json_shape(case):
    data = json.loads(render(result_for(case), "json"))
    assert data["offline"] is True
    assert data["inputs"] == ["sshd_config", "ssh_config", "authorized_keys/alice", "known_hosts"]
    eff = data["effective"]["sshd"][0]
    assert eff["settings"]["passwordauthentication"] == {
        "value": "yes", "origin": "match", "set_by": ["sshd_config:5"], "ignored": ["sshd_config:3"],
        "block": "Match Address 192.0.2.0/24"}
    assert eff["settings"]["x11forwarding"]["set_by"] == ["sshd_config.d/10-x.conf:1"]
    assert {f["rule_id"] for f in data["findings"]} >= {"SSHD002", "SSHD006", "SSHD009", "SSHD021", "SSHC001", "AK002", "KH001"}
    for f in data["findings"]:
        assert set(f) == {"rule_id", "severity", "message", "file", "line", "context", "evidence"}


def test_sarif_shape(case):
    sarif = to_sarif(result_for(case))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    [run] = sarif["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "ssh-audit-lite"
    ids = [r["id"] for r in driver["rules"]]
    assert ids == sorted(RULES)
    for r in driver["rules"]:
        assert r["shortDescription"]["text"] and r["fullDescription"]["text"]
        assert r["defaultConfiguration"]["level"] in ("error", "warning", "note")
    assert run["results"]
    for res in run["results"]:
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["message"]["text"]
        for loc in res.get("locations", []):
            art = loc["physicalLocation"]["artifactLocation"]
            assert art["uriBaseId"] == "SRCROOT"
            uri = art["uri"]
            assert not PurePosixPath(uri).is_absolute() and not PureWindowsPath(uri).is_absolute()
            assert "\\" not in uri
            if "region" in loc["physicalLocation"]:
                assert loc["physicalLocation"]["region"]["startLine"] >= 1
    uris = [a["location"]["uri"] for a in run["artifacts"]]
    assert "sshd_config.d/10-x.conf" in uris


def test_html_is_self_contained(case):
    html = render(result_for(case), "html")
    assert html.startswith("<!doctype html>")
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html, re.I)
    assert "@import" not in html and "url(http" not in html
    assert "fonts.googleapis" not in html
    assert 'prefers-color-scheme: dark' in html and ':root[data-theme="dark"]' in html
    assert "Effective config" in html
    assert "\u2014" not in html


def test_html_escapes_script_breakout(write, tmp_path):
    p = write("sshd_config", 'Banner "</script><script>alert(1)</script>"\nX11Forwarding yes\n')
    html = render(run_audit(AuditRequest(sshd=p)), "html")
    assert "</script><script>alert(1)" not in html


def test_cli_audit_dir_and_exit_codes(case, tmp_path, capsys):
    out = tmp_path / "out" / "r.sarif"
    assert main(["audit", "--dir", str(case), "--format", "sarif", "-o", str(out)]) == 1
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert main(["audit", "--dir", str(case), "--fail-on", "never"]) == 0
    assert "SSHC001" in capsys.readouterr().out
    assert main(["audit", "--sshd", str(case / "missing")]) == 2
    assert main(["audit"]) == 2


def test_cli_min_severity(case, capsys):
    main(["audit", "--dir", str(case), "--format", "json", "--min-severity", "high", "--fail-on", "never"])
    data = json.loads(capsys.readouterr().out)
    assert {f["severity"] for f in data["findings"]} <= {"high", "critical"}


def test_cli_effective(case, capsys):
    assert main(["effective", "--sshd", str(case / "sshd_config"), "--context", "user=a,addr=192.0.2.5"]) == 0
    out = capsys.readouterr().out
    assert re.search(r"passwordauthentication yes\s+# sshd_config:5; ignored sshd_config:3", out)
    assert "matched: Match Address 192.0.2.0/24 (sshd_config:4)" in out
    assert main(["effective", "--ssh", str(case / "ssh_config"), "--context", "host=a.example.com", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["effective"][0]["settings"]["stricthostkeychecking"]["value"] == "no"


def test_cli_rules(capsys):
    assert main(["rules", "--format", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == len(RULES)


@pytest.mark.parametrize("arg,user", [
    ("alice=keys/a", "alice"),
    ("home/bob/.ssh/authorized_keys", "bob"),
    ("carol/authorized_keys", "carol"),
    ("dave", "dave"),
    ("C:/keys/erin", "erin"),
])
def test_authorized_keys_arg(arg, user):
    assert _ak_arg(arg)[0] == user


def test_generate_is_deterministic(tmp_path):
    a = generate(tmp_path / "a", seed=7, cases=3, hardened=1)
    b = generate(tmp_path / "b", seed=7, cases=3, hardened=1)
    for x, y in zip(a, b, strict=True):
        for f in sorted(p.relative_to(x) for p in x.rglob("*") if p.is_file()):
            assert (x / f).read_bytes() == (y / f).read_bytes()
    text = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "a").rglob("*") if p.is_file())
    assert "PRIVATE KEY" not in text


def test_eval_small(tmp_path):
    res = run_eval([1, 2], cases=8, hardened=3, workdir=tmp_path)
    assert res.cases == 16 and res.hardened == 6
    assert sum(res.hardened_fp.values()) == 0
    assert all(s.fp == 0 and s.fn == 0 for s in res.per_rule.values()), res.misses


def test_cli_generate_then_audit(tmp_path, capsys):
    assert main(["generate", "--out", str(tmp_path / "cases"), "--seed", "4", "--cases", "2", "--hardened", "1"]) == 0
    hardened = tmp_path / "cases" / "hardened-002"
    assert (hardened / "labels.json").is_file()
    assert main(["audit", "--dir", str(hardened), "--format", "json", "--fail-on", "low", "--now", "2026-06-01"]) == 0
    assert json.loads(capsys.readouterr().out.split("\n", 1)[1])["findings"] == []
