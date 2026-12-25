"""topicblast tests: wildcard blast radius, anonymous access, shadowed denies."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from topicblast import audit_text, passes, render_json, render_text, topic_regex  # noqa: E402


INVENTORY = ["factory/line1/temp", "factory/line2/temp", "factory/line1/config"]


def test_topic_regex_semantics():
    assert topic_regex("factory/+/temp").fullmatch("factory/line1/temp")
    assert not topic_regex("factory/+/temp").fullmatch("factory/line1/sub/temp")


def test_specific_acl_clean():
    report = audit_text("ALLOW device factory/line1/temp 1 pub\n", INVENTORY)
    assert not report.findings


def test_write_wildcard():
    report = audit_text("ALLOW device factory/# 1 pub\n", INVENTORY)
    assert "TB001" in {f.rule for f in report.findings}


def test_broad_subscribe_wildcard():
    report = audit_text("ALLOW device +/status 0\n", INVENTORY)
    assert "TB002" in {f.rule for f in report.findings}


def test_anonymous_client():
    report = audit_text("ALLOW anonymous factory/line1/temp 0\n", INVENTORY)
    assert "TB003" in {f.rule for f in report.findings}


def test_qos_downgrade():
    report = audit_text("ALLOW device factory/line1/temp 0 pub_qos=2\n", INVENTORY)
    assert "TB004" in {f.rule for f in report.findings}


def test_deny_shadowed_by_allow():
    text = "ALLOW guest factory/# 1\nDENY guest factory/line1/# 0\n"
    report = audit_text(text, INVENTORY)
    assert "TB005" in {f.rule for f in report.findings}


def test_blast_radius_measured(tmp_path):
    acl = tmp_path / "acl.conf"
    acl.write_text("ALLOW device factory/# 1\n", encoding="utf-8")
    inv = tmp_path / "topics.txt"
    inv.write_text("\n".join(INVENTORY), encoding="utf-8")
    from topicblast import audit_files
    report = audit_files(str(acl), str(inv))
    assert report.blast_radius == len(INVENTORY) and report.inventory_size == 3


def test_text_json_and_gate():
    report = audit_text("ALLOW device factory/# 1 pub\n", INVENTORY)
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("topicblast.__main__")
    assert cli.main(['--acl', str(tmp_path / "missing-input")]) == 2
