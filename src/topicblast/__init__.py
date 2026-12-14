"""topicblast - MQTT topic ACL blast-radius verifier.

Zero dependency. Parses topic ACLs, computes how many concrete topics a wildcard
exposes, detects anonymous access, write wildcards, QoS downgrades and shadowed
denies. Every finding carries the ACL line and the raw rule.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
RULE_RE = re.compile(r"^(ALLOW|DENY)\s+(\S+)\s+(\S+)\s+(0|1|2)\b(?:\s+(.*))?$", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("TB001", "write wildcard", "critical", "a publish ACL uses a wildcard topic"),
    Rule("TB002", "broad subscribe wildcard", "high", "subscribe ACL uses + near the topic root"),
    Rule("TB003", "anonymous client allowed", "high", "anonymous identity is granted access"),
    Rule("TB004", "QoS downgrade", "medium", "subscriber QoS is lower than publisher QoS"),
    Rule("TB005", "deny shadowed by allow", "high", "earlier ALLOW matches everything the DENY covers"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    rules: int = 0
    blast_radius: int = 0
    inventory_size: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "rules": self.rules, "blast_radius": self.blast_radius,
                "inventory_size": self.inventory_size,
                "notes": self.notes, "errors": self.errors}


def topic_regex(pattern: str) -> re.Pattern:
    """Compile an MQTT topic filter into an anchored regex."""
    parts = []
    for seg in pattern.split("/"):
        if seg == "#":
            parts.append(".*")
        elif seg == "+":
            parts.append("[^/]+")
        else:
            parts.append(re.escape(seg))
    return re.compile("^" + "/".join(parts) + "$")


def _covers(broad: str, narrow: str) -> bool:
    try:
        return topic_regex(broad).fullmatch(narrow) is not None
    except re.error:
        return False


def audit_text(text: str, inventory: list[str] | None = None, source: str = "acl") -> Report:
    report = Report()
    inventory = inventory or []

    def add(rule_id: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, r.id, r.title, r.severity, r.why, evidence[:200]))

    parsed: list[tuple[int, str, str, str, str, int]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = RULE_RE.match(line)
        if not m:
            report.errors.append(f"line {lineno}: unparseable ACL")
            continue
        action, client, topic, qos, extra = m.groups()
        parsed.append((lineno, action.upper(), client, topic, extra or "", int(qos)))
    report.rules = len(parsed)

    for lineno, action, client, topic, extra, qos in parsed:
        if action != "ALLOW":
            continue
        if "#" in topic and re.search(r"\b(pub|publish|write)\b", extra, re.I):
            add("TB001", lineno, f"topic={topic} | {extra or 'publish'}")
        if "+" in topic and topic.count("/") <= 1:
            add("TB002", lineno, f"topic={topic}")
        if client.lower() in {"anonymous", "any", "*", "guest"}:
            add("TB003", lineno, f"client={client} topic={topic}")
        pub_qos = re.search(r"pub_qos=([0-2])", extra)
        if pub_qos and int(pub_qos.group(1)) > qos:
            add("TB004", lineno, f"topic={topic} sub_qos={qos} pub_qos={pub_qos.group(1)}")

    for idx, (lineno, action, client, topic, extra, qos) in enumerate(parsed):
        if action != "DENY":
            continue
        for eline, eaction, eclient, etopic, _, _ in parsed[:idx]:
            if eaction == "ALLOW" and _covers(etopic, topic) and eclient in {client, "*", "any"}:
                add("TB005", lineno, f"topic={topic} shadowed_by=line {eline}")
                break

    exposed = set()
    for lineno, action, client, topic, extra, qos in parsed:
        if action != "ALLOW" or ("#" not in topic and "+" not in topic):
            continue
        try:
            rx = topic_regex(topic)
        except re.error:
            continue
        for name in inventory:
            if rx.fullmatch(name):
                exposed.add(name)
    report.blast_radius = len(exposed)
    report.inventory_size = len(inventory)
    if not report.findings:
        report.notes.append("no ACL defect detected; absence of findings is not proof of topic isolation")
    report.notes.append("blast radius is measured only against the supplied topic inventory")
    return report


def audit_files(acl_path: str, inventory_path: str | None = None) -> Report:
    try:
        with open(acl_path, encoding="utf-8") as fh:
            text = fh.read()
        inventory = None
        if inventory_path:
            with open(inventory_path, encoding="utf-8") as fh:
                inventory = [ln.strip() for ln in fh if ln.strip()]
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, inventory, acl_path.split("/")[-1].split("\\")[-1])


def render_text(report: Report) -> str:
    lines = ["topicblast report",
             f"  rules       : {report.rules}",
             f"  blast radius: {report.blast_radius}/{report.inventory_size}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
