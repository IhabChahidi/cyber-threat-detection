# detection/rules.py
"""
Threat detection rule engine.

Each rule is a dataclass that describes a detection condition and the MITRE
ATT&CK context associated with it.  Rules are evaluated against ECS-formatted
event dictionaries.  A matching rule produces a ``DetectionFinding`` that
enriches the original event with threat intelligence context.

Rule types implemented:
  - ``PatternRule``   – regex or substring match on one or more event fields
  - ``ThresholdRule`` – fires when a field value is seen N+ times in a window
  - ``CompositeRule`` – AND / OR combination of other rules

MITRE ATT&CK tagging follows ECS ``threat.*`` field conventions:
  https://www.elastic.co/guide/en/ecs/current/ecs-threat.html
"""

from __future__ import annotations

import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

import structlog

log = structlog.get_logger()


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class MitreAttack:
    """MITRE ATT&CK context attached to a detection finding."""
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    sub_technique_id: str = ""
    sub_technique_name: str = ""
    url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "tactic": {
                "id": self.tactic_id,
                "name": self.tactic_name,
                "reference": (
                    f"https://attack.mitre.org/tactics/{self.tactic_id}/"
                ),
            },
            "technique": {
                "id": self.technique_id,
                "name": self.technique_name,
                "reference": (
                    f"https://attack.mitre.org/techniques/{self.technique_id}/"
                ),
            },
        }
        if self.sub_technique_id:
            d["technique"]["subtechnique"] = {
                "id": self.sub_technique_id,
                "name": self.sub_technique_name,
            }
        return d


@dataclass
class DetectionFinding:
    """Result of a rule match against an event."""
    rule_id: str
    rule_name: str
    severity: str          # informational | low | medium | high | critical
    confidence: str        # low | medium | high
    description: str
    mitre: Optional[MitreAttack]
    matched_field: str
    matched_value: str
    event_snapshot: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "rule": {
                "id": self.rule_id,
                "name": self.rule_name,
                "description": self.description,
            },
            "finding": {
                "severity": self.severity,
                "confidence": self.confidence,
                "matched_field": self.matched_field,
                "matched_value": self.matched_value,
            },
        }
        if self.mitre:
            d["threat"] = {"framework": "MITRE ATT&CK", **self.mitre.to_dict()}
        return d


# ---------------------------------------------------------------------------
# Base rule
# ---------------------------------------------------------------------------

class BaseRule:
    """Abstract base for all detection rules."""

    rule_id: str = ""
    rule_name: str = ""
    severity: str = "medium"
    confidence: str = "medium"
    description: str = ""
    mitre: Optional[MitreAttack] = None

    def evaluate(
        self, event: Dict[str, Any]
    ) -> Optional[DetectionFinding]:  # pragma: no cover
        raise NotImplementedError


def _get_nested(d: Dict[str, Any], dotted_key: str) -> Any:
    """Retrieve a value from a nested dict using dot notation."""
    keys = dotted_key.split(".")
    cur: Any = d
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


# ---------------------------------------------------------------------------
# PatternRule
# ---------------------------------------------------------------------------

class PatternRule(BaseRule):
    """
    Fires when a regex pattern matches a field value.

    Args:
        field_path: Dot-separated path into the ECS event dict
            (e.g. ``"process.command_line"``).
        pattern: Regular expression string.
        flags: ``re`` module flags (default ``re.IGNORECASE``).
    """

    def __init__(
        self,
        rule_id: str,
        rule_name: str,
        field_path: str,
        pattern: str,
        severity: str = "medium",
        confidence: str = "medium",
        description: str = "",
        mitre: Optional[MitreAttack] = None,
        flags: int = re.IGNORECASE,
    ) -> None:
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.field_path = field_path
        self._pattern = re.compile(pattern, flags)
        self.severity = severity
        self.confidence = confidence
        self.description = description
        self.mitre = mitre

    def evaluate(self, event: Dict[str, Any]) -> Optional[DetectionFinding]:
        value = _get_nested(event, self.field_path)
        if value is None:
            return None
        str_value = str(value)
        if self._pattern.search(str_value):
            return DetectionFinding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.severity,
                confidence=self.confidence,
                description=self.description,
                mitre=self.mitre,
                matched_field=self.field_path,
                matched_value=str_value[:512],  # cap length
            )
        return None


# ---------------------------------------------------------------------------
# ThresholdRule
# ---------------------------------------------------------------------------

class ThresholdRule(BaseRule):
    """
    Fires when a field value appears N or more times within a time window.

    Useful for brute-force and spray detection.

    Args:
        field_path: Field to count occurrences of.
        threshold: Minimum count to trigger.
        window_seconds: Rolling time window in seconds.
    """

    def __init__(
        self,
        rule_id: str,
        rule_name: str,
        field_path: str,
        threshold: int,
        window_seconds: float = 60.0,
        severity: str = "high",
        confidence: str = "medium",
        description: str = "",
        mitre: Optional[MitreAttack] = None,
    ) -> None:
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.field_path = field_path
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.severity = severity
        self.confidence = confidence
        self.description = description
        self.mitre = mitre
        # {field_value: [timestamps]}
        self._buckets: Dict[str, List[float]] = defaultdict(list)

    def evaluate(self, event: Dict[str, Any]) -> Optional[DetectionFinding]:
        value = _get_nested(event, self.field_path)
        if value is None:
            return None
        key = str(value)
        now = time.time()
        cutoff = now - self.window_seconds
        # Prune old entries
        self._buckets[key] = [t for t in self._buckets[key] if t >= cutoff]
        self._buckets[key].append(now)
        count = len(self._buckets[key])
        if count >= self.threshold:
            return DetectionFinding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.severity,
                confidence=self.confidence,
                description=(
                    f"{self.description} "
                    f"(seen {count} times in {self.window_seconds}s)"
                ),
                mitre=self.mitre,
                matched_field=self.field_path,
                matched_value=key,
            )
        return None


# ---------------------------------------------------------------------------
# CompositeRule (AND / OR)
# ---------------------------------------------------------------------------

class CompositeRule(BaseRule):
    """Combine multiple rules with AND or OR logic."""

    def __init__(
        self,
        rule_id: str,
        rule_name: str,
        sub_rules: Sequence[BaseRule],
        operator: str = "AND",
        severity: str = "high",
        confidence: str = "high",
        description: str = "",
        mitre: Optional[MitreAttack] = None,
    ) -> None:
        assert operator in ("AND", "OR"), "operator must be AND or OR"
        self.rule_id = rule_id
        self.rule_name = rule_name
        self._sub_rules = list(sub_rules)
        self._operator = operator
        self.severity = severity
        self.confidence = confidence
        self.description = description
        self.mitre = mitre

    def evaluate(self, event: Dict[str, Any]) -> Optional[DetectionFinding]:
        findings = [r.evaluate(event) for r in self._sub_rules]
        if self._operator == "AND":
            triggered = all(f is not None for f in findings)
        else:
            triggered = any(f is not None for f in findings)
        if triggered:
            return DetectionFinding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=self.severity,
                confidence=self.confidence,
                description=self.description,
                mitre=self.mitre,
                matched_field="composite",
                matched_value=f"{self._operator} of sub-rules",
            )
        return None


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------

class RuleEngine:
    """
    Evaluates a list of rules against each event and enriches matching
    events with ``threat.*`` and ``detection.*`` ECS fields.
    """

    def __init__(self, rules: Optional[List[BaseRule]] = None) -> None:
        self._rules: List[BaseRule] = rules or []

    def add_rule(self, rule: BaseRule) -> None:
        self._rules.append(rule)

    def evaluate(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate all rules against ``event``.

        Matching findings are attached under ``event["detection"]["findings"]``
        and the MITRE ATT&CK context under ``event["threat"]``.  The event is
        returned (mutated in place) for pipeline chaining.
        """
        findings: List[Dict[str, Any]] = []
        threats: List[Dict[str, Any]] = []

        for rule in self._rules:
            try:
                finding = rule.evaluate(event)
                if finding:
                    findings.append(finding.to_dict())
                    if finding.mitre:
                        threats.append(finding.to_dict().get("threat", {}))
            except Exception as exc:
                log.warning(
                    "Rule evaluation error.",
                    rule_id=rule.rule_id,
                    error=str(exc),
                )

        if findings:
            event.setdefault("detection", {})["findings"] = findings
            event["detection"]["finding_count"] = len(findings)
            event["detection"]["highest_severity"] = _highest_severity(
                [f["finding"]["severity"] for f in findings]
            )
        if threats:
            event["threat"] = threats[0]  # primary threat context

        return event

    def evaluate_batch(
        self, events: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        return [self.evaluate(ev) for ev in events]


_SEVERITY_ORDER = [
    "informational", "low", "medium", "high", "critical"
]


def _highest_severity(severities: List[str]) -> str:
    idx = max(
        (_SEVERITY_ORDER.index(s) for s in severities if s in _SEVERITY_ORDER),
        default=0,
    )
    return _SEVERITY_ORDER[idx]


# ---------------------------------------------------------------------------
# Built-in rule library
# ---------------------------------------------------------------------------

def build_default_rules() -> List[BaseRule]:
    """
    Return the default set of detection rules shipped with the engine.
    Organisations can extend this list with custom rules.
    """
    return [
        # ── Process / execution ──────────────────────────────────────────
        PatternRule(
            rule_id="PROC-001",
            rule_name="Reverse Shell via Python",
            field_path="process.command_line",
            pattern=r"socket.*\.connect\s*\(",
            severity="critical",
            confidence="high",
            description=(
                "Python code connecting a socket — common reverse-shell pattern."
            ),
            mitre=MitreAttack(
                tactic_id="TA0002",
                tactic_name="Execution",
                technique_id="T1059",
                technique_name="Command and Scripting Interpreter",
                sub_technique_id="T1059.006",
                sub_technique_name="Python",
            ),
        ),
        PatternRule(
            rule_id="PROC-002",
            rule_name="PowerShell Encoded Command",
            field_path="process.command_line",
            pattern=r"powershell.*-[Ee]nco?d",
            severity="high",
            confidence="high",
            description=(
                "PowerShell launched with -EncodedCommand — often used to "
                "obfuscate malicious scripts."
            ),
            mitre=MitreAttack(
                tactic_id="TA0002",
                tactic_name="Execution",
                technique_id="T1059",
                technique_name="Command and Scripting Interpreter",
                sub_technique_id="T1059.001",
                sub_technique_name="PowerShell",
            ),
        ),
        PatternRule(
            rule_id="PROC-003",
            rule_name="Netcat Bind/Reverse Shell",
            field_path="process.command_line",
            pattern=r"\bnc\b.+(-e|-c)\s+.*(sh|cmd|bash|powershell)",
            severity="critical",
            confidence="high",
            description="Netcat with shell execution flag — bind/reverse shell.",
            mitre=MitreAttack(
                tactic_id="TA0011",
                tactic_name="Command and Control",
                technique_id="T1059",
                technique_name="Command and Scripting Interpreter",
                sub_technique_id="T1059.004",
                sub_technique_name="Unix Shell",
            ),
        ),
        PatternRule(
            rule_id="PROC-004",
            rule_name="Suspicious tmp Execution",
            field_path="process.command_line",
            pattern=r"/(tmp|var/tmp|dev/shm)/",
            severity="medium",
            confidence="medium",
            description="Binary or script executed from a world-writable temp directory.",
            mitre=MitreAttack(
                tactic_id="TA0005",
                tactic_name="Defense Evasion",
                technique_id="T1036",
                technique_name="Masquerading",
            ),
        ),
        PatternRule(
            rule_id="PROC-005",
            rule_name="Credential Dumping via /proc",
            field_path="process.command_line",
            pattern=r"/proc/\d+/mem",
            severity="critical",
            confidence="high",
            description="Access to process memory via /proc — credential dumping technique.",
            mitre=MitreAttack(
                tactic_id="TA0006",
                tactic_name="Credential Access",
                technique_id="T1003",
                technique_name="OS Credential Dumping",
                sub_technique_id="T1003.007",
                sub_technique_name="Proc Filesystem",
            ),
        ),
        PatternRule(
            rule_id="PROC-006",
            rule_name="Sudo Privilege Escalation",
            field_path="process.command_line",
            pattern=r"sudo\s+-n\s+",
            severity="high",
            confidence="medium",
            description="sudo -n used to escalate without password prompt.",
            mitre=MitreAttack(
                tactic_id="TA0004",
                tactic_name="Privilege Escalation",
                technique_id="T1548",
                technique_name="Abuse Elevation Control Mechanism",
                sub_technique_id="T1548.003",
                sub_technique_name="Sudo and Sudo Caching",
            ),
        ),

        # ── Authentication ────────────────────────────────────────────────
        ThresholdRule(
            rule_id="AUTH-001",
            rule_name="SSH Brute Force",
            field_path="source.ip",
            threshold=5,
            window_seconds=60.0,
            severity="high",
            confidence="high",
            description=(
                "Same source IP generated 5+ authentication events within "
                "60 seconds — possible brute force."
            ),
            mitre=MitreAttack(
                tactic_id="TA0006",
                tactic_name="Credential Access",
                technique_id="T1110",
                technique_name="Brute Force",
                sub_technique_id="T1110.001",
                sub_technique_name="Password Guessing",
            ),
        ),
        PatternRule(
            rule_id="AUTH-002",
            rule_name="Login Failure for Invalid User",
            field_path="message",
            pattern=r"invalid user",
            severity="low",
            confidence="high",
            description="Authentication attempt with an invalid/non-existent username.",
            mitre=MitreAttack(
                tactic_id="TA0006",
                tactic_name="Credential Access",
                technique_id="T1110",
                technique_name="Brute Force",
            ),
        ),

        # ── Network ───────────────────────────────────────────────────────
        PatternRule(
            rule_id="NET-001",
            rule_name="UFW Firewall Block",
            field_path="message",
            pattern=r"UFW BLOCK",
            severity="low",
            confidence="high",
            description="Packet blocked by UFW — potentially suspicious inbound traffic.",
            mitre=MitreAttack(
                tactic_id="TA0043",
                tactic_name="Reconnaissance",
                technique_id="T1046",
                technique_name="Network Service Discovery",
            ),
        ),

        # ── Windows-specific ─────────────────────────────────────────────
        PatternRule(
            rule_id="WIN-001",
            rule_name="New Service Installed (Windows)",
            field_path="event.action",
            pattern=r"service_installed",
            severity="high",
            confidence="medium",
            description=(
                "A new Windows service was installed — common persistence "
                "mechanism."
            ),
            mitre=MitreAttack(
                tactic_id="TA0003",
                tactic_name="Persistence",
                technique_id="T1543",
                technique_name="Create or Modify System Process",
                sub_technique_id="T1543.003",
                sub_technique_name="Windows Service",
            ),
        ),
        PatternRule(
            rule_id="WIN-002",
            rule_name="Scheduled Task Created (Windows)",
            field_path="event.action",
            pattern=r"scheduled_task_created",
            severity="medium",
            confidence="medium",
            description=(
                "A Windows scheduled task was created — used for persistence "
                "or lateral movement."
            ),
            mitre=MitreAttack(
                tactic_id="TA0003",
                tactic_name="Persistence",
                technique_id="T1053",
                technique_name="Scheduled Task/Job",
                sub_technique_id="T1053.005",
                sub_technique_name="Scheduled Task",
            ),
        ),
    ]
