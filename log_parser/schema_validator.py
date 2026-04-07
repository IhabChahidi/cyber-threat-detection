# log_parser/schema_validator.py
"""
ECS schema validation (Item 10).

Validates ECS-formatted event dictionaries against a minimal required-field
schema.  The schema enforces the most critical ECS fields so that downstream
consumers (SIEM, dashboards) receive well-formed events.

The validator intentionally does NOT require the full ECS specification — it
checks the fields this pipeline is responsible for populating.

https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Type

import structlog

log = structlog.get_logger()

# ---------------------------------------------------------------------------
# Field descriptors
# ---------------------------------------------------------------------------

@dataclass
class FieldSpec:
    path: str                    # dot-notation path (e.g. "event.category")
    required: bool = True
    expected_type: Optional[Type] = None
    allowed_values: Optional[List[Any]] = None


_ECS_SCHEMA: List[FieldSpec] = [
    FieldSpec("@timestamp", required=True, expected_type=str),
    FieldSpec("message", required=True, expected_type=str),
    FieldSpec("event", required=True, expected_type=dict),
    FieldSpec("event.kind", required=True, expected_type=str,
              allowed_values=["event", "alert", "metric", "state", "pipeline_error", "signal"]),
    FieldSpec("event.category", required=True, expected_type=str,
              allowed_values=["authentication", "network", "process", "iam",
                              "host", "file", "registry", "malware",
                              "vulnerability", "web", "email", "dns"]),
    FieldSpec("event.action", required=False, expected_type=str),
    FieldSpec("event.provider", required=False, expected_type=str),
]


# ---------------------------------------------------------------------------
# Validation result
# ---------------------------------------------------------------------------

@dataclass
class ValidationResult:
    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.valid


def _get_nested(d: Dict[str, Any], path: str) -> Any:
    keys = path.split(".")
    cur: Any = d
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def validate_event(event: Dict[str, Any]) -> ValidationResult:
    """
    Validate a single ECS event dictionary.

    Args:
        event: ECS-formatted event dict.

    Returns:
        ``ValidationResult`` with ``valid``, ``errors``, and ``warnings``.
    """
    errors: List[str] = []
    warnings: List[str] = []

    for spec in _ECS_SCHEMA:
        value = _get_nested(event, spec.path)

        if value is None:
            if spec.required:
                errors.append(f"Missing required field: {spec.path}")
            continue

        if spec.expected_type and not isinstance(value, spec.expected_type):
            errors.append(
                f"Field '{spec.path}' expected {spec.expected_type.__name__}, "
                f"got {type(value).__name__}"
            )

        if spec.allowed_values and value not in spec.allowed_values:
            warnings.append(
                f"Field '{spec.path}' has unexpected value '{value}'. "
                f"Allowed: {spec.allowed_values}"
            )

    return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)


def validate_batch(
    events: List[Dict[str, Any]],
    drop_invalid: bool = False,
) -> tuple[List[Dict[str, Any]], List[ValidationResult]]:
    """
    Validate a batch of events.

    Args:
        events: List of ECS events.
        drop_invalid: When True, invalid events are excluded from the
            returned list.

    Returns:
        ``(valid_events, results)`` tuple.
    """
    results: List[ValidationResult] = []
    valid_events: List[Dict[str, Any]] = []

    for ev in events:
        result = validate_event(ev)
        results.append(result)
        if result.valid or not drop_invalid:
            valid_events.append(ev)
        if not result.valid:
            log.warning(
                "ECS validation failed.",
                errors=result.errors,
                timestamp=ev.get("@timestamp"),
            )
        if result.warnings:
            log.debug("ECS validation warnings.", warnings=result.warnings)

    invalid_count = sum(1 for r in results if not r.valid)
    if invalid_count:
        log.warning(
            "Batch validation complete.",
            total=len(events),
            invalid=invalid_count,
            dropped=invalid_count if drop_invalid else 0,
        )

    return valid_events, results
