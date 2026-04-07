# log_parser/ecs_models.py
"""
Pydantic v2 models for ECS events (Items 31 & 32).

Provides strongly-typed, validated representations of the ECS fields
this pipeline produces.  Using these models:
  - Catches schema errors at the point of creation (not at write time)
  - Enables IDE auto-completion across the codebase
  - Serves as living documentation of the output schema

When Pydantic v2 is not installed the module exports plain dataclasses
as a fallback (no runtime validation, but type hints still work).
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional

try:
    from pydantic import BaseModel, Field, field_validator
    _PYDANTIC = True
except ImportError:
    from dataclasses import dataclass, field as dc_field
    _PYDANTIC = False


if _PYDANTIC:
    class EcsEvent(BaseModel):
        kind: str = Field("event", description="ECS event.kind")
        category: str = Field(..., description="ECS event.category")
        action: Optional[str] = Field(None)
        provider: Optional[str] = Field(None)
        original: Optional[str] = Field(None)
        duration: Optional[int] = Field(None, ge=0, description="Nanoseconds")

        @field_validator("category")
        @classmethod
        def validate_category(cls, v: str) -> str:
            allowed = {
                "authentication", "network", "process", "iam", "host",
                "file", "registry", "malware", "vulnerability", "web",
                "email", "dns",
            }
            if v not in allowed:
                raise ValueError(f"category '{v}' not in allowed set {allowed}")
            return v

    class EcsHost(BaseModel):
        hostname: Optional[str] = None
        ip: Optional[List[str]] = None
        os: Optional[Dict[str, Any]] = None
        architecture: Optional[str] = None

    class EcsProcess(BaseModel):
        pid: Optional[int] = Field(None, ge=0)
        name: Optional[str] = None
        command_line: Optional[str] = None
        parent: Optional[Dict[str, Any]] = None

    class EcsUser(BaseModel):
        name: Optional[str] = None
        id: Optional[str] = None

    class EcsSource(BaseModel):
        ip: Optional[str] = None
        port: Optional[int] = Field(None, ge=0, le=65535)

    class EcsDestination(BaseModel):
        ip: Optional[str] = None
        port: Optional[int] = Field(None, ge=0, le=65535)

    class EcsThreatTechnique(BaseModel):
        id: str
        name: str
        reference: Optional[str] = None

    class EcsThreatTactic(BaseModel):
        id: str
        name: str
        reference: Optional[str] = None

    class EcsThreat(BaseModel):
        framework: str = "MITRE ATT&CK"
        tactic: Optional[EcsThreatTactic] = None
        technique: Optional[EcsThreatTechnique] = None

    class EcsDocument(BaseModel):
        """Top-level ECS document model."""
        timestamp: datetime.datetime = Field(
            default_factory=lambda: datetime.datetime.now(datetime.timezone.utc),
            alias="@timestamp",
        )
        message: str = Field(..., min_length=1)
        event: EcsEvent
        host: Optional[EcsHost] = None
        process: Optional[EcsProcess] = None
        user: Optional[EcsUser] = None
        source: Optional[EcsSource] = None
        destination: Optional[EcsDestination] = None
        threat: Optional[EcsThreat] = None
        labels: Optional[Dict[str, str]] = None
        tags: Optional[List[str]] = None

        model_config = {"populate_by_name": True}

        def to_ecs_dict(self) -> Dict[str, Any]:
            """Serialize to ECS-compatible dict with ``@timestamp`` key."""
            d = self.model_dump(exclude_none=True, by_alias=True)
            return d

else:
    # Fallback plain dataclasses (no validation)
    from dataclasses import dataclass, field as dc_field

    @dataclass
    class EcsEvent:  # type: ignore[no-redef]
        category: str
        kind: str = "event"
        action: Optional[str] = None
        provider: Optional[str] = None
        original: Optional[str] = None
        duration: Optional[int] = None

    @dataclass
    class EcsHost:  # type: ignore[no-redef]
        hostname: Optional[str] = None
        ip: Optional[List[str]] = None

    @dataclass
    class EcsProcess:  # type: ignore[no-redef]
        pid: Optional[int] = None
        name: Optional[str] = None
        command_line: Optional[str] = None
        parent: Optional[Dict[str, Any]] = None

    @dataclass
    class EcsDocument:  # type: ignore[no-redef]
        message: str = ""
        event: Optional[EcsEvent] = None
        host: Optional[EcsHost] = None
        process: Optional[EcsProcess] = None
        labels: Optional[Dict[str, str]] = None

        def to_ecs_dict(self) -> Dict[str, Any]:
            return {"message": self.message}
