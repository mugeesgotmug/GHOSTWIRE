"""
models.py
---------
Pydantic data models used across the framework: target classification and
the final structured intelligence report schema that Claude is asked to
populate.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field

from tools.osint_modules import is_email, is_ip_address


class TargetType(str, Enum):
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    EMAIL = "email"
    USERNAME = "username"
    UNKNOWN = "unknown"


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def classify_target(raw: str) -> TargetType:
    value = raw.strip()
    if is_ip_address(value):
        return TargetType.IP_ADDRESS
    if is_email(value):
        return TargetType.EMAIL
    if _DOMAIN_RE.match(value):
        return TargetType.DOMAIN
    if re.match(r"^[A-Za-z0-9_.\-]{2,40}$", value):
        return TargetType.USERNAME
    return TargetType.UNKNOWN


class Severity(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class IOC(BaseModel):
    indicator: str
    ioc_type: str = Field(description="e.g. ip, domain, email, hash, url")
    context: str = Field(description="Why this indicator was flagged")


class EntityRelationship(BaseModel):
    entity_a: str
    entity_b: str
    relationship: str = Field(description="Nature of the correlation, e.g. 'shared registrar'")


class IntelligenceReport(BaseModel):
    target: str
    target_type: TargetType
    generated_at: str
    severity: Severity
    executive_summary: str
    key_findings: List[str] = Field(default_factory=list)
    iocs: List[IOC] = Field(default_factory=list)
    entity_relationships: List[EntityRelationship] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    sources_queried: List[str] = Field(default_factory=list)
    sources_with_errors: List[str] = Field(default_factory=list)
    raw_osint_data: dict = Field(default_factory=dict)
