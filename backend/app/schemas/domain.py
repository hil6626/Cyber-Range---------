"""资产 / 风险 / 证据 / 报告 / 授权 Schema。"""
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AssetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    hostname: str = ""
    ip_address: str = ""
    asset_type: str = "host"
    environment: str = "internal"
    criticality: str = "medium"
    description: str = ""


class RiskCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    severity: str = "medium"
    category: str = "configuration"
    asset_id: Optional[str] = None
    description: str = ""
    evidence_ids: List[str] = []
    source: str = "approved_assessment"


class RiskStatusUpdate(BaseModel):
    status: str
    note: str = ""


class EvidenceCreate(BaseModel):
    source_type: str = "configuration_review"
    source_id: Optional[str] = None
    asset_id: Optional[str] = None
    evidence_type: str = "json"
    title: str = Field(..., min_length=1, max_length=200)
    classification: str = "internal"
    metadata: Dict[str, Any] = Field(default_factory=dict)
    mime_type: str = "application/json"


class ReportCreate(BaseModel):
    report_type: str = Field(..., min_length=1)
    format: str = "html"
    filters: Dict[str, Any] = Field(default_factory=dict)
    include_evidence: bool = True


class AuthorizationVerifyRequest(BaseModel):
    asset_id: str
    authorization_record_id: Optional[str] = None
    authorization_version: Optional[int] = None
    operation: str = "configuration_review"
    plan_id: Optional[str] = None
