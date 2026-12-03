"""资产画像 Schema：发现｜依赖｜风险线索｜验证动作｜结论｜尝试历史｜复盘。"""
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ProfileBasicInfo(BaseModel):
    host: str = ""
    port: Optional[int] = None
    protocol: str = ""
    service_name: str = ""
    version: str = ""
    os_info: str = ""
    tags: List[str] = Field(default_factory=list)


class ProfileRiskItem(BaseModel):
    risk_id: str = ""
    cve_id: str = ""
    risk_type: str = ""
    severity: str = "info"
    source_knowledge: Dict[str, Any] = Field(default_factory=dict)
    verify_action: Dict[str, Any] = Field(default_factory=dict)
    verify_result: str = "condition_not_match"
    conclusion: str = ""
    attack_link_id: str = ""


class ProfileSnapshot(BaseModel):
    basic_info: ProfileBasicInfo = Field(default_factory=ProfileBasicInfo)
    discovery_list: List[Dict[str, Any]] = Field(default_factory=list)
    dependency_list: List[Dict[str, Any]] = Field(default_factory=list)
    risk_list: List[ProfileRiskItem] = Field(default_factory=list)
    sandbox_records: List[Dict[str, Any]] = Field(default_factory=list)
    attempt_history: List[Dict[str, Any]] = Field(default_factory=list)
    review_summary: str = ""


class ProfileUpsert(BaseModel):
    asset_id: str
    risk_summary: str = Field(default="", max_length=4000)
    verification_status: str = "unverified"
    source: str = "assessment"
    snapshot: Dict[str, Any] = Field(default_factory=dict)


class ProfileUpdate(BaseModel):
    risk_summary: Optional[str] = None
    verification_status: Optional[str] = None
    snapshot: Optional[Dict[str, Any]] = None
