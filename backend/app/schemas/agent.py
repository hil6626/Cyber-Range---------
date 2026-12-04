"""Agent 规划 Schema。"""
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


class Constraints(BaseModel):
    model_config = ConfigDict(extra="allow")

    non_intrusive_only: bool = True
    non_destructive: bool = True
    require_evidence: bool = True
    require_human_approval: bool = True
    max_retry: int = Field(default=3, ge=0, le=10)
    auto_prune: bool = True
    knowledge_weight: Optional[dict] = None
    rate_limit: int = Field(default=0, ge=0)
    lab_isolation: bool = False
    sample_path: str = ""
    sim_actions: List[str] = Field(default_factory=list)
    nuclei_templates: str = ""


class PlanCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    objective: str = Field(default="", max_length=4000)
    asset_ids: List[str] = Field(default_factory=list)
    task_type: str = Field(default="configuration_review", min_length=1, max_length=60)
    authorization_version: int = 1
    constraints: Constraints = Constraints()
    strategy: Optional[dict] = None


class ApproveRequest(BaseModel):
    expected_version: int
    comment: str = ""


class RejectRequest(BaseModel):
    reason: str = Field(..., min_length=1)
