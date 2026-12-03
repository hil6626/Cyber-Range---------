"""Agent 规划 Schema。"""
from typing import List, Optional

from pydantic import BaseModel, Field


class Constraints(BaseModel):
    non_intrusive_only: bool = True
    require_evidence: bool = True
    require_human_approval: bool = True


class PlanCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    objective: str = Field(default="", max_length=4000)
    asset_ids: List[str] = Field(default_factory=list)
    task_type: str = Field(default="configuration_review")
    authorization_version: int = 1
    constraints: Constraints = Constraints()


class ApproveRequest(BaseModel):
    expected_version: int
    comment: str = ""


class RejectRequest(BaseModel):
    reason: str = Field(..., min_length=1)
