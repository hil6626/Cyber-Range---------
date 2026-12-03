"""修复任务与复测记录 Schema（蓝方闭环）。"""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class RemediationStep(BaseModel):
    """单条修复动作：补丁/配置/策略/检测规则之一。"""
    action: str = Field(..., min_length=1, max_length=300)
    detail: str = Field(default="", max_length=2000)
    target: str = Field(default="", max_length=120)  # 代码/配置/WAF/权限/检测规则


class RemediationCreate(BaseModel):
    risk_id: str
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    steps: List[RemediationStep] = Field(default_factory=list)
    assignee_id: Optional[str] = None
    due_at: Optional[datetime] = None


class RemediationStatusUpdate(BaseModel):
    status: str
    note: str = Field(default="", max_length=1000)
    residual_risk: str = Field(default="", max_length=2000)


class RetestCreate(BaseModel):
    risk_id: str
    remediation_id: Optional[str] = None
    result_summary: str = Field(default="", max_length=2000)
    evidence_ids: List[str] = Field(default_factory=list)


class RetestDecision(BaseModel):
    conclusion: str = Field(..., pattern="^(passed|failed)$")
    note: str = Field(default="", max_length=1000)
    residual_risk: str = Field(default="", max_length=2000)
