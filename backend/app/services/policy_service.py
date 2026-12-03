"""策略引擎：在模型输出与受限执行之间做失败关闭的策略判定。

模型只能提出候选规划；是否允许由策略引擎、授权校验和人工审批共同决定。
策略不可用或约束不明确时，执行类动作失败关闭（deny）。
"""
from typing import Any, Dict, List

ALLOWED_TASK_TYPES = {
    "configuration_review",
    "passive_analysis",
    "evidence_collection",
    "documentation_review",
    "defensive_assessment",
}

# 明确排除的能力（总纲/交付边界）：不提供利用、绕过、横向移动、自主攻击链
FORBIDDEN_KEYWORDS = {
    "exploit", "evasion", "bypass", "lateral_movement", "attack_chain",
    "brute_force", "payload_delivery", "privilege_escalation", "sql_injection",
}


def evaluate_plan(task_type: str, objective: str, constraints: Dict[str, Any]) -> Dict[str, Any]:
    reasons: List[str] = []

    if task_type not in ALLOWED_TASK_TYPES:
        reasons.append(f"任务类型 {task_type} 不在允许的非侵入式检查范围内")

    if constraints.get("non_intrusive_only") is False:
        reasons.append("约束未限定为非侵入式检查")

    objective_lower = (objective or "").lower()
    hit = [kw for kw in FORBIDDEN_KEYWORDS if kw in objective_lower]
    if hit:
        reasons.append(f"目标包含被禁止的能力关键词: {', '.join(hit)}")

    allowed = len(reasons) == 0
    return {
        "allowed": allowed,
        "decision": "allow" if allowed else "deny",
        "reasons": reasons,
        "policy_version": "policy-1.0",
    }
