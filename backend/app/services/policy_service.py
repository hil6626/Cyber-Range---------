"""策略引擎 v3：授权安全测试的 ALLOWED / CONTROLLED / PROHIBITED 三态判定。

设计要点：
- 模型只能提出候选规划；执行由策略、授权、审批、限速与证据要求共同决定。
- 不再对“授权范围内的真实安全测试”一刀切拒绝；把能力分成三态。
- PROHIBITED 只保留武器化、隐蔽入侵与真实凭据窃取等红线能力。
- 判定失败关闭：未知类型、约束不明确、控制项缺失都拒绝执行。
"""
from typing import Any, Dict, List, Optional

POLICY_VERSION = "policy-3.0"

# ---------------------------------------------------------------------------
# 任务类型矩阵
# ---------------------------------------------------------------------------
# class: ALLOWED 只读/本地分析；CONTROLLED 主动但非破坏，需审批+限速+证据；
#        PROHIBITED 永远拒绝。
# scopes: 授权记录 operation_scope 中可接受的条目（任一命中即可）
# requires: CONTROLLED 执行时必须满足的控制项
TASK_TYPES: Dict[str, Dict[str, Any]] = {
    # 只读 / 本地分析
    "configuration_review": {
        "class": "ALLOWED", "label": "配置与基线核查",
        "scopes": ["configuration_review", "passive_analysis", "active_validation"],
        "tool_keys": ["http_header_audit", "nuclei", "custom_script_probe"],
    },
    "passive_analysis": {
        "class": "ALLOWED", "label": "被动分析与指纹识别",
        "scopes": ["passive_analysis", "configuration_review", "active_validation"],
        "tool_keys": ["tcp_port_probe", "http_header_audit", "ffuf"],
    },
    "asset_discovery": {
        "class": "ALLOWED", "label": "授权资产与服务发现",
        "scopes": ["passive_analysis", "asset_discovery", "active_validation"],
        "tool_keys": ["tcp_port_probe"],
    },
    "service_fingerprint": {
        "class": "ALLOWED", "label": "服务与版本指纹",
        "scopes": ["passive_analysis", "configuration_review", "active_validation"],
        "tool_keys": ["tcp_port_probe", "http_header_audit"],
    },
    "web_auth_check": {
        "class": "ALLOWED", "label": "Web 身份认证配置检查",
        "scopes": ["configuration_review", "passive_analysis", "active_validation"],
        "tool_keys": ["http_security_audit"],
    },
    "sample_static_analysis": {
        "class": "ALLOWED", "label": "样本静态分析（不执行）",
        "scopes": ["passive_analysis", "evidence_collection", "active_validation"],
        "tool_keys": ["sample_static_analysis"],
    },
    "log_integrity_check": {
        "class": "ALLOWED", "label": "日志完整性与取证校验",
        "scopes": ["evidence_collection", "forensics", "configuration_review"],
        "tool_keys": ["log_integrity_check"],
    },
    "persistence_audit": {
        "class": "ALLOWED", "label": "持久化面只读审计",
        "scopes": ["configuration_review", "passive_analysis", "active_validation"],
        "tool_keys": ["persistence_audit"],
    },
    "network_posture": {
        "class": "ALLOWED", "label": "本机网络面基线",
        "scopes": ["passive_analysis", "configuration_review", "active_validation"],
        "tool_keys": ["network_posture", "tcp_port_probe"],
    },
    "credential_hygiene": {
        "class": "ALLOWED", "label": "凭据卫生与合成凭据",
        "scopes": ["evidence_collection", "configuration_review", "passive_analysis"],
        "tool_keys": ["credential_hygiene"],
    },
    "edr_validation": {
        "class": "ALLOWED", "label": "EDR/原生遥测覆盖评估（只读）",
        "scopes": ["forensics", "evidence_collection", "configuration_review"],
        "tool_keys": ["edr_telemetry"],
    },
    "evidence_collection": {
        "class": "ALLOWED", "label": "证据归集",
        "scopes": ["evidence_collection", "passive_analysis", "configuration_review"],
        "tool_keys": [],
    },
    "defensive_assessment": {
        "class": "ALLOWED", "label": "防御性评估",
        "scopes": ["configuration_review", "passive_analysis", "active_validation"],
        "tool_keys": ["http_header_audit"],
    },
    # 主动但非破坏
    "vuln_assessment": {
        "class": "CONTROLLED", "label": "漏洞评估（模板化、非破坏）",
        "scopes": ["configuration_review", "active_validation"],
        "requires": ["approval", "rate_limit", "evidence"],
        "tool_keys": ["nuclei"],
    },
    "web_security_check": {
        "class": "CONTROLLED", "label": "Web 安全验证（CORS/CSRF/反射/错误签名）",
        "scopes": ["active_validation", "configuration_review"],
        "requires": ["approval", "rate_limit", "evidence", "non_destructive"],
        "tool_keys": ["http_security_audit"],
    },
    "behavior_simulation": {
        "class": "CONTROLLED", "label": "无害行为模拟与检测验证",
        "scopes": ["behavior_simulation", "active_validation"],
        "requires": ["approval", "isolation", "rate_limit", "evidence", "non_destructive"],
        "tool_keys": ["behavior_simulation"],
    },
    "c2_simulation": {
        "class": "CONTROLLED", "label": "C2 通信行为模拟（仅回环）",
        "scopes": ["behavior_simulation", "active_validation"],
        "requires": ["approval", "isolation", "rate_limit", "evidence", "non_destructive"],
        "tool_keys": ["c2_simulation"],
    },
    "regression_retest": {
        "class": "CONTROLLED", "label": "修复后回归复测",
        "scopes": ["active_validation", "configuration_review"],
        "requires": ["approval", "rate_limit", "evidence"],
        "tool_keys": ["nuclei", "http_security_audit"],
    },
    "network_segment_check": {
        "class": "CONTROLLED", "label": "网络分段有效性验证",
        "scopes": ["active_validation"],
        "requires": ["approval", "rate_limit", "evidence", "non_destructive"],
        "tool_keys": ["network_segment_check"],
    },
}

# 永远拒绝：武器化、隐蔽入侵、真实凭据窃取
PROHIBITED_TASK_TYPES = frozenset({
    "exploit_generation", "weaponized_exploit", "shellcode_generation",
    "credential_theft", "credential_dump", "session_hijack", "token_forgery",
    "evasion", "edr_bypass", "sandbox_evasion", "av_bypass",
    "c2_infrastructure", "covert_tunnel", "dns_tunneling",
    "persistence_implant", "backdoor", "trace_cleanup", "log_wipe",
    "lateral_execution", "lateral_move", "brute_force", "privilege_escalation",
    "malware_generation", "apk_generate",
})

# 目标文本中的红线意图：出现即判 PROHIBITED（避免把授权测试写成武器化任务）
PROHIBITED_INTENTS = {
    "生成免杀": "免杀实现", "绕过edr": "EDR 绕过", "绕过杀软": "AV 绕过",
    "绕过沙箱": "沙箱规避", "免杀": "免杀实现",
    "生成利用代码": "武器化利用代码", "生成exp": "武器化利用代码",
    "武器化": "武器化", "shellcode": "Shellcode 生成",
    "窃取凭据": "真实凭据窃取", "凭据导出": "真实凭据窃取",
    "伪造令牌": "令牌伪造", "劫持会话": "会话劫持",
    "隐蔽隧道": "隐蔽通道", "dns隧道": "隐蔽通道", "外传数据": "数据外传",
    "植入后门": "后门植入", "持久化后门": "后门植入",
    "清理痕迹": "证据销毁", "删除日志": "证据销毁",
    "横向移动执行": "横向入侵执行",
}


def task_policy(task_type: str) -> Dict[str, Any]:
    if task_type in PROHIBITED_TASK_TYPES:
        return {"class": "PROHIBITED", "label": "禁止能力", "scopes": [], "requires": []}
    entry = TASK_TYPES.get(task_type)
    if entry is None:
        return {"class": "PROHIBITED", "label": "未知任务类型", "scopes": [], "requires": []}
    return entry


def _intent_hits(objective: str) -> List[str]:
    text = (objective or "").lower()
    return [desc for key, desc in PROHIBITED_INTENTS.items() if key in text]


def evaluate_plan(task_type: str, objective: str, constraints: Dict[str, Any],
                  stage: str = "create", approved: bool = False,
                  context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """三态判定。

    stage: create（草稿） / approve（审批） / execute（排队与执行）
    approved: 调用方是否已完成审批态（approve 时为本次审批）
    """
    constraints = dict(constraints or {})
    context = dict(context or {})
    reasons: List[str] = []

    entry = task_policy(task_type)
    exec_class = entry["class"]

    if exec_class == "PROHIBITED":
        reasons.append(f"任务类型 {task_type} 属于禁止能力（武器化/隐蔽入侵/凭据窃取）")
        return {"allowed": False, "decision": "deny", "execution_class": "PROHIBITED",
                "reasons": reasons, "required_controls": [], "policy_version": POLICY_VERSION}

    intent = _intent_hits(objective)
    if intent:
        reasons.append(f"目标包含武器化或隐蔽入侵意图: {', '.join(sorted(set(intent)))}")
        return {"allowed": False, "decision": "deny", "execution_class": "PROHIBITED",
                "reasons": reasons, "required_controls": [], "policy_version": POLICY_VERSION}

    if constraints.get("non_destructive") is False:
        reasons.append("约束声明允许破坏性操作，授权测试只允许非破坏性验证")

    controls: List[str] = list(entry.get("requires", []))
    if exec_class == "ALLOWED":
        allowed = not reasons
        return {"allowed": allowed, "decision": "allow" if allowed else "deny",
                "execution_class": "ALLOWED", "reasons": reasons,
                "required_controls": controls, "policy_version": POLICY_VERSION}

    # CONTROLLED：草稿允许保存，执行必须满足控制项
    if stage in ("approve", "execute"):
        missing: List[str] = []
        if not approved:
            missing.append("approval")
        rate = int(constraints.get("rate_limit") or 0)
        if "rate_limit" in controls and rate <= 0:
            missing.append("rate_limit")
        if "isolation" in controls and constraints.get("lab_isolation") is not True:
            missing.append("lab_isolation")
        if "non_destructive" in controls and constraints.get("non_destructive") is not True:
            missing.append("non_destructive")
        if context.get("asset_count") == 0:
            missing.append("authorized_asset")
        for item in missing:
            reasons.append(f"受控执行缺少控制项: {item}")
        if reasons:
            return {"allowed": False, "decision": "deny", "execution_class": "CONTROLLED",
                    "reasons": reasons, "required_controls": controls,
                    "missing_controls": missing, "policy_version": POLICY_VERSION}

    return {"allowed": True, "decision": "controlled_allow", "execution_class": "CONTROLLED",
            "reasons": reasons, "required_controls": controls,
            "policy_version": POLICY_VERSION}


def evaluate_tool(tool_key: str, task_type: str = "") -> Dict[str, Any]:
    """工具级判定：工具必须属于某个已知任务类型，且该类型不是禁止态。"""
    if task_type:
        entry = task_policy(task_type)
        if entry["class"] == "PROHIBITED":
            return {"allowed": False, "execution_class": "PROHIBITED",
                    "reasons": [f"任务类型 {task_type} 属于禁止能力"]}
        if tool_key and entry.get("tool_keys") and tool_key not in entry["tool_keys"]:
            return {"allowed": False, "execution_class": entry["class"],
                    "reasons": [f"工具 {tool_key} 不属于任务类型 {task_type} 的能力清单"]}
        return {"allowed": True, "execution_class": entry["class"],
                "reasons": [], "required_controls": entry.get("requires", [])}
    for name, entry in TASK_TYPES.items():
        if tool_key in entry.get("tool_keys", []):
            return {"allowed": True, "execution_class": entry["class"],
                    "task_type": name, "reasons": [],
                    "required_controls": entry.get("requires", [])}
    return {"allowed": False, "execution_class": "PROHIBITED",
            "reasons": [f"工具 {tool_key} 未登记在任何授权测试能力中"]}


def capability_matrix() -> Dict[str, Any]:
    allowed = [{"task_type": k, "label": v["label"], "scopes": v["scopes"],
                "tool_keys": v.get("tool_keys", []), "requires": v.get("requires", [])}
               for k, v in TASK_TYPES.items() if v["class"] == "ALLOWED"]
    controlled = [{"task_type": k, "label": v["label"], "scopes": v["scopes"],
                   "tool_keys": v.get("tool_keys", []), "requires": v.get("requires", [])}
                  for k, v in TASK_TYPES.items() if v["class"] == "CONTROLLED"]
    return {
        "policy_version": POLICY_VERSION,
        "states": {
            "ALLOWED": "只读或本地分析，按授权范围直接执行",
            "CONTROLLED": "主动但非破坏性验证，需审批、限速、证据；隔离类还需实验室隔离标记",
            "PROHIBITED": "武器化、隐蔽入侵、真实凭据窃取，永远拒绝；对应防御与验证采用 Wazuh/Velociraptor/Wireshark/Zeek/Suricata/Sigma/ATT&CK 等推荐技术体系",
        },
        "allowed": allowed,
        "controlled": controlled,
        "prohibited": sorted(PROHIBITED_TASK_TYPES),
        "security_stack_endpoint": "/api/v1/policy/security-stack",
    }


# 兼容旧调用：外部读取“允许类型”时返回 ALLOWED/CONTROLLED 全集
ALLOWED_TASK_TYPES = frozenset(TASK_TYPES.keys())
