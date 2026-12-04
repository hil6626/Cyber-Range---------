"""推荐安全产品技术体系。

定位：
- 商业 EDR、PCAP、完整 Android 动态分析不再作为平台自建目标，改为推荐接入
  成熟的安全产品/开源技术体系；
- 平台只负责授权、隔离、审批、证据、策略与结果归一化，不替代这些产品本身；
- policy-3.0 的 PROHIBITED 边界保持不变：推荐体系用于防御、取证和授权验证，
  不用于生成武器化载荷、规避检测或隐蔽入侵。
"""
from typing import Any, Dict, List

STACK_VERSION = "security-stack-1.0"
STACK_SOURCE = "用户提供的推荐技术表 + 平台授权/证据边界"

# 技术模块、推荐技术、主要用途与平台接入方式保持一一对应。
# integration_status 只描述当前接入形态，不代表已联通：
# connector_template=已有统一连接器模板；external_process=推荐外部程序；
# external_orchestrator=推荐外部编排器；rule_standard=规则标准；
# knowledge_source=知识源。
SECURITY_STACK: List[Dict[str, Any]] = [
    {
        "id": "edr-wazuh",
        "module": "EDR",
        "module_label": "终端检测与响应",
        "technology": "Wazuh",
        "purpose": "终端安全监控",
        "integration_status": "connector_template",
        "integration_label": "统一连接器模板",
        "connector_key": "wazuh",
        "policy_task_type": "edr_validation",
        "execution_class": "ALLOWED",
        "recommended_use": "只读接入终端告警、资产、配置基线与漏洞事件，形成蓝方证据。",
        "boundary": "不执行终端隔离/查杀等响应动作，不修改审计策略，不绕过或卸载安全产品。",
    },
    {
        "id": "edr-velociraptor",
        "module": "EDR",
        "module_label": "终端检测与响应",
        "technology": "Velociraptor",
        "purpose": "终端取证和事件调查",
        "integration_status": "connector_template",
        "integration_label": "统一连接器模板",
        "connector_key": "velociraptor",
        "policy_task_type": "evidence_collection",
        "execution_class": "ALLOWED",
        "recommended_use": "在授权终端上做只读取证、进程/文件/网络证据采集和事件调查。",
        "boundary": "只读采集；不投递持久化组件，不删除痕迹，不执行横向调查链。",
    },
    {
        "id": "pcap-wireshark",
        "module": "PCAP",
        "module_label": "流量取证与分析",
        "technology": "Wireshark",
        "purpose": "数据包分析",
        "integration_status": "external_process",
        "integration_label": "推荐外部程序",
        "connector_key": "",
        "policy_task_type": "network_posture",
        "execution_class": "ALLOWED",
        "recommended_use": "对已授权、已脱敏的离线 pcap 做协议解析、会话还原和取证复核。",
        "boundary": "不抓取未授权流量；原始 pcap 不进普通知识库；解析结果只保留证据摘要。",
    },
    {
        "id": "pcap-zeek",
        "module": "PCAP",
        "module_label": "流量取证与分析",
        "technology": "Zeek",
        "purpose": "网络协议及行为分析",
        "integration_status": "connector_template",
        "integration_label": "统一连接器模板",
        "connector_key": "zeek",
        "policy_task_type": "passive_analysis",
        "execution_class": "ALLOWED",
        "recommended_use": "把网络流量转成 conn/dns/http/tls 等结构化日志，供检索与关联。",
        "boundary": "只做被动日志分析；不做隐蔽隧道搭建、外传或主动探测。",
    },
    {
        "id": "pcap-suricata",
        "module": "PCAP",
        "module_label": "流量取证与分析",
        "technology": "Suricata",
        "purpose": "网络威胁检测",
        "integration_status": "connector_template",
        "integration_label": "统一连接器模板",
        "connector_key": "suricata",
        "policy_task_type": "passive_analysis",
        "execution_class": "ALLOWED",
        "recommended_use": "加载审核后的 IDS 规则，输出告警、流日志与 PCAP 关联证据。",
        "boundary": "只做检测；不生成绕过规则的载荷，不执行主动阻断以外的攻击动作。",
    },
    {
        "id": "siem-wazuh",
        "module": "SIEM",
        "module_label": "安全事件集中管理",
        "technology": "Wazuh",
        "purpose": "安全事件集中管理",
        "integration_status": "connector_template",
        "integration_label": "统一连接器模板",
        "connector_key": "wazuh",
        "policy_task_type": "edr_validation",
        "execution_class": "ALLOWED",
        "recommended_use": "汇聚终端、日志、漏洞与合规事件，按组织/资产/时间检索和关联。",
        "boundary": "平台只读告警与事件；不代替 SIEM 做阻断，不关闭或篡改源端审计。",
    },
    {
        "id": "validation-caldera",
        "module": "攻击行为验证",
        "module_label": "授权攻击行为验证",
        "technology": "MITRE CALDERA",
        "purpose": "授权环境攻击模拟",
        "integration_status": "external_orchestrator",
        "integration_label": "推荐外部编排器",
        "connector_key": "",
        "policy_task_type": "behavior_simulation",
        "execution_class": "CONTROLLED",
        "recommended_controls": ["approval", "isolation", "rate_limit", "evidence", "non_destructive"],
        "recommended_use": "仅在书面授权、隔离实验室、非破坏约束下运行无害原子动作，验证检测覆盖。",
        "boundary": "不生成武器化载荷，不执行免杀/规避、持久化、凭据窃取、横向移动或外联隐蔽通道。",
    },
    {
        "id": "validation-atomic-red-team",
        "module": "攻击行为验证",
        "module_label": "授权攻击行为验证",
        "technology": "Atomic Red Team",
        "purpose": "单项攻击技术验证",
        "integration_status": "external_orchestrator",
        "integration_label": "推荐外部编排器",
        "connector_key": "",
        "policy_task_type": "behavior_simulation",
        "execution_class": "CONTROLLED",
        "recommended_controls": ["approval", "isolation", "rate_limit", "evidence", "non_destructive"],
        "recommended_use": "按 ATT&CK 技术编号执行单项、可回滚的检测验证，记录命中/未命中证据。",
        "boundary": "只允许无害原子动作；不执行真实利用、持久化、横向移动或数据外传。",
    },
    {
        "id": "rule-sigma",
        "module": "威胁规则",
        "module_label": "检测规则标准化",
        "technology": "Sigma",
        "purpose": "安全检测规则标准化",
        "integration_status": "rule_standard",
        "integration_label": "规则标准",
        "connector_key": "",
        "policy_task_type": "defensive_assessment",
        "execution_class": "ALLOWED",
        "recommended_use": "把检测规则统一为 Sigma，再做审核、转换、覆盖度评估和版本管理。",
        "boundary": "未审核规则不启用；规则只用于检测，不包含攻击载荷或绕过步骤。",
    },
    {
        "id": "intel-attack",
        "module": "威胁情报",
        "module_label": "攻击技术分类与映射",
        "technology": "MITRE ATT&CK",
        "purpose": "攻击技术分类和映射",
        "integration_status": "knowledge_source",
        "integration_label": "知识源/连接器模板",
        "connector_key": "attack",
        "policy_task_type": "defensive_assessment",
        "execution_class": "ALLOWED",
        "recommended_use": "为 EDR/SIEM/PCAP 告警、Sigma 规则和验证结果提供统一技术编号与映射。",
        "boundary": "只做分类、映射和覆盖分析；不把 ATT&CK 条目转成可执行攻击步骤。",
    },
]

ANDROID_DYNAMIC: Dict[str, Any] = {
    "module": "移动样本动态分析",
    "recommendation": "不再作为平台内置执行能力；推荐外部移动沙箱 + 隔离模拟器编排。",
    "example_products": ["MobSF（静态/动态辅助）", "企业移动沙箱", "隔离 Android 模拟器/真机农场"],
    "integration_status": "external_orchestrator",
    "integration_label": "推荐外部编排器",
    "policy_task_type": "sample_static_analysis",
    "execution_class": "ALLOWED",
    "recommended_use": "平台负责样本隔离上传、授权、任务编排和证据回流；动态执行在独立沙箱完成。",
    "boundary": "不生成、修改或签名 APK；不执行规避检测、持久化、横向移动或真实凭据窃取；apk_generate 仍为 PROHIBITED。",
}

PROHIBITED_BOUNDARY: List[Dict[str, str]] = [
    {
        "category": "武器化利用 / Shellcode / 恶意 APK 生成",
        "platform_policy": "PROHIBITED",
        "recommended_defense": "由外部隔离实验室与 Wazuh/Velociraptor/Suricata/Sigma/ATT&CK 做检测验证；平台不提供生成、参数或执行步骤。",
    },
    {
        "category": "免杀 / EDR 绕过 / 沙箱规避",
        "platform_policy": "PROHIBITED",
        "recommended_defense": "用 Wazuh、Suricata、Sigma 规则和 ATT&CK 覆盖度评估检测能力；不提供绕过实现。",
    },
    {
        "category": "隐蔽 C2 / DNS 隧道 / 数据外传",
        "platform_policy": "PROHIBITED",
        "recommended_defense": "用 Zeek/Suricata/SIEM 做被动检测与流量取证；不搭建隐蔽通道。",
    },
    {
        "category": "真实凭据窃取 / 会话劫持 / 令牌伪造",
        "platform_policy": "PROHIBITED",
        "recommended_defense": "用 Wazuh/Velociraptor 做只读取证与凭据卫生评估；不读取或伪造真实凭据。",
    },
    {
        "category": "后门持久化 / 痕迹清理 / 真实横向入侵",
        "platform_policy": "PROHIBITED",
        "recommended_defense": "用 Velociraptor/EDR/SIEM 做持久化面只读审计与事件调查；不植入、不删日志、不执行横向链。",
    },
]

PRINCIPLES: List[str] = [
    "优先采用成熟安全产品做监控、检测、取证和规则标准化，平台不重复造轮子。",
    "平台只做授权、隔离、审批、限速、证据和结果归一化；不替代产品自身的响应动作。",
    "推荐技术体系不等于自动执行：CALDERA/Atomic Red Team 仅在授权隔离环境、非破坏约束下使用。",
    "PROHIBITED 边界不因接入推荐产品而放宽；平台不生成武器化载荷、恶意 APK、绕过或隐蔽通道。",
    "所有外部产品接入必须经过连接器白名单、凭据保险箱、SSRF/出站保护和证据审计。",
]


def recommendation_matrix() -> Dict[str, Any]:
    """返回前端/API 可直接消费的推荐矩阵。"""
    modules: Dict[str, int] = {}
    for item in SECURITY_STACK:
        modules[item["module"]] = modules.get(item["module"], 0) + 1
    return {
        "version": STACK_VERSION,
        "source": STACK_SOURCE,
        "principles": PRINCIPLES,
        "items": SECURITY_STACK,
        "android_dynamic": ANDROID_DYNAMIC,
        "prohibited_boundary": PROHIBITED_BOUNDARY,
        "coverage": {
            "total": len(SECURITY_STACK),
            "modules": modules,
        },
    }

