/** 页面路由元数据（对齐第三部分交付 2.3 路由与页面清单）。 */

export type PanelKey = 'global' | 'ai' | 'red' | 'blue' | 'system'

export interface RouteMeta {
  path: string
  title: string
  panel: PanelKey
  /** 所需权限键；未配置表示登录即可见（服务端仍做资源级鉴权）。 */
  permission?: string
}

export const PANEL_LABELS: Record<PanelKey, string> = {
  global: '全局',
  ai: 'AI 管控',
  red: '红方操作台',
  blue: '蓝方操作台',
  system: '系统管理',
}

export const ROUTES: RouteMeta[] = [
  { path: '/dashboard', title: '全局首页', panel: 'global' },
  { path: '/delivery/live', title: '实时交付驾驶舱', panel: 'global' },

  // AI 管控
  { path: '/ai/overview', title: 'AI 管控总览', panel: 'ai', permission: 'ai.dashboard.read' },
  { path: '/ai/models', title: '模型管理', panel: 'ai', permission: 'ai.models.manage' },
  { path: '/ai/local-models', title: '本地模型', panel: 'ai', permission: 'ai.models.manage' },
  { path: '/ai/model-routing', title: '模型路由', panel: 'ai', permission: 'ai.models.manage' },
  { path: '/ai/knowledge', title: '知识中心', panel: 'ai', permission: 'ai.knowledge.read' },
  { path: '/ai/knowledge/github', title: 'GitHub 知识源', panel: 'ai', permission: 'ai.knowledge.sync' },
  { path: '/ai/knowledge/source-search', title: '知识检索', panel: 'ai', permission: 'ai.knowledge.read' },
  { path: '/ai/knowledge/review', title: '知识审核', panel: 'ai', permission: 'ai.knowledge.review' },
  { path: '/ai/knowledge/history', title: '知识历史', panel: 'ai', permission: 'ai.knowledge.read' },
  { path: '/ai/knowledge/intel', title: '多源安全情报', panel: 'ai', permission: 'ai.knowledge.sync' },
  { path: '/ai/analysis', title: 'AI 多模型分析', panel: 'ai', permission: 'ai.models.manage' },
  { path: '/ai/agent', title: 'Agent 总览', panel: 'ai', permission: 'ai.agent.configure' },
  { path: '/ai/agent/config', title: 'Agent 配置', panel: 'ai', permission: 'ai.agent.configure' },
  { path: '/ai/agent/planner-debug', title: '规划调试台', panel: 'ai', permission: 'ai.agent.configure' },
  { path: '/ai/agent/experience', title: '经验管理', panel: 'ai', permission: 'ai.agent.configure' },
  { path: '/tools/registry', title: '工具注册中心', panel: 'ai', permission: 'red.assets.read' },

  // 红方
  { path: '/red/overview', title: '红方总览', panel: 'red', permission: 'red.assets.read' },
  { path: '/red/assets', title: '资产列表', panel: 'red', permission: 'red.assets.read' },
  { path: '/red/assets/topology', title: '资产拓扑', panel: 'red', permission: 'red.assets.read' },
  { path: '/red/assets/profiles', title: '资产画像列表', panel: 'red', permission: 'red.profiles.read' },
  { path: '/red/assets/profiles/:profileId', title: '资产画像详情', panel: 'red', permission: 'red.profiles.read' },
  { path: '/red/tasks', title: '任务列表', panel: 'red', permission: 'red.plans.create' },
  { path: '/red/tasks/manual', title: '手动任务', panel: 'red', permission: 'red.plans.create' },
  { path: '/red/tasks/planner', title: '规划工作台', panel: 'red', permission: 'red.plans.create' },
  { path: '/red/tasks/planner/:planId', title: '规划详情', panel: 'red', permission: 'red.plans.create' },
  { path: '/red/attack-graph', title: '关系路径视图', panel: 'red', permission: 'red.assets.read' },
  { path: '/red/capabilities', title: '授权测试能力中心', panel: 'red', permission: 'red.assets.read' },
  { path: '/red/modules', title: '安全测试模块', panel: 'red', permission: 'red.assets.read' },
  { path: '/red/sandbox', title: '移动样本沙箱', panel: 'red', permission: 'red.sandbox.run' },
  { path: '/red/evidence', title: '红方证据中心', panel: 'red', permission: 'red.evidence.read' },

  // 蓝方
  { path: '/blue/overview', title: '蓝方总览', panel: 'blue', permission: 'blue.risks.read' },
  { path: '/blue/risks', title: '风险列表', panel: 'blue', permission: 'blue.risks.read' },
  { path: '/blue/risks/:riskId', title: '风险详情', panel: 'blue', permission: 'blue.risks.read' },
  { path: '/blue/remediation', title: '修复管理', panel: 'blue', permission: 'blue.remediations.manage' },
  { path: '/blue/retest', title: '复测管理', panel: 'blue', permission: 'blue.retests.manage' },
  { path: '/blue/reports', title: '蓝方报告', panel: 'blue', permission: 'blue.risks.read' },

  // 系统管理
  { path: '/system/users', title: '用户管理', panel: 'system', permission: 'system.users.manage' },
  { path: '/system/roles', title: '角色管理', panel: 'system', permission: 'system.roles.manage' },
  { path: '/system/permissions', title: '权限字典', panel: 'system', permission: 'system.audit.read' },
  { path: '/system/authorization', title: '授权管理', panel: 'system', permission: 'system.authorization.manage' },
  { path: '/system/audit', title: '审计中心', panel: 'system', permission: 'system.audit.read' },
  { path: '/system/notifications', title: '通知中心', panel: 'system' },
  { path: '/system/config', title: '系统配置', panel: 'system', permission: 'system.monitor.read' },
  { path: '/system/storage', title: '存储状态', panel: 'system', permission: 'system.monitor.read' },
  { path: '/system/monitoring', title: '运行监控', panel: 'system', permission: 'system.monitor.read' },
  { path: '/system/observability', title: '可观测与告警', panel: 'system', permission: 'system.monitor.read' },
  { path: '/system/connectors', title: '外部连接器', panel: 'system', permission: 'system.connectors.manage' },
  { path: '/system/supply-chain', title: '供应链治理', panel: 'system', permission: 'system.supplychain.manage' },
]

export function matchRouteMeta(pathname: string): RouteMeta | undefined {
  return ROUTES.find((r) => {
    if (r.path === pathname) return true
    // 简单动态段匹配：把 :param 替换为正则片段
    const pattern = r.path.replace(/:[^/]+/g, '[^/]+')
    return new RegExp(`^${pattern}$`).test(pathname)
  })
}
