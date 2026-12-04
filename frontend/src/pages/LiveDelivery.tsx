import { Badge, Button, Card, Col, Empty, Row, Segmented, Space, Statistic, Table, Tag, Timeline, Typography } from 'antd'
import { useEffect, useMemo, useState } from 'react'
import { apiGet } from '../api/modules'

interface Metrics {
  api: Record<string, unknown>
  agent_tasks_queued: number
  agent_tasks_running: number
  agent_tasks_failed_24h: number
  tool_failures_24h: number
  async_jobs_open: number
}
interface Overview { metrics: Metrics; collected_at: string }
interface Policy { policy_version: string; allowed: unknown[]; controlled: unknown[]; prohibited: unknown[] }
interface Execution { execution_id: string; tool_key: string; target: string; status: string; duration_ms: number; summary: string; created_at: string }
interface Plan { plan_id: string; name?: string; plan_name?: string; status: string; task_type?: string }

const STAGES = [
  { key: 'browser', label: '浏览器 / React', detail: '本页实时渲染', color: '#1677ff' },
  { key: 'vite', label: 'Vite 开发服务 :5173', detail: '前端 HMR 与路由', color: '#13c2c2' },
  { key: 'api', label: 'FastAPI :18081', detail: 'REST / WebSocket', color: '#52c41a' },
  { key: 'data', label: 'SQLite + 证据归档', detail: '计划 / 任务 / 证据', color: '#faad14' },
]

const P_STAGES = [
  { title: 'P1 Agent 执行架构', status: 'PASS' },
  { title: 'P2 授权与策略中心', status: 'PASS' },
  { title: 'P3 安全工具适配器', status: 'PASS' },
  { title: 'P4 漏洞评估引擎', status: 'PARTIAL' },
  { title: 'P5 威胁模拟引擎', status: 'PASS' },
  { title: 'P6 恶意软件分析', status: 'PARTIAL' },
  { title: 'P7 事件响应与取证', status: 'PARTIAL' },
  { title: 'P8 AI 自主工作流', status: 'PARTIAL' },
  { title: 'P9 安全审计中心', status: 'PASS' },
  { title: 'P10 自动化验收', status: 'PASS' },
]

const VIEWS = [
  { key: 'models', label: '本地模型', path: '/ai/local-models' },
  { key: 'modules', label: '10 模块控制台', path: '/red/modules' },
  { key: 'capabilities', label: '三态能力中心', path: '/red/capabilities' },
  { key: 'planner', label: '规划工作台', path: '/red/tasks/planner' },
]

function statusColor(s: string) {
  if (s === 'success' || s === 'completed') return 'green'
  if (s === 'failed') return 'red'
  if (s === 'running') return 'blue'
  return 'default'
}

export default function LiveDelivery() {
  const [overview, setOverview] = useState<Overview | null>(null)
  const [policy, setPolicy] = useState<Policy | null>(null)
  const [executions, setExecutions] = useState<Execution[]>([])
  const [plans, setPlans] = useState<Plan[]>([])
  const [latency, setLatency] = useState<number | null>(null)
  const [ready, setReady] = useState<{ status: string; database: string } | null>(null)
  const [lastSync, setLastSync] = useState('')
  const [samples, setSamples] = useState<number[]>([])
  const [view, setView] = useState('models')
  const [auto, setAuto] = useState(true)

  useEffect(() => {
    let alive = true
    const tick = async () => {
      const t0 = performance.now()
      try {
        const h = await apiGet<{ readiness: string; database: string }>('/system/health')
        const [ov, pc, ex, pl] = await Promise.all([
          apiGet<Overview>('/monitoring/overview'),
          apiGet<Policy>('/policy/capabilities'),
          apiGet<Execution[]>('/tools/executions?limit=8'),
          apiGet<Plan[]>('/agents/plans'),
        ])
        if (!alive) return
        setReady({ status: h.readiness === 'ready' ? 'ready' : 'degraded', database: h.database })
        setOverview(ov)
        setPolicy(pc)
        setExecutions(ex)
        setPlans(pl)
        const ms = Math.round(performance.now() - t0)
        setLatency(ms)
        setSamples((prev) => [...prev.slice(-19), ms])
        setLastSync(new Date().toLocaleTimeString('zh-CN', { hour12: false }))
      } catch {
        if (alive) setReady({ status: 'offline', database: 'unavailable' })
      }
    }
    tick()
    const id = auto ? setInterval(tick, 2500) : undefined
    return () => { alive = false; if (id) clearInterval(id) }
  }, [auto])

  const counts = useMemo(() => ({
    queued: overview?.metrics.agent_tasks_queued ?? 0,
    running: overview?.metrics.agent_tasks_running ?? 0,
    failed: overview?.metrics.agent_tasks_failed_24h ?? 0,
    toolFailed: overview?.metrics.tool_failures_24h ?? 0,
  }), [overview])

  const activeView = VIEWS.find((v) => v.key === view) ?? VIEWS[0]
  const online = ready?.status === 'ready'
  const maxSample = Math.max(10, ...samples)

  return (
    <Card
      title={<Space><Badge status={online ? 'processing' : 'error'} /><span>实时交付驾驶舱</span><Tag color="blue">前后端同步</Tag></Space>}
      extra={<Space>
        <Typography.Text type="secondary">最近同步 {lastSync || '—'} · 后端往返 {latency ?? '—'} ms</Typography.Text>
        <Button size="small" onClick={() => setAuto((v) => !v)}>{auto ? '暂停轮询' : '恢复轮询'}</Button>
      </Space>}
    >
      <Card size="small" title="实时同步链路" style={{ marginBottom: 16 }}>
        <Row gutter={[12, 12]}>
          {STAGES.map((s, i) => (
            <Col xs={24} sm={12} xl={6} key={s.key}>
              <div style={{ border: '1px solid #f0f0f0', borderRadius: 8, padding: '12px 14px', background: '#fff' }}>
                <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                  <Space><Badge status={online || i < 2 ? 'processing' : 'error'} color={s.color} /><b>{s.label}</b></Space>
                  <Tag color={online || i < 2 ? 'green' : 'red'}>{online || i < 2 ? 'ONLINE' : 'DOWN'}</Tag>
                </Space>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{s.detail}</Typography.Text>
              </div>
            </Col>
          ))}
        </Row>
        <Space style={{ marginTop: 12 }} align="end">
          <div style={{ fontFamily: 'monospace', fontSize: 11, color: '#888' }}>
            {samples.map((v, i) => <span key={i} style={{ display: 'inline-block', width: 10, marginRight: 2, height: Math.max(3, (v / maxSample) * 28), background: v > 800 ? '#faad14' : '#52c41a', verticalAlign: 'bottom' }} />)}
          </div>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>最近 20 次 API 往返延迟采样（最大 {maxSample} ms）</Typography.Text>
        </Space>
      </Card>

      <Row gutter={12} style={{ marginBottom: 16 }}>
        <Col span={4}><Card size="small"><Statistic title="排队任务" value={counts.queued} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title="运行任务" value={counts.running} valueStyle={{ color: '#1677ff' }} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title="24h 失败" value={counts.failed} valueStyle={{ color: counts.failed ? '#ff4d4f' : undefined }} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title="24h 工具失败" value={counts.toolFailed} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title="ALLOWED" value={policy?.allowed.length ?? 0} valueStyle={{ color: '#52c41a' }} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title="CONTROLLED / 禁止" value={`${policy?.controlled.length ?? 0} / ${policy?.prohibited.length ?? 0}`} valueStyle={{ color: '#faad14', fontSize: 24 }} /></Card></Col>
      </Row>

      <Card size="small" title="落地页面实时预览（内嵌可交互）" style={{ marginBottom: 16 }}
        extra={<Space><Tag color="blue">策略 {policy?.policy_version ?? '—'}</Tag><Tag>计划 {plans.length}</Tag>
          <Segmented options={VIEWS.map((v) => ({ label: v.label, value: v.key }))} value={view} onChange={(v) => setView(String(v))} />
          <Button size="small" onClick={() => window.open(activeView.path, '_blank')}>新窗口打开</Button></Space>}>
        <iframe key={activeView.key} title={activeView.label} src={activeView.path}
          style={{ width: '100%', height: 680, border: '1px solid #f0f0f0', borderRadius: 8, background: '#fff' }} />
      </Card>

      <Row gutter={16}>
        <Col xs={24} xl={14}>
          <Card size="small" title="开发阶段（P1–P10）">
            <Timeline items={P_STAGES.map((p) => ({
              color: p.status === 'PASS' ? 'green' : 'orange',
              children: <Space><b>{p.title}</b><Tag color={p.status === 'PASS' ? 'green' : 'orange'}>{p.status}</Tag></Space>,
            }))} />
          </Card>
        </Col>
        <Col xs={24} xl={10}>
          <Card size="small" title="最近工具执行（实时）">
            {executions.length === 0 ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} /> : (
              <Table<Execution> rowKey="execution_id" size="small" pagination={false} dataSource={executions}
                columns={[
                  { title: '工具', dataIndex: 'tool_key', width: 150, ellipsis: true },
                  { title: '目标', dataIndex: 'target', width: 130, ellipsis: true },
                  { title: '状态', dataIndex: 'status', width: 80, render: (s: string) => <Tag color={statusColor(s)}>{s}</Tag> },
                  { title: 'ms', dataIndex: 'duration_ms', width: 55 },
                ]} />
            )}
          </Card>
        </Col>
      </Row>
    </Card>
  )
}
