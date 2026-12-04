import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert, Badge, Button, Card, Checkbox, Col, Descriptions, Drawer, Empty, Form, Input, InputNumber,
  List, message, Progress, Row, Select, Slider, Space, Statistic, Switch, Table, Tag, Typography,
} from 'antd'
import { BellOutlined } from '@ant-design/icons'
import { useNavigate, useParams } from 'react-router-dom'
import { apiGet, apiPost } from '../../api/modules'
import { tokenStore } from '../../api/client'
import FlowView, { FlowNode } from '../../components/FlowView'

interface Asset { id: string; name: string; hostname: string; ip_address: string; environment: string }
interface Plan { plan_id: string; name: string; status: string; version: number; task_type: string; created_at?: string }
interface QueueTask {
  task_id: string; name: string; task_type: string; tool_ref: Record<string, string>
  knowledge_refs: unknown[]; task_params: Record<string, unknown>; state: string
  retry_count: number; max_attempts: number; prune_reason: string; last_error: string
  result_summary: string; evidence_ids: string[]; parent_task_id?: string
}
interface QueueGroup { group_name: string; label: string; group_priority: number; tasks: QueueTask[] }
interface QueueData {
  plan_id: string; plan_name: string; status: string; version: number
  strategy: Record<string, unknown>; queue_groups: QueueGroup[]
  summary: { total: number; success: number; failed: number; skipped: number; retries: number; running: number }
  review_summary?: Record<string, unknown> | string
}

const STATUS: Record<string, { text: string; color: string }> = {
  pending: { text: '等待', color: 'default' }, queued: { text: '已入队', color: 'blue' },
  running: { text: '运行中', color: 'processing' }, completed: { text: '成功', color: 'green' },
  failed: { text: '失败', color: 'red' }, skipped: { text: '已裁剪', color: 'gold' },
  cancelled: { text: '已取消', color: 'default' }, terminated: { text: '已终止', color: 'red' },
  paused: { text: '已暂停', color: 'orange' }, reviewing: { text: '复盘中', color: 'purple' },
  awaiting_approval: { text: '待审批', color: 'gold' }, approved: { text: '已审批', color: 'cyan' },
}

const stateTag = (s: string) => <Tag color={STATUS[s]?.color}>{STATUS[s]?.text ?? s}</Tag>

const TASK_TYPE_OPTIONS = [
  { value: 'configuration_review', label: '配置与基线核查（ALLOWED）' },
  { value: 'service_fingerprint', label: '服务与版本指纹（ALLOWED）' },
  { value: 'web_auth_check', label: 'Web 认证配置检查（ALLOWED）' },
  { value: 'sample_static_analysis', label: '样本静态分析（ALLOWED）' },
  { value: 'log_integrity_check', label: '日志完整性校验（ALLOWED）' },
  { value: 'persistence_audit', label: '持久化面审计（ALLOWED）' },
  { value: 'network_posture', label: '网络面基线（ALLOWED）' },
  { value: 'credential_hygiene', label: '凭据卫生检查（ALLOWED）' },
  { value: 'edr_validation', label: 'EDR 遥测覆盖评估（ALLOWED）' },
  { value: 'vuln_assessment', label: '模板化漏洞评估（CONTROLLED）' },
  { value: 'web_security_check', label: 'Web 安全验证（CONTROLLED）' },
  { value: 'behavior_simulation', label: '无害行为模拟（CONTROLLED）' },
  { value: 'c2_simulation', label: 'C2 回环通信模拟（CONTROLLED）' },
  { value: 'network_segment_check', label: '网络分段验证（CONTROLLED）' },
  { value: 'regression_retest', label: '修复后回归复测（CONTROLLED）' },
]
const CONTROLLED_TYPES = new Set(['vuln_assessment', 'web_security_check', 'behavior_simulation',
  'c2_simulation', 'network_segment_check', 'regression_retest'])

export default function PlannerWorkbench() {
  const { planId: routePlanId } = useParams()
  const navigate = useNavigate()
  const [form] = Form.useForm()
  const taskType = Form.useWatch('task_type', form) as string | undefined
  const [assets, setAssets] = useState<Asset[]>([])
  const [plans, setPlans] = useState<Plan[]>([])
  const [selected, setSelected] = useState<string>(routePlanId ?? '')
  const [queue, setQueue] = useState<QueueData | null>(null)
  const [loading, setLoading] = useState(false)
  const [logs, setLogs] = useState<string[]>([])
  const [detail, setDetail] = useState<QueueTask | null>(null)
  const [taskEvents, setTaskEvents] = useState<unknown[]>([])
  const [mode, setMode] = useState<'ai' | 'manual'>('ai')
  const [view, setView] = useState<'group' | 'flow'>('group')
  const [logLevel, setLogLevel] = useState('all')
  const wsRef = useRef<WebSocket | null>(null)

  const loadPlans = useCallback(async () => {
    try { setPlans(await apiGet<Plan[]>('/agents/plans')) } catch (e) { message.error(String(e)) }
  }, [])

  const loadQueue = useCallback(async (id: string) => {
    if (!id) { setQueue(null); return }
    setLoading(true)
    try { setQueue(await apiGet<QueueData>(`/agents/plans/${id}/queue`)) }
    catch (e) { message.error(String(e)) }
    finally { setLoading(false) }
  }, [])

  useEffect(() => {
    apiGet<{ items: Asset[] }>('/assets').then((d) => setAssets(d.items)).catch(() => undefined)
    loadPlans()
  }, [loadPlans])

  useEffect(() => {
    if (routePlanId) setSelected(routePlanId)
  }, [routePlanId])

  useEffect(() => {
    loadQueue(selected)
    if (wsRef.current) { wsRef.current.close(); wsRef.current = null }
    if (!selected) return
    const base = (import.meta.env.VITE_WS_BASE_URL as string | undefined)
      || `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}`
    const token = tokenStore.access
    const ws = new WebSocket(`${base}/api/v1/ws/plans/${selected}?token=${encodeURIComponent(token ?? '')}`)
    wsRef.current = ws
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data) as { event: string; data?: unknown; ts?: string }
        if (msg.event === 'snapshot') setQueue(msg.data as QueueData)
        else if (msg.event !== 'heartbeat') {
          setLogs((prev) => [`${msg.ts ?? new Date().toISOString()} ${msg.event} ${JSON.stringify(msg.data ?? {})}`.slice(0, 500), ...prev].slice(0, 300))
          loadQueue(selected)
        }
      } catch { /* 忽略非 JSON 帧 */ }
    }
    ws.onerror = () => setLogs((prev) => ['WebSocket 连接失败，已退化为轮询刷新', ...prev])
    const timer = window.setInterval(() => { loadQueue(selected); loadPlans() }, 5000)
    return () => { window.clearInterval(timer); ws.close() }
  }, [selected, loadQueue, loadPlans])

  const generate = async () => {
    const values = await form.validateFields()
    const payload = {
      name: values.name,
      objective: values.objective ?? '',
      asset_ids: values.asset_ids,
      task_type: values.task_type ?? 'configuration_review',
      authorization_version: 1,
      constraints: {
        non_intrusive_only: true, non_destructive: true,
        require_evidence: true, require_human_approval: true,
        max_retry: values.max_retry ?? 3, auto_prune: values.auto_prune ?? true,
        max_concurrent: values.max_concurrent ?? 4,
        rate_limit: values.rate_limit ?? 10,
        max_branch: values.max_branch ?? 20,
        lab_isolation: Boolean(values.lab_isolation),
        sample_path: values.sample_path ?? '',
        knowledge_weight: {
          github_src: values.github_weight ?? 0.5,
          cve: values.cve_weight ?? 0.3,
          history_case: values.history_weight ?? 0.2,
        },
      },
      strategy: {
        mode, max_retry: values.max_retry ?? 3, auto_prune: values.auto_prune ?? true,
        max_concurrent: values.max_concurrent ?? 4,
      },
    }
    try {
      const res = await apiPost<QueueData>('/agent/plan/generate', payload)
      message.success('规划预览已生成（未执行探测）')
      setSelected(res.plan_id)
      setQueue(res)
      navigate(`/red/tasks/planner/${res.plan_id}`)
      loadPlans()
    } catch (e) { message.error(String(e)) }
  }

  const action = async (name: string, body?: Record<string, unknown>) => {
    if (!selected) return
    try {
      if (name === 'approve') {
        await apiPost(`/agents/plans/${selected}/approve`, { expected_version: queue?.version ?? 1, comment: body?.comment ?? '' })
      } else {
        await apiPost(`/agents/plans/${selected}/${name}`, body)
      }
      message.success(`${name} 已提交`)
      await loadQueue(selected); await loadPlans()
    } catch (e) { message.error(String(e)) }
  }

  const openTask = async (task: QueueTask) => {
    setDetail(task); setTaskEvents([])
    try {
      const d = await apiGet<{ events?: unknown[] }>(`/agents/tasks/${task.task_id}`)
      setTaskEvents(d.events ?? [])
    } catch { /* 事件可选 */ }
  }

  const executeTask = async (task: QueueTask) => {
    try { await apiPost(`/agents/tasks/${task.task_id}/execute`); message.success('单任务已执行') }
    catch (e) { message.error(String(e)) }
    setDetail(null); await loadQueue(selected)
  }

  const flow = useMemo(() => {
    const nodes: FlowNode[] = []
    const edges: { source: string; target: string }[] = []
    const taskIds = new Set<string>()
    queue?.queue_groups.forEach((group, gi) => {
      group.tasks.forEach((task, ti) => {
        nodes.push({ id: task.task_id, label: task.name, status: task.state, groupIndex: gi, row: ti })
        taskIds.add(task.task_id)
      })
    })
    queue?.queue_groups.forEach((group) => group.tasks.forEach((task) => {
      if (task.parent_task_id && taskIds.has(task.parent_task_id)) {
        edges.push({ source: task.parent_task_id, target: task.task_id })
      }
    }))
    return { nodes, edges }
  }, [queue])

  const saveTemplate = async () => {
    try {
      const values = await form.validateFields()
      localStorage.setItem('red-plan-template', JSON.stringify(values))
      message.success('规划模板已保存到本机，可在下次一键加载')
    } catch { message.warning('请先补全必填项再保存模板') }
  }

  const loadTemplate = () => {
    const raw = localStorage.getItem('red-plan-template')
    if (!raw) { message.info('尚无已保存模板'); return }
    try { form.setFieldsValue(JSON.parse(raw)); message.success('规划模板已加载') }
    catch { message.error('模板解析失败') }
  }

  const summary = queue?.summary
  const shownLogs = logs.filter((l) => logLevel === 'all' || l.toLowerCase().includes(logLevel))
  const columns = useMemo(() => [
    { title: '任务', dataIndex: 'name', ellipsis: true },
    { title: '类型', dataIndex: 'task_type', width: 130 },
    { title: '工具', width: 130, render: (_: unknown, r: QueueTask) => r.tool_ref?.tool_key ?? '分析任务' },
    { title: '依据', width: 70, render: (_: unknown, r: QueueTask) => r.knowledge_refs?.length ?? 0 },
    { title: '状态', dataIndex: 'state', width: 90, render: stateTag },
    { title: '重试', width: 70, render: (_: unknown, r: QueueTask) => `${r.retry_count}/${r.max_attempts}` },
    { title: '结果/裁剪原因', ellipsis: true, render: (_: unknown, r: QueueTask) => r.result_summary || r.prune_reason || r.last_error || '-' },
  ], [])

  return (
    <div>
      <Card
        title="智能任务规划工作台"
        loading={loading && !queue}
        extra={<Space>
          <Select style={{ width: 170 }} value={mode} onChange={setMode}
            options={[{ value: 'ai', label: 'AI 自动规划模式' }, { value: 'manual', label: '手动编排模式' }]} />
          <Badge count={queue?.summary.failed ?? 0}>
            <Button icon={<BellOutlined />} onClick={() => navigate('/system/notifications')} />
          </Badge>
          <Select style={{ width: 240 }} placeholder="选择已有规划" value={selected || undefined}
            onChange={(v) => { setSelected(v); navigate(`/red/tasks/planner/${v}`) }}
            options={plans.map((p) => ({ value: p.plan_id, label: `${p.name} · ${p.status}` }))} />
        </Space>}
      >
        <Alert type="info" showIcon style={{ marginBottom: 16 }}
          message="预览阶段只生成队列，不发起任何探测；执行需审批 + 全局自动开关 + 授权白名单 + 策略校验。"
          description="三态策略：ALLOWED 只读直接执行；CONTROLLED 主动但非破坏，需审批+限速+证据（行为模拟还需实验室隔离）；PROHIBITED 武器化/隐蔽入侵/凭据窃取永远拒绝。" />

        <Row gutter={16}>
          <Col xs={24} lg={9}>
            <Card size="small" title="资产与规划配置">
              <Form form={form} layout="vertical" initialValues={{
                name: '授权资产只读巡检', objective: '配置核查与证据归集', max_retry: 3,
                auto_prune: true, github_weight: 0.5, cve_weight: 0.3, history_weight: 0.2,
              }}>
                <Form.Item name="name" label="计划名称" rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="objective" label="目标说明"><Input.TextArea rows={2} /></Form.Item>
                <Form.Item name="task_type" label="任务类型（三态策略）" rules={[{ required: true }]}>
                  <Select options={TASK_TYPE_OPTIONS} showSearch optionFilterProp="label" />
                </Form.Item>
                {taskType && CONTROLLED_TYPES.has(taskType) && (
                  <Alert type="warning" showIcon style={{ marginBottom: 12 }}
                    message="受控执行（CONTROLLED）"
                    description={taskType === 'behavior_simulation'
                      ? '必须选择 lab 环境资产并开启“实验室隔离”，经人工审批后才会执行无害动作。'
                      : taskType === 'c2_simulation'
                        ? '仅本机回环模拟注册/心跳/任务队列，不下发任意命令、不连接外部地址；需隔离与审批。'
                        : '执行需人工审批、速率限制与非破坏约束；结果自动归档为证据。'} />
                )}
                {(taskType === 'behavior_simulation' || taskType === 'c2_simulation') && (
                  <Form.Item name="lab_isolation" label="实验室隔离（仅 lab 资产）" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                )}
                {taskType === 'sample_static_analysis' && (
                  <Form.Item name="sample_path" label="样本相对路径（storage/samples 下）">
                    <Input placeholder="例如 eicar_test.txt" />
                  </Form.Item>
                )}
                <Form.Item name="asset_ids" label="授权资产（仅白名单）" rules={[{ required: true, message: '至少选择一个资产' }]}>
                  <Checkbox.Group style={{ display: 'block' }}>
                    {assets.map((a) => (
                      <Checkbox key={a.id} value={a.id} style={{ display: 'block', marginBottom: 6 }}>
                        {a.name}　<Typography.Text type="secondary">{a.ip_address || a.hostname} · {a.environment}</Typography.Text>
                      </Checkbox>
                    ))}
                  </Checkbox.Group>
                </Form.Item>
                <Row gutter={8}>
                  <Col span={12}><Form.Item name="max_retry" label="最大重试"><InputNumber min={0} max={10} style={{ width: '100%' }} /></Form.Item></Col>
                  <Col span={12}><Form.Item name="auto_prune" label="自动裁剪无效路径" valuePropName="checked"><Switch /></Form.Item></Col>
                </Row>
                <Row gutter={8}>
                  <Col span={8}><Form.Item name="max_concurrent" label="全局并发"><InputNumber min={1} max={32} style={{ width: '100%' }} /></Form.Item></Col>
                  <Col span={8}><Form.Item name="rate_limit" label="目标速率 req/s"><InputNumber min={1} max={200} style={{ width: '100%' }} /></Form.Item></Col>
                  <Col span={8}><Form.Item name="max_branch" label="最大拓展分支"><InputNumber min={1} max={200} style={{ width: '100%' }} /></Form.Item></Col>
                </Row>
                <Typography.Text type="secondary">知识库检索权重</Typography.Text>
                <Form.Item name="github_weight" label="GitHub 源码"><Slider min={0} max={1} step={0.05} /></Form.Item>
                <Form.Item name="cve_weight" label="CVE 漏洞库"><Slider min={0} max={1} step={0.05} /></Form.Item>
                <Form.Item name="history_weight" label="历史经验"><Slider min={0} max={1} step={0.05} /></Form.Item>
                <Space wrap>
                  <Button type="primary" onClick={generate}>生成规划预览</Button>
                  <Button disabled={!selected || queue?.status !== 'awaiting_approval'} onClick={() => action('approve')}>审批通过</Button>
                  <Button disabled={!selected || !['approved', 'queued', 'failed'].includes(queue?.status ?? '')} onClick={() => action('start')}>启动执行</Button>
                </Space>
                <Space wrap style={{ marginTop: 8 }}>
                  <Button onClick={saveTemplate}>保存规划模板</Button>
                  <Button onClick={loadTemplate}>加载模板</Button>
                </Space>
                <Space wrap style={{ marginTop: 8 }}>
                  <Button disabled={queue?.status !== 'running'} onClick={() => action('pause')}>暂停</Button>
                  <Button disabled={queue?.status !== 'paused'} onClick={() => action('resume')}>恢复</Button>
                  <Button danger disabled={!selected} onClick={() => action('terminate')}>终止</Button>
                  <Button disabled={!selected} onClick={() => action('replan')}>重新规划</Button>
                </Space>
              </Form>
            </Card>
          </Col>

          <Col xs={24} lg={15}>
            <Row gutter={8} style={{ marginBottom: 12 }}>
              {[
                ['总任务', summary?.total ?? 0], ['成功', summary?.success ?? 0],
                ['失败', summary?.failed ?? 0], ['裁剪', summary?.skipped ?? 0],
                ['重试', summary?.retries ?? 0], ['运行', summary?.running ?? 0],
              ].map(([label, value]) => (
                <Col span={4} key={String(label)}><Card size="small"><Statistic title={label} value={Number(value)} /></Card></Col>
              ))}
            </Row>
            {queue ? (
              <>
                <Space style={{ marginBottom: 8 }} wrap>
                  <Typography.Text strong>{queue.plan_name}</Typography.Text>
                  {stateTag(queue.status)} <Tag>v{queue.version}</Tag>
                  <Tag>并发 {String((queue.strategy as Record<string, unknown>)?.max_concurrent ?? '-')}</Tag>
                  <Tag>速率 {String((queue.strategy as Record<string, unknown>)?.rate_limit ?? '-')} req/s</Tag>
                  <Tag>裁剪 {String((queue.strategy as Record<string, unknown>)?.auto_prune ?? '-')}</Tag>
                  <Select size="small" value={view} onChange={setView} style={{ width: 150 }}
                    options={[{ value: 'group', label: '分组树状队列' }, { value: 'flow', label: '时序流程图' }]} />
                </Space>
                <Progress percent={summary && summary.total ? Math.round(((summary.success + summary.failed + summary.skipped) / summary.total) * 100) : 0} />
                {view === 'group' ? queue.queue_groups.map((group) => (
                  <Card key={group.group_name} size="small" style={{ marginBottom: 12 }}
                    title={`${group.group_priority}. ${group.label}（${group.tasks.length}）`}>
                    <Table<QueueTask> rowKey="task_id" size="small" pagination={false}
                      dataSource={group.tasks} columns={columns}
                      onRow={(record) => ({ onClick: () => openTask(record) })} />
                  </Card>
                )) : (
                  <FlowView nodes={flow.nodes} edges={flow.edges} onNodeClick={(id) => {
                    const task = queue.queue_groups.flatMap((g) => g.tasks).find((t) => t.task_id === id)
                    if (task) openTask(task)
                  }} />
                )}
              </>
            ) : <Empty description="选择或生成一个规划，查看分组队列与依赖关系" />}
          </Col>
        </Row>
      </Card>

      <Row gutter={16} style={{ marginTop: 16 }}>
        <Col xs={24} lg={12}>
          <Card size="small" title="实时执行日志（WebSocket / 轮询降级）"
            extra={<Space>
              <Select size="small" value={logLevel} onChange={setLogLevel} style={{ width: 100 }}
                options={[{ value: 'all', label: '全部级别' }, { value: 'running', label: 'running' },
                  { value: 'failed', label: 'failed' }, { value: 'completed', label: 'completed' }]} />
              <Button size="small" onClick={() => {
                const blob = new Blob([shownLogs.join('\n')], { type: 'text/plain' })
                const a = document.createElement('a'); a.href = URL.createObjectURL(blob)
                a.download = `plan-${selected}-logs.txt`; a.click(); URL.revokeObjectURL(a.href)
              }}>下载</Button>
              <Button size="small" onClick={() => setLogs([])}>清空</Button>
            </Space>}>
            <div style={{ height: 260, overflow: 'auto', background: '#0b1220', color: '#9fe8ff', padding: 12, fontFamily: 'monospace', fontSize: 12 }}>
              {shownLogs.length ? shownLogs.map((l, i) => <div key={i}>{l}</div>) : '等待任务事件…'}
            </div>
          </Card>
        </Col>
        <Col xs={24} lg={12}>
          <Card size="small" title="执行反馈与复盘"
            extra={<Space>
              <Button size="small" onClick={() => navigate('/red/assets/profiles')}>跳转资产画像</Button>
              <Button size="small" onClick={() => navigate('/red/attack-graph')}>跳转关系路径</Button>
            </Space>}>
            {queue?.review_summary ? (
              <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 260, overflow: 'auto', fontSize: 12 }}>
                {typeof queue.review_summary === 'string' ? queue.review_summary : JSON.stringify(queue.review_summary, null, 2)}
              </pre>
            ) : <Empty description="任务完成后自动生成复盘摘要与候选经验" />}
          </Card>
        </Col>
      </Row>

      <Drawer width={640} open={!!detail} onClose={() => setDetail(null)}
        title={detail?.name} extra={detail && <Button type="primary" onClick={() => executeTask(detail)}>立即执行该任务</Button>}>
        {detail && (
          <>
            <Descriptions size="small" column={1} bordered>
              <Descriptions.Item label="任务 ID">{detail.task_id}</Descriptions.Item>
              <Descriptions.Item label="状态">{stateTag(detail.state)}</Descriptions.Item>
              <Descriptions.Item label="工具">{detail.tool_ref?.tool_key ?? '分析'}</Descriptions.Item>
              <Descriptions.Item label="重试">{detail.retry_count}/{detail.max_attempts}</Descriptions.Item>
              <Descriptions.Item label="证据">{detail.evidence_ids?.length ?? 0}</Descriptions.Item>
              <Descriptions.Item label="依赖">{detail.parent_task_id ?? '无'}</Descriptions.Item>
              <Descriptions.Item label="裁剪原因">{detail.prune_reason || '-'}</Descriptions.Item>
              <Descriptions.Item label="错误">{detail.last_error || '-'}</Descriptions.Item>
              <Descriptions.Item label="结果摘要">{detail.result_summary || '-'}</Descriptions.Item>
            </Descriptions>
            <Typography.Title level={5} style={{ marginTop: 16 }}>工具参数</Typography.Title>
            <pre style={{ background: '#f5f5f5', padding: 12, fontSize: 12 }}>{JSON.stringify(detail.task_params, null, 2)}</pre>
            <Typography.Title level={5}>知识依据（已审核）</Typography.Title>
            <pre style={{ background: '#f5f5f5', padding: 12, fontSize: 12 }}>{JSON.stringify(detail.knowledge_refs, null, 2)}</pre>
            <Typography.Title level={5}>任务事件</Typography.Title>
            <List size="small" dataSource={taskEvents} renderItem={(item) => (
              <List.Item><Typography.Text style={{ fontSize: 12 }}>{JSON.stringify(item)}</Typography.Text></List.Item>
            )} />
          </>
        )}
      </Drawer>
    </div>
  )
}
