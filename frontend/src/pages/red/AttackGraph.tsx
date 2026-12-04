import { useMemo, useState } from 'react'
import {
  Button, Card, Descriptions, Divider, Drawer, Empty, Select, Space, Table, Tag, Timeline, Typography,
} from 'antd'
import LayeredGraph, { LayerNode, LayerEdge, STAGE_ORDER } from '../../components/LayeredGraph'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Graph {
  nodes: LayerNode[]
  edges: LayerEdge[]
  note?: string
  legend?: Record<string, string>
  stages?: Array<{ no: number; name: string }>
}

const STATUS_LABEL: Record<string, { text: string; color: string }> = {
  reasoning: { text: 'AI 推理', color: 'purple' },
  running: { text: '执行中', color: 'blue' },
  success: { text: '成功', color: 'green' },
  failed: { text: '失败', color: 'red' },
  bypassed: { text: '被拦截/跳过', color: 'gold' },
}

export default function AttackGraph() {
  const { data, loading, error, reload } = useFetch<Graph>(() => apiGet('/red/attack-graph'))
  const [planId, setPlanId] = useState<string | undefined>()
  const [status, setStatus] = useState<string | undefined>()
  const [selected, setSelected] = useState<LayerNode | null>(null)

  const allNodes = data?.nodes ?? []
  const plans = allNodes.filter((n) => n.type === 'plan')

  const activePlan = planId ?? plans[0]?.id
  const nodes = useMemo(() => allNodes.filter((n) => {
    if (n.type === 'plan') return n.id === activePlan
    const owner = (n as LayerNode & { plan_id?: string }).plan_id
    if (owner && owner !== activePlan) return false
    if (status && n.status !== status) return false
    return true
  }), [allNodes, activePlan, status])

  const edges = (data?.edges ?? []).filter(
    (e) => nodes.some((n) => n.id === e.source) && nodes.some((n) => n.id === e.target),
  )

  const tasks = nodes.filter((n) => n.type === 'task')
  const timelineEvents = tasks
    .filter((t) => t.created_at)
    .sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)))

  return (
    <Card
      title="攻击链路可视化（授权评估过程回放）"
      loading={loading}
      extra={<Typography.Text type="secondary">{data?.note ?? '仅展示已发生的评估步骤，不生成利用链'}</Typography.Text>}
    >
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Space wrap style={{ marginBottom: 12 }}>
        <Select style={{ minWidth: 220 }} placeholder="选择规划" value={activePlan}
          onChange={setPlanId}
          options={plans.map((p) => ({ value: p.id, label: p.label }))} />
        <Select allowClear style={{ width: 160 }} placeholder="按状态过滤" value={status} onChange={setStatus}
          options={Object.entries(STATUS_LABEL).map(([v, o]) => ({ value: v, label: o.text }))} />
        <Button size="small" onClick={() => reload()}>刷新</Button>
        <Tag color="blue">阶段 {STAGE_ORDER.length} · 任务 {tasks.length}</Tag>
      </Space>
      {!plans.length ? <Empty description="暂无评估规划，请先在规划工作台创建" /> : (
        <>
          <LayeredGraph nodes={nodes} edges={edges} groupOrder={STAGE_ORDER}
            groupOf={(n) => (n.type === 'plan' ? '入口' : String(n.stage_name || '中间状态'))}
            onNodeClick={setSelected} selectedId={selected?.id} emptyText="该规划下暂无任务节点" />
          <Divider orientation="left" plain>执行时间轴</Divider>
          <Timeline
            items={timelineEvents.map((t) => ({
              color: t.status === 'failed' ? 'red' : t.status === 'success' ? 'green' : 'blue',
              children: (
                <Space direction="vertical" size={0}>
                  <Typography.Text strong>{`${t.stage_name} · ${t.label}`}</Typography.Text>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {`${STATUS_LABEL[String(t.status)]?.text || t.status} · ${t.created_at ? new Date(String(t.created_at)).toLocaleString() : '-'}`}
                    {typeof t.evidence_count === 'number' ? ` · 证据 ${t.evidence_count}` : ''}
                  </Typography.Text>
                </Space>
              ),
            }))}
          />
          <Table size="small" rowKey="id" pagination={{ pageSize: 10 }} dataSource={tasks}
            columns={[
              { title: '阶段', dataIndex: 'stage_name', width: 100 },
              { title: '任务', dataIndex: 'label' },
              { title: '类型', dataIndex: 'data', render: (v: Record<string, unknown>) => <Tag>{String(v?.task_type ?? '-')}</Tag> },
              {
                title: '状态', dataIndex: 'status', render: (v: string) => (
                  <Tag color={STATUS_LABEL[v]?.color || 'default'}>{STATUS_LABEL[v]?.text || v}</Tag>
                ),
              },
              { title: '证据', dataIndex: 'evidence_count' },
              {
                title: '耗时', dataIndex: 'duration_ms',
                render: (v: number) => (typeof v === 'number' ? `${(v / 1000).toFixed(1)}s` : '-'),
              },
              { title: '操作', render: (_: unknown, r: LayerNode) => <Button size="small" type="link" onClick={() => setSelected(r)}>详情</Button> },
            ]} />
        </>
      )}
      <Drawer width={520} open={!!selected} onClose={() => setSelected(null)} title={selected?.label}>
        {!selected ? <Empty /> : (
          <Descriptions column={1} size="small" bordered>
            <Descriptions.Item label="阶段">{String(selected.stage_name ?? '-')}</Descriptions.Item>
            <Descriptions.Item label="状态">
              <Tag color={STATUS_LABEL[String(selected.status)]?.color || 'default'}>
                {STATUS_LABEL[String(selected.status)]?.text || selected.status}
              </Tag>
              {selected.raw_status ? (
                <Typography.Text type="secondary">{`（原始：${String(selected.raw_status)}）`}</Typography.Text>
              ) : null}
            </Descriptions.Item>
            <Descriptions.Item label="尝试次数">{String(selected.attempt_count ?? 1)}</Descriptions.Item>
            <Descriptions.Item label="证据数">{String(selected.evidence_count ?? 0)}</Descriptions.Item>
            <Descriptions.Item label="开始时间">
              {selected.created_at ? new Date(String(selected.created_at)).toLocaleString() : '-'}
            </Descriptions.Item>
            <Descriptions.Item label="结果摘要">
              {String((selected.data as Record<string, unknown>)?.summary ?? '-')}
            </Descriptions.Item>
            <Descriptions.Item label="失败原因">
              {String((selected.data as Record<string, unknown>)?.last_error ?? '-')}
            </Descriptions.Item>
            <Descriptions.Item label="跳过原因">
              {String((selected.data as Record<string, unknown>)?.prune_reason ?? '-')}
            </Descriptions.Item>
          </Descriptions>
        )}
      </Drawer>
    </Card>
  )
}
