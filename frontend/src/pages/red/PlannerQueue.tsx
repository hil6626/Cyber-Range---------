import { Card, Col, Row, Select, Table, Tag, Typography, Empty } from 'antd'
import { useEffect, useState } from 'react'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface PlanSummary {
  plan_id: string
  name: string
  status: string
  task_type: string
  version: number
}

interface QueueTask {
  task_id: string
  task_type: string
  name: string
  state: string
  retry_count: number
  max_attempts: number
  prune_reason: string
}

interface QueueGroup {
  group_name: string
  group_priority: number
  tasks: QueueTask[]
}

interface QueueData {
  plan_name: string
  status: string
  queue_groups: QueueGroup[]
  summary: { total: number; success: number; failed: number; skipped: number }
}

const STATE_LABEL: Record<string, string> = {
  waiting: '等待',
  pending: '等待',
  running: '执行中',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
  paused: '已暂停',
}

export default function PlannerQueue() {
  const plans = useFetch<PlanSummary[]>(() => apiGet('/agents/plans'))
  const [selected, setSelected] = useState<string>('')
  const [queue, setQueue] = useState<QueueData | null>(null)
  const [queueLoading, setQueueLoading] = useState(false)
  const [queueError, setQueueError] = useState('')

  useEffect(() => {
    if (!selected) {
      setQueue(null)
      return
    }
    let alive = true
    setQueueLoading(true)
    setQueueError('')
    apiGet<QueueData>(`/agents/plans/${selected}/queue`)
      .then((d) => alive && setQueue(d))
      .catch((e: unknown) => alive && setQueueError(e instanceof Error ? e.message : '队列加载失败'))
      .finally(() => alive && setQueueLoading(false))
    return () => {
      alive = false
    }
  }, [selected])

  return (
    <Card title="规划工作台 · 执行队列">
      <Row gutter={[16, 16]}>
        <Col span={12}>
          <Typography.Text>选择规划：</Typography.Text>
          <Select
            style={{ width: '100%', marginTop: 8 }}
            placeholder={plans.loading ? '加载规划中…' : '选择一个已创建的规划'}
            value={selected || undefined}
            onChange={setSelected}
            options={(plans.data ?? []).map((p) => ({
              value: p.plan_id,
              label: `${p.name}（${p.status}）`,
            }))}
          />
        </Col>
        {queue && (
          <Col span={12} style={{ textAlign: 'right' }}>
            <Tag color="blue">总任务 {queue.summary.total}</Tag>
            <Tag color="green">成功 {queue.summary.success}</Tag>
            <Tag color="red">失败 {queue.summary.failed}</Tag>
            <Tag>跳过 {queue.summary.skipped}</Tag>
          </Col>
        )}
      </Row>

      {queueError && <Typography.Text type="danger">{queueError}</Typography.Text>}

      {!selected && !queue && <Empty style={{ marginTop: 48 }} description="选择规划后查看分层执行队列" />}

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        {(queue?.queue_groups ?? []).map((group) => (
          <Col span={12} key={group.group_name}>
            <Card size="small" title={`${group.group_priority}. ${group.group_name}`}>
              <Table<QueueTask>
                rowKey="task_id"
                size="small"
                loading={queueLoading}
                dataSource={group.tasks}
                pagination={false}
                columns={[
                  { title: '任务', dataIndex: 'name' },
                  { title: '类型', dataIndex: 'task_type' },
                  {
                    title: '状态',
                    dataIndex: 'state',
                    render: (v: string) => <Tag>{STATE_LABEL[v] ?? v}</Tag>,
                  },
                  { title: '重试', dataIndex: 'retry_count' },
                  { title: '裁剪原因', dataIndex: 'prune_reason' },
                ]}
              />
            </Card>
          </Col>
        ))}
      </Row>
    </Card>
  )
}
