import { Card, Table, Tag, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'
import type { Pagination } from '../../api/types'

interface RemediationItem {
  id: string
  risk_id: string
  title: string
  status: string
  assignee_id: string | null
  description: string
  steps: { action: string; detail: string; target: string }[]
  residual_risk: string
  due_at: string | null
  completed_at: string | null
}

const STATUS_LABEL: Record<string, string> = {
  pending: '待处理',
  assigned: '已分派',
  in_progress: '进行中',
  pending_retest: '待复测',
  completed: '已完成',
  cannot_fix: '无法修复',
  reopened: '重新打开',
}

export default function BlueRemediations() {
  const { data, loading, error } = useFetch<Pagination<RemediationItem>>(() =>
    apiGet('/blue/remediations'),
  )

  return (
    <Card title="修复管理">
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<RemediationItem>
        rowKey="id"
        loading={loading}
        dataSource={data?.items ?? []}
        pagination={{ pageSize: 10, total: data?.pagination.total ?? 0 }}
        columns={[
          { title: '修复任务', dataIndex: 'title' },
          { title: '关联风险', dataIndex: 'risk_id' },
          { title: '状态', dataIndex: 'status', render: (v: string) => STATUS_LABEL[v] ?? v },
          {
            title: '修复步骤',
            dataIndex: 'steps',
            render: (steps: RemediationItem['steps']) => (
              <span>{steps?.length ? `${steps.length} 项动作` : '—'}</span>
            ),
          },
          {
            title: '残余风险',
            dataIndex: 'residual_risk',
            render: (v: string) => (v ? <Tag color="orange">{v}</Tag> : <span>—</span>),
          },
        ]}
      />
    </Card>
  )
}
