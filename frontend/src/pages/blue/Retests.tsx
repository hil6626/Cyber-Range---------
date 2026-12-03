import { Card, Table, Tag, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'
import type { Pagination } from '../../api/types'

interface RetestItem {
  id: string
  risk_id: string
  remediation_id: string | null
  status: string
  conclusion: string
  result_summary: string
  residual_risk: string
  submitted_at: string | null
}

const STATUS_LABEL: Record<string, string> = {
  pending: '待复测',
  approved: '已批准',
  running: '复测中',
  passed: '通过',
  failed: '未通过',
  cancelled: '已取消',
}

export default function BlueRetests() {
  const { data, loading, error } = useFetch<Pagination<RetestItem>>(() => apiGet('/blue/retests'))

  return (
    <Card title="复测管理">
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<RetestItem>
        rowKey="id"
        loading={loading}
        dataSource={data?.items ?? []}
        pagination={{ pageSize: 10, total: data?.pagination.total ?? 0 }}
        columns={[
          { title: '风险', dataIndex: 'risk_id' },
          { title: '修复任务', dataIndex: 'remediation_id' },
          { title: '状态', dataIndex: 'status', render: (v: string) => STATUS_LABEL[v] ?? v },
          {
            title: '结论',
            dataIndex: 'conclusion',
            render: (v: string) =>
              v === 'passed' ? <Tag color="green">通过</Tag> : v === 'failed' ? <Tag color="red">未通过</Tag> : <span>—</span>,
          },
          { title: '结论说明', dataIndex: 'result_summary' },
          { title: '残余风险', dataIndex: 'residual_risk' },
        ]}
      />
    </Card>
  )
}
