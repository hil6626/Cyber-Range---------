import { Card, Table, Tag, Typography } from 'antd'
import { Link } from 'react-router-dom'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'
import type { Pagination } from '../../api/types'

interface RiskItem {
  id: string
  title: string
  severity: string
  category: string
  asset_id: string | null
  status: string
  source: string
}

const SEVERITY_COLOR: Record<string, string> = {
  critical: 'red',
  high: 'volcano',
  medium: 'orange',
  low: 'blue',
  info: 'default',
}

const STATUS_LABEL: Record<string, string> = {
  open: '待处理',
  acknowledged: '已确认',
  in_remediation: '修复中',
  retesting: '复测中',
  resolved: '已解决',
  reopened: '重新打开',
  closed: '已关闭',
}

export default function BlueRisks() {
  const { data, loading, error } = useFetch<Pagination<RiskItem>>(() => apiGet('/blue/risks'))

  return (
    <Card title="风险列表" extra={<Typography.Text type="secondary">经筛选的脱敏风险快照</Typography.Text>}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<RiskItem>
        rowKey="id"
        loading={loading}
        dataSource={data?.items ?? []}
        pagination={{ pageSize: 10, total: data?.pagination.total ?? 0 }}
        columns={[
          { title: '标题', dataIndex: 'title', render: (v: string, r: RiskItem) => <Link to={`/blue/risks/${r.id}`}>{v}</Link> },
          {
            title: '等级',
            dataIndex: 'severity',
            render: (v: string) => <Tag color={SEVERITY_COLOR[v] ?? 'default'}>{v}</Tag>,
          },
          { title: '类别', dataIndex: 'category' },
          { title: '状态', dataIndex: 'status', render: (v: string) => STATUS_LABEL[v] ?? v },
          { title: '来源', dataIndex: 'source' },
        ]}
      />
    </Card>
  )
}
