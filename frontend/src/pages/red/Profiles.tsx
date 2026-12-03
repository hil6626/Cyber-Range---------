import { Card, Table, Tag, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'
import type { Pagination } from '../../api/types'

interface ProfileItem {
  profile_id: string
  asset_id: string
  snapshot: Record<string, unknown>
  risk_summary: string
  verification_status: string
  source: string
  version: number
  updated_at: string
}

const VERIFY_LABEL: Record<string, string> = {
  unverified: '未核验',
  verified: '已核验',
  failed: '核验失败',
  condition_not_match: '条件不满足',
}

export default function RedProfiles() {
  const { data, loading, error } = useFetch<Pagination<ProfileItem>>(() =>
    apiGet('/red/assets/profiles'),
  )

  return (
    <Card title="资产画像列表" extra={<Typography.Text type="secondary">发现｜依赖｜风险线索｜验证｜结论</Typography.Text>}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<ProfileItem>
        rowKey="profile_id"
        loading={loading}
        dataSource={data?.items ?? []}
        pagination={{ pageSize: 10, total: data?.pagination.total ?? 0 }}
        columns={[
          { title: '资产', dataIndex: 'asset_id' },
          { title: '版本', dataIndex: 'version' },
          {
            title: '核验状态',
            dataIndex: 'verification_status',
            render: (v: string) => <Tag>{VERIFY_LABEL[v] ?? v}</Tag>,
          },
          { title: '风险摘要', dataIndex: 'risk_summary' },
          { title: '来源', dataIndex: 'source' },
          { title: '更新时间', dataIndex: 'updated_at' },
        ]}
      />
    </Card>
  )
}
