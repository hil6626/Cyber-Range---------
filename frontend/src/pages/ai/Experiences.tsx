import { Card, Table, Tag } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Experience { experience_id: string; title: string; content: string; review_status: string; source_plan_id?: string; created_at: string }

export default function Experiences() {
  const { data, loading } = useFetch<Experience[]>(() => apiGet('/ai/experiences'))
  return (
    <Card title="Agent 经验库">
      <Table<Experience> rowKey="experience_id" loading={loading} dataSource={data ?? []}
        columns={[
          { title: '标题', dataIndex: 'title' },
          { title: '内容', dataIndex: 'content', ellipsis: true },
          { title: '状态', dataIndex: 'review_status', render: (v: string) => <Tag color={v === 'approved' ? 'green' : 'gold'}>{v}</Tag> },
          { title: '来源规划', dataIndex: 'source_plan_id' },
          { title: '时间', dataIndex: 'created_at' },
        ]} />
    </Card>
  )
}
