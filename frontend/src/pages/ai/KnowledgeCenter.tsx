import { Card, Col, Row, Statistic, Table, Tag } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Stats { repositories?: number; documents?: number; approved?: number; pending?: number; chunks?: number; vectors?: number; degraded?: boolean }
interface Doc { document_id: string; file_path: string; review_status: string; commit_sha: string; chunk_count: number }

export default function KnowledgeCenter() {
  const stats = useFetch<Stats>(() => apiGet('/knowledge/stats'))
  const docs = useFetch<Doc[]>(() => apiGet('/knowledge/documents'))
  return (
    <div>
      <Row gutter={16}>
        {[
          ['仓库', stats.data?.repositories], ['文档', stats.data?.documents], ['已审核', stats.data?.approved],
          ['待审核', stats.data?.pending], ['切片', stats.data?.chunks], ['向量', stats.data?.vectors],
        ].map(([t, v]) => <Col span={4} key={String(t)}><Card loading={stats.loading}><Statistic title={String(t)} value={Number(v ?? 0)} /></Card></Col>)}
      </Row>
      <Card title="知识文档" style={{ marginTop: 16 }} loading={docs.loading}>
        <Table<Doc> rowKey="document_id" dataSource={docs.data ?? []} pagination={{ pageSize: 20 }}
          columns={[
            { title: '文件', dataIndex: 'file_path' },
            { title: '状态', dataIndex: 'review_status', render: (v: string) => <Tag color={v === 'approved' ? 'green' : 'gold'}>{v}</Tag> },
            { title: 'Commit', dataIndex: 'commit_sha', ellipsis: true },
            { title: '切片', dataIndex: 'chunk_count' },
          ]} />
      </Card>
    </div>
  )
}
