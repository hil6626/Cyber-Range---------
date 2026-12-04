import { Button, Card, Input, message, Space, Table, Tabs, Tag, Typography } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Doc { document_id: string; file_path: string; summary: string; extraction_mode: string }
interface Candidate { candidate_id: string; title: string; content: string }
interface Queue { documents: Doc[]; candidates: Candidate[] }

export default function KnowledgeReview() {
  const { data, loading, error, reload } = useFetch<Queue>(() => apiGet('/knowledge/review'))
  const [comments, setComments] = useState<Record<string, string>>({})
  const review = async (id: string, action: string) => {
    try {
      await apiPost(`/knowledge/documents/${id}/review`, { action, comment: comments[id] ?? '' })
      message.success(action === 'approve' ? '已通过并写入索引' : '已驳回'); reload()
    } catch (e) { message.error(String(e)) }
  }
  const reviewCandidate = async (id: string, action: string) => {
    try { await apiPost(`/knowledge/candidates/${id}/review`, { action }); message.success('候选经验已审核'); reload() }
    catch (e) { message.error(String(e)) }
  }
  return (
    <Card title="知识审核门禁" loading={loading}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Tabs items={[
        {
          key: 'docs', label: `源码文档（${data?.documents.length ?? 0}）`,
          children: <Table rowKey="document_id" dataSource={data?.documents ?? []} pagination={false}
            columns={[
              { title: '文件', dataIndex: 'file_path' },
              { title: '摘要', dataIndex: 'summary' },
              { title: '抽取方式', dataIndex: 'extraction_mode', render: (v: string) => <Tag>{v}</Tag> },
              { title: '批注', render: (_: unknown, r: Doc) => <Input size="small" placeholder="审核意见" onChange={(e) => setComments((p) => ({ ...p, [r.document_id]: e.target.value }))} /> },
              { title: '操作', render: (_: unknown, r: Doc) => <Space>
                <Button size="small" type="primary" onClick={() => review(r.document_id, 'approve')}>通过</Button>
                <Button size="small" danger onClick={() => review(r.document_id, 'reject')}>驳回</Button>
              </Space> },
            ]} />,
        },
        {
          key: 'candidates', label: `候选经验（${data?.candidates.length ?? 0}）`,
          children: <Table rowKey="candidate_id" dataSource={data?.candidates ?? []} pagination={false}
            columns={[
              { title: '标题', dataIndex: 'title' },
              { title: '内容', dataIndex: 'content', ellipsis: true },
              { title: '操作', render: (_: unknown, r: Candidate) => <Space>
                <Button size="small" type="primary" onClick={() => reviewCandidate(r.candidate_id, 'approve')}>通过</Button>
                <Button size="small" danger onClick={() => reviewCandidate(r.candidate_id, 'reject')}>驳回</Button>
              </Space> },
            ]} />,
        },
      ]} />
    </Card>
  )
}
