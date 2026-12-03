import { Button, Card, Col, Input, Row, Tag, Typography, Empty } from 'antd'
import { useState } from 'react'
import { apiPost } from '../../api/modules'

interface SourceDoc {
  document_id: string
  file_path: string
  language: string
  snippets: { start_line: number; end_line: number; snippet: string }[]
  entities: { id: string; name: string; entity_type: string }[]
  relations: { source: string; target: string; relation: string }[]
}

interface SearchResponse {
  results: SourceDoc[]
  extraction_prompt: Record<string, unknown>
}

export default function KnowledgeSearch() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<SourceDoc[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const onSearch = async () => {
    setLoading(true)
    setError('')
    try {
      const resp = await apiPost<SearchResponse>('/knowledge/source-search', { query })
      setResults(resp.results)
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : '检索失败')
    } finally {
      setLoading(false)
    }
  }

  return (
    <Card title="源码线索检索" extra={<Typography.Text type="secondary">仅检索已审核入库的知识</Typography.Text>}>
      <Row gutter={12}>
        <Col span={18}>
          <Input.Search
            placeholder="输入场景、框架或依赖关键词，如 flask / ssrf / 上传"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onSearch={onSearch}
            enterButton="检索"
            loading={loading}
          />
        </Col>
      </Row>

      {error && <Typography.Text type="danger" style={{ marginTop: 12 }}>{error}</Typography.Text>}

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        {results.length === 0 && !loading && <Empty description="暂无匹配的已审核知识文档" />}
        {results.map((doc) => (
          <Col span={12} key={doc.document_id}>
            <Card size="small" title={doc.file_path}>
              <Tag>{doc.language || 'unknown'}</Tag>
              <div style={{ marginTop: 8 }}>
                {doc.entities.map((ent) => (
                  <Tag key={ent.id} color="geekblue">{ent.name}</Tag>
                ))}
              </div>
              {doc.snippets.slice(0, 2).map((sn, i) => (
                <Typography.Paragraph key={i} type="secondary" style={{ fontSize: 12, marginTop: 8 }}>
                  L{sn.start_line}-{sn.end_line}：{sn.snippet.slice(0, 120)}
                </Typography.Paragraph>
              ))}
            </Card>
          </Col>
        ))}
      </Row>
    </Card>
  )
}
