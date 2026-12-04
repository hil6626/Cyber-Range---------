import { Button, Card, Col, Input, Row, Tag, Typography, Empty } from 'antd'
import { useState } from 'react'
import { apiPost } from '../../api/modules'

interface SourceHit {
  document_id: string
  file_path: string
  snippet: string
  confidence: number
  source_type: string
  matched_by: string
  advisory_only: boolean
}

interface SearchResponse {
  results: SourceHit[]
  degraded: boolean
  embedding_provider: string
  extraction_prompt: string
}

export default function KnowledgeSearch() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<SourceHit[]>([])
  const [meta, setMeta] = useState<SearchResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const onSearch = async () => {
    setLoading(true)
    setError('')
    try {
      const resp = await apiPost<SearchResponse>('/knowledge/source-search', { query })
      setResults(resp.results)
      setMeta(resp)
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
            placeholder="输入场景、框架或依赖关键词，如 spring / 上传 / sql"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onSearch={onSearch}
            enterButton="检索"
            loading={loading}
          />
        </Col>
      </Row>

      {meta && (
        <Typography.Paragraph type="secondary" style={{ marginTop: 12, fontSize: 12 }}>
          召回 {results.length} 条 · Embedding：{meta.embedding_provider} · {meta.degraded ? '降级为本地确定性向量' : '向量服务正常'} ·
          低置信（＜0.4）仅参考，不自动生成验证任务
        </Typography.Paragraph>
      )}
      {error && <Typography.Text type="danger">{error}</Typography.Text>}

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        {results.length === 0 && !loading && <Empty description="暂无匹配的已审核知识文档" />}
        {results.map((hit) => (
          <Col span={12} key={`${hit.document_id}-${hit.matched_by}`}>
            <Card size="small" title={hit.file_path}
              extra={<Tag color={hit.confidence >= 0.7 ? 'green' : hit.confidence >= 0.4 ? 'gold' : 'default'}>
                {hit.confidence.toFixed(3)}
              </Tag>}>
              <Tag>{hit.source_type}</Tag><Tag>{hit.matched_by}</Tag>
              {hit.advisory_only && <Tag color="orange">仅供参考</Tag>}
              <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: 8 }}>
                {hit.snippet.slice(0, 260)}
              </Typography.Paragraph>
            </Card>
          </Col>
        ))}
      </Row>
      {meta?.extraction_prompt && (
        <Card size="small" title="实体抽取 Prompt（已内置，供审核追溯）" style={{ marginTop: 16 }}>
          <pre style={{ maxHeight: 240, overflow: 'auto', fontSize: 12 }}>{meta.extraction_prompt}</pre>
        </Card>
      )}
    </Card>
  )
}
