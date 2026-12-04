import { Card, Col, Row, Statistic, Tag, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Dashboard {
  providers: number; models: number; documents: number; documents_approved: number
  model_calls: number; plans: number; risks: number
  gateway?: Record<string, unknown>
  integration?: Record<string, unknown>
}

export default function AiOverview() {
  const { data, loading, error } = useFetch<Dashboard>(() => apiGet('/ai/dashboard'))
  return (
    <div>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Row gutter={16}>
        {[
          ['模型供应商', data?.providers], ['模型', data?.models], ['知识文档', data?.documents],
          ['已审核', data?.documents_approved], ['模型调用', data?.model_calls],
          ['规划', data?.plans], ['风险', data?.risks],
        ].map(([t, v]) => <Col span={6} key={String(t)} style={{ marginBottom: 16 }}><Card loading={loading}><Statistic title={String(t)} value={Number(v ?? 0)} /></Card></Col>)}
      </Row>
      <Card title="模型网关与集成状态" loading={loading}>
        <pre style={{ fontSize: 12 }}>{JSON.stringify(data?.gateway ?? {}, null, 2)}</pre>
        <pre style={{ fontSize: 12 }}>{JSON.stringify(data?.integration ?? {}, null, 2)}</pre>
        <Typography.Text type="secondary"><Tag color="blue">数据驻留</Tag>向量化与知识库可全部本地完成；外部模型调用仅在配置后启用。</Typography.Text>
      </Card>
    </div>
  )
}
