import { Card, Col, Row, Statistic, Table, Tag, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Overview { metrics: { api: Record<string, unknown>; agent_tasks_queued: number; agent_tasks_running: number; agent_tasks_failed_24h: number; tool_failures_24h: number; model_failures_24h: number; async_jobs_open: number; model_circuit: Record<string, unknown> }; collected_at: string }
interface Alert { level: string; code: string; message: string }
interface AlertResponse { items: Alert[] }

export default function Monitoring() {
  const overview = useFetch<Overview>(() => apiGet('/monitoring/overview'))
  const alerts = useFetch<AlertResponse>(() => apiGet('/monitoring/alerts'))
  const services = useFetch<Array<Record<string, unknown>>>(() => apiGet('/system/services'))
  const m = overview.data?.metrics
  return (
    <div>
      <Row gutter={16}>
        {[
          ['排队任务', m?.agent_tasks_queued], ['运行任务', m?.agent_tasks_running],
          ['24h 失败任务', m?.agent_tasks_failed_24h], ['24h 工具失败', m?.tool_failures_24h],
          ['24h 模型失败', m?.model_failures_24h], ['未完成异步任务', m?.async_jobs_open],
        ].map(([t, v]) => <Col span={4} key={String(t)}><Card loading={overview.loading}><Statistic title={String(t)} value={Number(v ?? 0)} /></Card></Col>)}
      </Row>
      <Card title="告警" style={{ marginTop: 16 }} loading={alerts.loading}>
        {(alerts.data?.items ?? []).length === 0 ? <Typography.Text type="success">当前无告警</Typography.Text> : (alerts.data?.items ?? []).map((a, idx) => <div key={`${a.code}-${idx}`}><Tag color={a.level === 'critical' ? 'red' : 'orange'}>{a.level}</Tag>{a.code}：{a.message}</div>)}
      </Card>
      <Card title="依赖服务状态" style={{ marginTop: 16 }} loading={services.loading}>
        <Table rowKey="name" pagination={false} dataSource={services.data ?? []}
          columns={[
            { title: '服务', dataIndex: 'name' },
            { title: '状态', render: (_: unknown, r: Record<string, unknown>) => <Tag color={r.healthy ? 'green' : r.configured ? 'orange' : 'default'}>{String(r.status ?? (r.healthy ? 'healthy' : 'not_configured'))}</Tag> },
            { title: '详情', render: (_: unknown, r: Record<string, unknown>) => <Typography.Text style={{ fontSize: 12 }}>{JSON.stringify(r)}</Typography.Text> },
          ]} />
      </Card>
      <Card title="API 指标快照" style={{ marginTop: 16 }} loading={overview.loading}>
        <pre style={{ fontSize: 12 }}>{JSON.stringify(m?.api ?? {}, null, 2)}</pre>
        <pre style={{ fontSize: 12 }}>{JSON.stringify(m?.model_circuit ?? {}, null, 2)}</pre>
      </Card>
    </div>
  )
}
