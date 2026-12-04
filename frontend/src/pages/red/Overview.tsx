import { Card, Col, Row, Statistic, Table, Tag, Typography } from 'antd'
import { Link } from 'react-router-dom'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Overview { assets: number; plans: number; profiles: number; evidence: number; executions: number; risks: number; recent_plans: Array<{ plan_id: string; name: string; status: string }> }

export default function RedOverview() {
  const { data, loading, error } = useFetch<Overview>(() => apiGet('/red/dashboard/overview'))
  return (
    <div>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Row gutter={16}>
        {[
          ['授权资产', data?.assets], ['规划', data?.plans], ['画像', data?.profiles],
          ['证据', data?.evidence], ['工具执行', data?.executions], ['风险', data?.risks],
        ].map(([t, v]) => <Col span={4} key={String(t)}><Card loading={loading}><Statistic title={String(t)} value={Number(v ?? 0)} /></Card></Col>)}
      </Row>
      <Card title="最近规划" style={{ marginTop: 16 }} loading={loading}>
        <Table rowKey="plan_id" pagination={false} dataSource={data?.recent_plans ?? []}
          columns={[
            { title: '名称', dataIndex: 'name', render: (v: string, r: { plan_id: string }) => <Link to={`/red/tasks/planner/${r.plan_id}`}>{v}</Link> },
            { title: '状态', dataIndex: 'status', render: (v: string) => <Tag>{v}</Tag> },
          ]} />
      </Card>
    </div>
  )
}
