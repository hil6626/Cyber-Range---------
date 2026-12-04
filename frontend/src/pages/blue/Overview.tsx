import { Card, Col, Row, Statistic, Table, Tag } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Overview {
  total?: number
  by_severity?: Record<string, number>
  by_status?: Record<string, number>
  open_remediations?: number
  retest_pass_rate?: number | null
  top_assets?: Array<{ name: string; risks: number }>
  trend?: Array<{ date: string; count: number }>
}

export default function BlueOverview() {
  const { data, loading } = useFetch<Overview>(() => apiGet('/blue/overview'))
  return (
    <div>
      <Row gutter={16}>
        {[
          ['风险总数', data?.total], ['待修复', data?.open_remediations],
          ['复测通过率', data?.retest_pass_rate == null ? 'N/A' : `${Math.round(Number(data.retest_pass_rate) * 100)}%`],
          ['近 14 天新增日', data?.trend?.length ?? 0],
        ].map(([title, value]) => (
          <Col span={6} key={String(title)}><Card loading={loading}><Statistic title={String(title)} value={String(value ?? 0)} /></Card></Col>
        ))}
      </Row>
      <Card title="风险等级分布" style={{ marginTop: 16 }} loading={loading}>
        {Object.entries(data?.by_severity ?? {}).map(([k, v]) => <Tag key={k} color="red" style={{ marginBottom: 8 }}>{k}: {v}</Tag>)}
      </Card>
      <Card title="风险高发资产" style={{ marginTop: 16 }} loading={loading}>
        <Table rowKey="name" pagination={false} dataSource={data?.top_assets ?? []}
          columns={[{ title: '资产', dataIndex: 'name' }, { title: '风险数', dataIndex: 'risks' }]} />
      </Card>
    </div>
  )
}
