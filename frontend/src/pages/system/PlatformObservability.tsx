import { useState } from 'react'
import {
  Alert, Button, Card, Col, Descriptions, message, Row, Space, Table, Tag, Typography,
} from 'antd'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface AlertRow {
  alert_id: string; severity: string; source: string; alert_key: string; title: string
  detail?: Record<string, unknown>; status: string; first_seen_at?: string; last_seen_at?: string
  acknowledged_by?: string; resolved_at?: string; resolution_note?: string
}

const SEVERITY_COLOR: Record<string, string> = {
  critical: 'red', high: 'orange', medium: 'gold', low: 'blue',
}

export default function PlatformObservability() {
  const [status, setStatus] = useState('open')
  const platform = useFetch<Record<string, unknown>>(() => apiGet('/monitoring/platform'))
  const alerts = useFetch<AlertRow[]>(() => apiGet(`/monitoring/alerts?status=${status}`), [status])

  const act = async (row: AlertRow, action: 'acknowledge' | 'resolve') => {
    try {
      await apiPost(`/monitoring/alerts/${row.alert_id}/${action}`, { note: '' })
      message.success(action === 'acknowledge' ? '告警已确认' : '告警已解决并写入安全事件')
      alerts.reload()
    } catch (e) { message.error(String(e)) }
  }

  return (
    <Space direction="vertical" size="large" style={{ width: '100%' }}>
      <Card title="平台可观测快照" extra={<Button onClick={() => platform.reload()}>刷新</Button>}>
        {platform.error && <Typography.Text type="danger">{platform.error}</Typography.Text>}
        <Descriptions bordered size="small" column={2}>
          {Object.entries(platform.data ?? {}).map(([k, v]) => (
            <Descriptions.Item key={k} label={k}>
              {typeof v === 'object' ? <Typography.Text code>{JSON.stringify(v)}</Typography.Text> : String(v ?? '—')}
            </Descriptions.Item>
          ))}
        </Descriptions>
      </Card>

      <Card title="四级告警" extra={
        <Space>
          <Tag color={SEVERITY_COLOR.critical}>Critical 隔离失效/授权绕过/数据库不可用</Tag>
          <Tag color={SEVERITY_COLOR.high}>High 情报源停更/Agent 异常/连接器不可用</Tag>
          <Tag color={SEVERITY_COLOR.medium}>Medium 降级/积压/磁盘</Tag>
        </Space>
      }>
        <Space style={{ marginBottom: 12 }}>
          {['open', 'acknowledged', 'resolved', 'all'].map((s) => (
            <Button key={s} type={status === s ? 'primary' : 'default'} onClick={() => setStatus(s)}>{s}</Button>
          ))}
        </Space>
        {alerts.error && <Typography.Text type="danger">{alerts.error}</Typography.Text>}
        <Table<AlertRow> rowKey="alert_id" loading={alerts.loading} dataSource={alerts.data ?? []}
          pagination={{ pageSize: 12 }}
          columns={[
            { title: '级别', dataIndex: 'severity', width: 100,
              render: (v: string) => <Tag color={SEVERITY_COLOR[v] ?? 'default'}>{v}</Tag> },
            { title: '来源', dataIndex: 'source', width: 130 },
            { title: '告警键', dataIndex: 'alert_key', width: 180, ellipsis: true },
            { title: '标题', dataIndex: 'title', ellipsis: true },
            { title: '状态', dataIndex: 'status', width: 110 },
            { title: '最近出现', dataIndex: 'last_seen_at', width: 170 },
            { title: '操作', width: 180,
              render: (_: unknown, r: AlertRow) => (
                <Space>
                  <Button size="small" disabled={r.status !== 'open'}
                    onClick={() => act(r, 'acknowledge')}>确认</Button>
                  <Button size="small" disabled={r.status === 'resolved'}
                    onClick={() => act(r, 'resolve')}>解决</Button>
                </Space>
              ) },
          ]} />
      </Card>

      <Row gutter={16}>
        <Col span={12}>
          <Card size="small" title="备份与恢复演练（执行记录）">
            <Alert type="warning" showIcon
              message="生产必须实际执行：PostgreSQL 全量恢复、Qdrant 索引重建、MinIO 对象恢复、Redis 故障恢复、任务中断恢复。未执行时不得标记为已验收。" />
          </Card>
        </Col>
        <Col span={12}>
          <Card size="small" title="发布门禁">
            <Typography.Paragraph>
              CI：Dependabot、Trivy、Gitleaks、Semgrep、CodeQL、Syft、Grype；Compose 配置校验；后端测试；前端构建。
              全部通过才允许发布镜像。
            </Typography.Paragraph>
          </Card>
        </Col>
      </Row>
    </Space>
  )
}
