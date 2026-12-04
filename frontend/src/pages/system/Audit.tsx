import { useState } from 'react'
import {
  Button, Card, Descriptions, Input, message, Popconfirm, Select, Space, Table, Tag, Typography,
} from 'antd'
import { api as http } from '../../api/client'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Event {
  id: string; event_type: string; actor_id: string; resource_type: string
  resource_id: string; result: string; ip_address: string; created_at: string
}

interface Retention {
  retention_days: number; total_events: number; earliest_event_at?: string
  options: number[]; note: string
}

export default function Audit() {
  const [eventType, setEventType] = useState('')
  const [result, setResult] = useState('')
  const [days, setDays] = useState<number | undefined>()
  const [exporting, setExporting] = useState(false)

  const { data, loading, reload } = useFetch<Event[]>(
    () => apiGet(`/audit/events?limit=200&event_type=${eventType}&result=${result}`),
    [eventType, result],
  )
  const retention = useFetch<Retention>(() => apiGet('/audit/retention'))

  const exportCsv = async () => {
    setExporting(true)
    try {
      const resp = await http.get('/audit/export', {
        params: { event_type: eventType || undefined, result: result || undefined, limit: 20000 },
        responseType: 'blob',
      })
      const url = URL.createObjectURL(resp.data as Blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '')}.csv`
      a.click()
      URL.revokeObjectURL(url)
      message.success('审计日志已导出（仅本地文件，不外发）')
    } catch (e) { message.error(String(e)) } finally { setExporting(false) }
  }

  const saveRetention = async (value: number | undefined) => {
    setDays(value)
    try {
      await http.put('/audit/retention', { retention_days: value ?? 0 })
      message.success('保留策略已更新')
      retention.reload()
    } catch (e) { message.error(String(e)) }
  }

  const purge = async () => {
    try {
      const res = await apiPost<{ purged: number; candidate?: number; note?: string }>(
        '/audit/retention/purge', { dry_run: false })
      if (res.note) message.info(res.note)
      else message.success(`已清理 ${res.purged} 条过期日志`)
      reload()
      retention.reload()
    } catch (e) { message.error(String(e)) }
  }

  const current = days ?? retention.data?.retention_days ?? 0

  return (
    <Card
      title="审计日志"
      extra={
        <Space wrap>
          <Input.Search placeholder="事件类型" allowClear onSearch={setEventType} style={{ width: 180 }} />
          <Select allowClear placeholder="结果" style={{ width: 140 }} onChange={setResult}
            options={[{ value: 'success' }, { value: 'failure' }, { value: 'denied' }]} />
          <Button loading={exporting} onClick={exportCsv}>导出 CSV</Button>
        </Space>
      }
    >
      <Typography.Paragraph type="secondary">
        审计日志只读；记录请求 ID 与脱敏来源 IP。日志仅保存在本地数据库/本地文件，可手动导出，不向外部地址推送。
      </Typography.Paragraph>

      <Descriptions size="small" column={3} bordered style={{ marginBottom: 12 }}>
        <Descriptions.Item label="当前保留策略">
          {current === 0 ? '不自动清理' : `${current} 天`}
        </Descriptions.Item>
        <Descriptions.Item label="日志总量">{retention.data?.total_events ?? '-'}</Descriptions.Item>
        <Descriptions.Item label="最早记录">
          {retention.data?.earliest_event_at
            ? new Date(retention.data.earliest_event_at).toLocaleString() : '-'}
        </Descriptions.Item>
        <Descriptions.Item label="调整保留周期" span={2}>
          <Space>
            <Select style={{ width: 160 }} value={current} onChange={saveRetention}
              options={[
                { value: 0, label: '不自动清理（0）' },
                { value: 7, label: '7 天' },
                { value: 30, label: '30 天' },
                { value: 90, label: '90 天' },
              ]} />
            <Popconfirm title={`将删除本地审计日志中超过 ${current} 天的记录，且不可恢复，确认？`}
              disabled={current === 0} onConfirm={purge}>
              <Button danger disabled={current === 0}>立即清理过期日志</Button>
            </Popconfirm>
          </Space>
        </Descriptions.Item>
        <Descriptions.Item label="说明">{retention.data?.note ?? '0 表示不清理'}</Descriptions.Item>
      </Descriptions>

      <Table<Event> rowKey="id" loading={loading} dataSource={data ?? []} pagination={{ pageSize: 20 }}
        columns={[
          {
            title: '时间', dataIndex: 'created_at', width: 180,
            render: (v: string) => (v ? new Date(v).toLocaleString() : '-'),
          },
          { title: '事件', dataIndex: 'event_type' },
          { title: '操作者', dataIndex: 'actor_id', ellipsis: true },
          {
            title: '资源', render: (_: unknown, r: Event) => `${r.resource_type}:${r.resource_id}`,
          },
          {
            title: '结果', dataIndex: 'result', width: 90,
            render: (v: string) => <Tag color={v === 'success' ? 'green' : 'red'}>{v}</Tag>,
          },
          { title: 'IP', dataIndex: 'ip_address', width: 140 },
        ]} />
    </Card>
  )
}
