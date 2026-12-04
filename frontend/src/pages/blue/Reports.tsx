import { Button, Card, Form, message, Select, Space, Table, Tag, Typography } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { tokenStore } from '../../api/client'
import { useFetch } from '../../hooks/useFetch'

interface Report { report_id: string; job_id: string; report_type: string; format: string; status: string; size_bytes: number; sha256: string; created_at: string }

export default function Reports() {
  const { data, loading, reload } = useFetch<Report[]>(() => apiGet('/reports'))
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)

  const generate = async () => {
    const values = await form.validateFields()
    setBusy(true)
    try { await apiPost('/reports', values); message.success('报告已生成'); reload() }
    catch (e) { message.error(String(e)) } finally { setBusy(false) }
  }

  const download = async (record: Report) => {
    const resp = await fetch(`/api/v1/reports/exports/${record.report_id}/download`, {
      headers: { Authorization: `Bearer ${tokenStore.access ?? ''}` },
    })
    if (!resp.ok) { message.error(`下载失败 HTTP ${resp.status}`); return }
    const blob = await resp.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.href = url
    a.download = `${record.report_type}_${record.report_id.slice(0, 8)}.${record.format}`; a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <Card title="蓝方评估报告"
      extra={<Space>
        <Form form={form} layout="inline" initialValues={{ report_type: 'risk', format: 'html' }}>
          <Form.Item name="report_type"><Select style={{ width: 120 }} options={[{ value: 'risk' }, { value: 'asset' }]} /></Form.Item>
          <Form.Item name="format"><Select style={{ width: 120 }} options={['html', 'markdown', 'csv', 'json', 'pdf'].map((v) => ({ value: v }))} /></Form.Item>
        </Form>
        <Button type="primary" loading={busy} onClick={generate}>生成报告</Button>
      </Space>}>
      <Typography.Paragraph type="secondary">报告仅含脱敏风险与资产字段，不写入凭据、红方内部规划与原始流量。</Typography.Paragraph>
      <Table<Report> rowKey="report_id" loading={loading} dataSource={data ?? []} pagination={{ pageSize: 10 }}
        columns={[
          { title: '类型', dataIndex: 'report_type' },
          { title: '格式', dataIndex: 'format', render: (v: string) => <Tag>{v}</Tag> },
          { title: '状态', dataIndex: 'status' },
          { title: '大小', dataIndex: 'size_bytes' },
          { title: 'SHA256', dataIndex: 'sha256', ellipsis: true },
          { title: '时间', dataIndex: 'created_at' },
          { title: '操作', render: (_: unknown, r: Report) => <Button size="small" onClick={() => download(r)}>下载</Button> },
        ]} />
    </Card>
  )
}
