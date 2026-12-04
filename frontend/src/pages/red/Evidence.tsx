import { Button, Card, Form, Input, message, Modal, Space, Table, Tag, Upload } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { tokenStore } from '../../api/client'
import { useFetch } from '../../hooks/useFetch'

interface Evidence { id: string; title: string; evidence_type: string; source_type: string; sha256: string; file_size: number; verify_status: string; archived: boolean; created_at: string }

export default function EvidencePage() {
  const { data, loading, reload } = useFetch<Evidence[]>(() => apiGet('/evidence'))
  const [open, setOpen] = useState(false); const [file, setFile] = useState<File | null>(null)
  const [form] = Form.useForm(); const [busy, setBusy] = useState(false)

  const upload = async () => {
    const values = await form.validateFields()
    if (!file) { message.warning('请选择证据文件'); return }
    const body = new FormData()
    body.append('file', file); body.append('title', values.title)
    body.append('evidence_type', values.evidence_type || 'artifact')
    setBusy(true)
    try {
      const resp = await fetch('/api/v1/evidence/upload', { method: 'POST', headers: { Authorization: `Bearer ${tokenStore.access ?? ''}` }, body })
      if (!resp.ok) throw new Error(await resp.text())
      message.success('证据已落盘并计算 SHA-256'); setOpen(false); reload()
    } catch (e) { message.error(String(e)) } finally { setBusy(false) }
  }

  const verify = async (e: Evidence) => {
    try { const r = await apiPost<Record<string, unknown>>(`/evidence/${e.id}/verify`, {}); message.success(`校验：${JSON.stringify(r)}`) }
    catch (err) { message.error(String(err)) }
  }

  const download = async (e: Evidence) => {
    const resp = await fetch(`/api/v1/evidence/${e.id}/download`, { headers: { Authorization: `Bearer ${tokenStore.access ?? ''}` } })
    if (!resp.ok) { message.error(`下载失败 HTTP ${resp.status}`); return }
    const blob = await resp.blob(); const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.href = url; a.download = e.title; a.click(); URL.revokeObjectURL(url)
  }

  return (
    <Card title="证据中心" extra={<Button type="primary" onClick={() => setOpen(true)}>上传证据</Button>}>
      <Table<Evidence> rowKey="id" loading={loading} dataSource={data ?? []}
        columns={[
          { title: '标题', dataIndex: 'title' }, { title: '类型', dataIndex: 'evidence_type' },
          { title: '来源', dataIndex: 'source_type' }, { title: '大小', dataIndex: 'file_size' },
          { title: 'SHA256', dataIndex: 'sha256', ellipsis: true },
          { title: '校验', dataIndex: 'verify_status', render: (v: string) => <Tag color={v === 'valid' ? 'green' : 'gold'}>{v}</Tag> },
          { title: '归档', dataIndex: 'archived', render: (v: boolean) => (v ? '是' : '否') },
          { title: '操作', render: (_: unknown, e: Evidence) => <Space>
            <Button size="small" onClick={() => verify(e)}>校验</Button>
            <Button size="small" onClick={() => download(e)}>下载</Button>
          </Space> },
        ]} />
      <Modal title="上传证据" open={open} onOk={upload} confirmLoading={busy} onCancel={() => setOpen(false)}>
        <Form form={form} layout="vertical" initialValues={{ evidence_type: 'artifact' }}>
          <Form.Item name="title" label="标题" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="evidence_type" label="类型"><Input /></Form.Item>
          <Upload beforeUpload={(f) => { setFile(f); return false }} maxCount={1}>选择文件</Upload>
        </Form>
      </Modal>
    </Card>
  )
}
