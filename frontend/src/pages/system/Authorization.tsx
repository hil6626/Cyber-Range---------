import { Alert, Button, Card, Form, Input, message, Modal, Select, Space, Table, Tag, Typography } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface RecordItem { id: string; asset_id: string; status: string; authorization_version: number; operation_scope: string[]; expires_at?: string }
interface Asset { id: string; name: string; ip_address: string }

const SCOPES = ['configuration_review', 'passive_analysis', 'evidence_collection',
  'documentation_review', 'defensive_assessment', 'active_validation',
  'asset_discovery', 'behavior_simulation', 'regression_retest', 'forensics']

export default function Authorization() {
  const records = useFetch<RecordItem[]>(() => apiGet('/authorization/records'))
  const assets = useFetch<{ items: Asset[] }>(() => apiGet('/assets'))
  const [open, setOpen] = useState(false); const [form] = Form.useForm()
  const [editing, setEditing] = useState<RecordItem | null>(null); const [scopeForm] = Form.useForm()
  const create = async () => {
    try { await apiPost('/authorization/records', await form.validateFields()); message.success('授权已登记'); setOpen(false); records.reload() }
    catch (e) { message.error(String(e)) }
  }
  const revoke = async (r: RecordItem) => {
    try { await apiPost(`/authorization/records/${r.id}/revoke`, {}); message.success('授权已撤销'); records.reload() }
    catch (e) { message.error(String(e)) }
  }
  const saveScope = async () => {
    if (!editing) return
    try {
      const values = await scopeForm.validateFields()
      await apiPut(`/authorization/records/${editing.id}/scope`, values)
      message.success('授权范围已更新，版本已递增；旧规划需重新审批')
      setEditing(null); records.reload()
    } catch (e) { message.error(String(e)) }
  }
  return (
    <Card title="授权中心" extra={<Button type="primary" onClick={() => setOpen(true)}>登记授权</Button>}>
      <Typography.Paragraph type="secondary">执行前由后端二次校验：资产必须在有效授权白名单内且授权版本一致；撤销立即生效。</Typography.Paragraph>
      <Table<RecordItem> rowKey="id" loading={records.loading} dataSource={records.data ?? []}
        columns={[
          { title: '资产', dataIndex: 'asset_id', render: (v: string) => assets.data?.items.find((a) => a.id === v)?.name ?? v },
          { title: '状态', dataIndex: 'status', render: (v: string) => <Tag color={v === 'active' ? 'green' : 'red'}>{v}</Tag> },
          { title: '版本', dataIndex: 'authorization_version' },
          { title: '范围', dataIndex: 'operation_scope', render: (v: string[]) => (v ?? []).map((s) => <Tag key={s}>{s}</Tag>) },
          { title: '到期', dataIndex: 'expires_at' },
          { title: '操作', render: (_: unknown, r: RecordItem) => <Space>
            <Button size="small" disabled={r.status !== 'active'}
              onClick={() => { setEditing(r); scopeForm.setFieldsValue({ operation_scope: r.operation_scope }) }}>调整范围</Button>
            <Button size="small" danger disabled={r.status !== 'active'} onClick={() => revoke(r)}>撤销</Button>
          </Space> },
        ]} />
      <Modal title="登记授权" open={open} onOk={create} onCancel={() => setOpen(false)}>
        <Form form={form} layout="vertical" initialValues={{ operation_scope: ['configuration_review', 'passive_analysis'] }}>
          <Form.Item name="asset_id" label="资产" rules={[{ required: true }]}>
            <Select options={(assets.data?.items ?? []).map((a) => ({ value: a.id, label: `${a.name}（${a.ip_address}）` }))} />
          </Form.Item>
          <Form.Item name="operation_scope" label="授权操作范围" rules={[{ required: true }]}>
            <Select mode="multiple" options={SCOPES.map((v) => ({ value: v }))} />
          </Form.Item>
          <Form.Item name="note" label="授权说明"><Input.TextArea rows={2} placeholder="授权来源、演练窗口、审批人" /></Form.Item>
        </Form>
        <Space><Typography.Text type="secondary">请确认你拥有该资产书面授权；平台留存记录用于自证。</Typography.Text></Space>
      </Modal>
      <Modal title="调整授权范围" open={Boolean(editing)} onOk={saveScope} onCancel={() => setEditing(null)}>
        <Alert type="warning" showIcon style={{ marginBottom: 12 }}
          message="保存后授权版本 +1，已审批但未执行的旧规划需要重新审批。" />
        <Form form={scopeForm} layout="vertical">
          <Form.Item name="operation_scope" label="授权操作范围" rules={[{ required: true }]}>
            <Select mode="multiple" options={SCOPES.map((v) => ({ value: v }))} />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  )
}
