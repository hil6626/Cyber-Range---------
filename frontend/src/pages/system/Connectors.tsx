import { useState } from 'react'
import {
  Alert, Button, Card, Drawer, Form, Input, InputNumber, Modal, message, Select, Space, Switch,
  Table, Tag, Typography,
} from 'antd'
import { apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Operation {
  name: string; method: string; path: string
  query_schema?: Record<string, string>; body_schema?: Record<string, string>
}

interface Connector {
  id: string; connector_key: string; name: string; connector_type: string; vendor: string
  version?: string; base_url: string; health_path: string; auth_type: string
  credential_ref?: string; supported_operations: Operation[]; timeout_seconds: number
  rate_limit_per_minute: number; enabled: boolean; verify_tls: boolean; status: string
  last_health_at?: string; last_success_at?: string; last_error?: string
  config?: Record<string, unknown>
}

interface Execution {
  execution_id: string; operation: string; status: string; http_status?: number
  duration_ms: number; error_code?: string; evidence_id?: string; created_at?: string
}

const STATUS_COLOR: Record<string, string> = {
  healthy: 'green', ok: 'green', unknown: 'default', credential_missing: 'gold',
  unreachable: 'red', error: 'red', disabled: 'default',
}

export default function Connectors() {
  const { data, loading, error, reload } = useFetch<{ items: Connector[]; total: number }>(
    () => apiGet('/connectors'))
  const [editing, setEditing] = useState<Connector | null>(null)
  const [executing, setExecuting] = useState<Connector | null>(null)
  const [executions, setExecutions] = useState<Execution[]>([])
  const [executionsOpen, setExecutionsOpen] = useState(false)
  const [form] = Form.useForm()
  const [execForm] = Form.useForm()
  const [busy, setBusy] = useState('')

  const bootstrap = async () => {
    setBusy('bootstrap')
    try {
      await apiPost('/connectors/bootstrap-defaults')
      message.success('已补齐 20 个内置连接器模板；默认未启用')
      reload()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const save = async () => {
    if (!editing) return
    try {
      const values = await form.validateFields()
      await apiPut(`/connectors/${editing.id}`, values)
      message.success('连接器配置已更新；未配置凭据时状态为 credential_missing')
      setEditing(null); reload()
    } catch (e) { message.error(String(e)) }
  }

  const health = async (row: Connector) => {
    setBusy(row.id)
    try {
      const r = await apiPost<{ status: string; detail?: string }>(`/connectors/${row.id}/health`)
      message.success(`健康检查：${r.status}${r.detail ? ` / ${r.detail}` : ''}`)
      reload()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const openExecutions = async (row: Connector) => {
    setExecutionsOpen(true); setExecutions([])
    try {
      setExecutions(await apiGet<Execution[]>(`/connectors/${row.id}/executions?limit=50`))
    } catch (e) { message.error(String(e)) }
  }

  const execute = async () => {
    if (!executing) return
    try {
      const v = await execForm.validateFields()
      const params = v.params ? JSON.parse(v.params) : {}
      const body = v.body ? JSON.parse(v.body) : {}
      const r = await apiPost<{ status: string; execution_id: string; evidence_id?: string }>(
        `/connectors/${executing.id}/execute`,
        { operation: v.operation, params, body, path_params: {} })
      message.success(`执行 ${r.status}，证据 ${r.evidence_id ?? '—'}`)
      setExecuting(null)
    } catch (e) { message.error(String(e)) }
  }

  return (
    <Card title="外部安全连接器" extra={
      <Space>
        <Button onClick={bootstrap} loading={busy === 'bootstrap'}>补齐内置模板</Button>
        <Button onClick={() => reload()}>刷新</Button>
      </Space>
    }>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="连接器是统一执行边界：只允许声明过的相对路径和登记操作；凭据从保险箱按 credential_ref 解密；每次调用写执行记录和证据。默认全部停用。" />
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<Connector> rowKey="id" loading={loading} dataSource={data?.items ?? []}
        pagination={{ pageSize: 15 }} scroll={{ x: 1300 }}
        columns={[
          { title: 'Key', dataIndex: 'connector_key', width: 150 },
          { title: '名称', dataIndex: 'name', width: 230 },
          { title: '类型', dataIndex: 'connector_type', width: 80 },
          { title: '厂商', dataIndex: 'vendor', width: 110 },
          { title: '地址', dataIndex: 'base_url', width: 260, ellipsis: true },
          { title: '认证', dataIndex: 'auth_type', width: 90 },
          { title: '状态', dataIndex: 'status', width: 130,
            render: (v: string, r) => <Tag color={STATUS_COLOR[v] ?? 'default'}>{v}{r.enabled ? '' : ' / 停用'}</Tag> },
          { title: '最近成功', dataIndex: 'last_success_at', width: 170,
            render: (v?: string) => v ?? '—' },
          { title: '错误', dataIndex: 'last_error', width: 180, ellipsis: true },
          { title: '操作', width: 300, fixed: 'right' as const,
            render: (_: unknown, r: Connector) => (
              <Space>
                <Button size="small" loading={busy === r.id} onClick={() => health(r)}>健康</Button>
                <Button size="small" onClick={() => { setEditing(r); form.setFieldsValue(r) }}>配置</Button>
                <Button size="small" disabled={!r.enabled}
                  onClick={() => { setExecuting(r); execForm.resetFields() }}>执行</Button>
                <Button size="small" onClick={() => openExecutions(r)}>记录</Button>
              </Space>
            ) },
        ]} />

      <Drawer title={`配置连接器：${editing?.name ?? ''}`} open={Boolean(editing)}
        onClose={() => setEditing(null)} width={560} extra={<Button type="primary" onClick={save}>保存</Button>}>
        <Form form={form} layout="vertical">
          <Form.Item name="enabled" label="启用（生产启用前先完成健康检查）" valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="base_url" label="Base URL"><Input placeholder="https://vendor.example" /></Form.Item>
          <Form.Item name="health_path" label="健康检查相对路径"><Input /></Form.Item>
          <Form.Item name="auth_type" label="认证方式">
            <Select options={['none', 'bearer', 'api_key', 'basic'].map((v) => ({ value: v, label: v }))} />
          </Form.Item>
          <Form.Item name="credential_ref" label="保险箱凭据引用"><Input placeholder="secret ref，禁止填写明文" /></Form.Item>
          <Form.Item name="timeout_seconds" label="超时秒"><InputNumber min={1} max={300} style={{ width: '100%' }} /></Form.Item>
          <Form.Item name="rate_limit_per_minute" label="每分钟限速"><InputNumber min={1} max={6000} style={{ width: '100%' }} /></Form.Item>
          <Form.Item name="verify_tls" label="校验 TLS 证书" valuePropName="checked"><Switch /></Form.Item>
          <Typography.Paragraph type="secondary">
            不配置凭据时保存为 credential_missing，不会假装已联通。API 连接器只接受模板中声明的 GET/POST 相对路径。
          </Typography.Paragraph>
        </Form>
      </Drawer>

      <Modal title={`执行连接器：${executing?.name ?? ''}`} open={Boolean(executing)}
        onCancel={() => setExecuting(null)} onOk={execute} okText="执行并留证据" width={620}>
        <Form form={execForm} layout="vertical">
          <Form.Item name="operation" label="操作（白名单）" rules={[{ required: true }]}>
            <Select options={(executing?.supported_operations ?? []).map((op) => ({
              value: op.name, label: `${op.name} · ${op.method} ${op.path}`,
            }))} />
          </Form.Item>
          <Form.Item name="params" label="Query 参数 JSON"><Input.TextArea rows={3} placeholder='{"limit": 10}' /></Form.Item>
          <Form.Item name="body" label="Body JSON（仅 POST）"><Input.TextArea rows={3} placeholder='{}' /></Form.Item>
        </Form>
      </Modal>

      <Drawer title="连接器执行记录" open={executionsOpen} onClose={() => setExecutionsOpen(false)} width={760}>
        <Table<Execution> rowKey="execution_id" dataSource={executions} pagination={{ pageSize: 12 }}
          columns={[
            { title: '执行 ID', dataIndex: 'execution_id', ellipsis: true },
            { title: '操作', dataIndex: 'operation', width: 120 },
            { title: '状态', dataIndex: 'status', width: 90 },
            { title: 'HTTP', dataIndex: 'http_status', width: 70 },
            { title: '耗时(ms)', dataIndex: 'duration_ms', width: 90 },
            { title: '证据', dataIndex: 'evidence_id', ellipsis: true },
            { title: '时间', dataIndex: 'created_at', width: 170 },
          ]} />
      </Drawer>
    </Card>
  )
}
