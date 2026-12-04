import { Button, Card, Form, Input, InputNumber, message, Modal, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Provider {
  provider_id: string; name: string; provider_type: string; base_url: string
  credential_ref: string; data_residency_region: string; egress_allowed: boolean
  enabled: boolean; timeout_seconds: number
}
interface Model { model_id: string; provider_id: string; model_name: string; model_type: string; max_context_tokens: number; enabled: boolean; data_classification: string }

export default function Models() {
  const providers = useFetch<Provider[]>(() => apiGet('/ai/providers'))
  const models = useFetch<Model[]>(() => apiGet('/ai/models'))
  const [providerOpen, setProviderOpen] = useState(false)
  const [modelOpen, setModelOpen] = useState(false)
  const [pf] = Form.useForm(); const [mf] = Form.useForm()

  const createProvider = async () => {
    try { await apiPost('/ai/providers', await pf.validateFields()); message.success('供应商已创建'); setProviderOpen(false); providers.reload() }
    catch (e) { message.error(String(e)) }
  }
  const createModel = async () => {
    try { await apiPost('/ai/models', await mf.validateFields()); message.success('模型已创建'); setModelOpen(false); models.reload() }
    catch (e) { message.error(String(e)) }
  }

  return (
    <div>
      <Card title="模型供应商" extra={<Button type="primary" onClick={() => setProviderOpen(true)}>新增供应商</Button>}>
        <Table<Provider> rowKey="provider_id" loading={providers.loading} dataSource={providers.data ?? []} pagination={false}
          columns={[
            { title: '名称', dataIndex: 'name' }, { title: '类型', dataIndex: 'provider_type' },
            { title: 'Base URL', dataIndex: 'base_url', ellipsis: true },
            { title: '数据区域', dataIndex: 'data_residency_region', width: 100 },
            { title: '外部外发', dataIndex: 'egress_allowed', width: 100,
              render: (v: boolean) => <Tag color={v ? 'orange' : 'default'}>{v ? '允许' : '禁止'}</Tag> },
            { title: '超时', dataIndex: 'timeout_seconds' },
            { title: '启用', dataIndex: 'enabled', render: (v: boolean) => <Tag color={v ? 'green' : 'default'}>{v ? '启用' : '停用'}</Tag> },
          ]} />
      </Card>
      <Card title="模型配置" style={{ marginTop: 16 }} extra={<Button type="primary" onClick={() => setModelOpen(true)}>新增模型</Button>}>
        <Typography.Paragraph type="secondary">密钥不落库，仅保存 credential_ref（环境变量/密钥管理引用）。</Typography.Paragraph>
        <Table<Model> rowKey="model_id" loading={models.loading} dataSource={models.data ?? []} pagination={false}
          columns={[
            { title: '模型', dataIndex: 'model_name' }, { title: '类型', dataIndex: 'model_type' },
            { title: '上下文', dataIndex: 'max_context_tokens' },
            { title: '密级', dataIndex: 'data_classification' },
            { title: '启用', dataIndex: 'enabled', render: (v: boolean) => <Tag color={v ? 'green' : 'default'}>{v ? '启用' : '停用'}</Tag> },
          ]} />
      </Card>
      <Modal title="新增供应商" open={providerOpen} onOk={createProvider} onCancel={() => setProviderOpen(false)}>
        <Form form={pf} layout="vertical" initialValues={{ provider_type: 'openai_compatible', timeout_seconds: 60, enabled: true, egress_allowed: false, data_residency_region: '' }}>
          <Form.Item name="name" label="名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="provider_type" label="类型"><Select options={['openai_compatible', 'anthropic', 'ollama'].map((v) => ({ value: v }))} /></Form.Item>
          <Form.Item name="base_url" label="Base URL"><Input placeholder="https://api.example.com/v1" /></Form.Item>
          <Form.Item name="credential_ref" label="凭据引用"><Input placeholder="先在系统配置·凭据保险箱创建，例如 model_vendor_x" /></Form.Item>
          <Form.Item name="data_residency_region" label="数据驻留区域" tooltip="外部模型必须填写区域；需在区域规则 allowed_model_regions 内">
            <Input placeholder="local / eu / us / sg ..." />
          </Form.Item>
          <Form.Item name="egress_allowed" label="允许外部外发" valuePropName="checked" tooltip="默认关闭；仍需区域规则 external_model_egress=true 才生效">
            <Switch />
          </Form.Item>
          <Form.Item name="timeout_seconds" label="超时（秒）"><InputNumber min={5} max={300} /></Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </Modal>
      <Modal title="新增模型" open={modelOpen} onOk={createModel} onCancel={() => setModelOpen(false)}>
        <Form form={mf} layout="vertical" initialValues={{ model_type: 'chat', max_context_tokens: 32768, enabled: true }}>
          <Form.Item name="provider_id" label="供应商" rules={[{ required: true }]}>
            <Select options={(providers.data ?? []).map((p) => ({ value: p.provider_id, label: p.name }))} />
          </Form.Item>
          <Form.Item name="model_name" label="模型名" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="model_type" label="类型"><Select options={['chat', 'embedding', 'rerank'].map((v) => ({ value: v }))} /></Form.Item>
          <Form.Item name="data_classification" label="数据密级" initialValue="internal">
            <Select options={['public', 'internal', 'confidential', 'restricted'].map((v) => ({ value: v }))} />
          </Form.Item>
          <Form.Item name="max_context_tokens" label="上下文长度"><InputNumber min={1024} max={1000000} /></Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
