import { Button, Card, Form, Input, message, Modal, Select, Space, Table, Tag, Typography } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Asset {
  id: string; name: string; hostname: string; ip_address: string; asset_type: string
  environment: string; status: string; criticality: string
}

export default function Assets() {
  const { data, loading, error, reload } = useFetch<{ items: Asset[] }>(() => apiGet('/assets'))
  const [open, setOpen] = useState(false)
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)

  const submit = async () => {
    const values = await form.validateFields()
    setBusy(true)
    try {
      await apiPost('/assets', values)
      message.success('资产已创建；请同步登记授权记录后再执行任务')
      setOpen(false); form.resetFields(); reload()
    } catch (e) { message.error(String(e)) } finally { setBusy(false) }
  }

  return (
    <Card title="授权资产" extra={<Button type="primary" onClick={() => setOpen(true)}>新增资产</Button>}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<Asset> rowKey="id" loading={loading} dataSource={data?.items ?? []}
        pagination={{ pageSize: 10 }}
        columns={[
          { title: '资产名称', dataIndex: 'name' },
          { title: '主机名', dataIndex: 'hostname' },
          { title: 'IP', dataIndex: 'ip_address' },
          { title: '类型', dataIndex: 'asset_type' },
          { title: '环境', dataIndex: 'environment', render: (v: string) => <Tag>{v}</Tag> },
          { title: '重要性', dataIndex: 'criticality', render: (v: string) => <Tag color={v === 'high' ? 'red' : 'blue'}>{v}</Tag> },
          { title: '状态', dataIndex: 'status', render: (v: string) => <Tag color={v === 'active' ? 'green' : 'default'}>{v}</Tag> },
        ]} />
      <Modal title="新增授权资产" open={open} onOk={submit} confirmLoading={busy} onCancel={() => setOpen(false)}>
        <Form form={form} layout="vertical" initialValues={{ asset_type: 'host', environment: 'lab', criticality: 'medium' }}>
          <Form.Item name="name" label="名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="hostname" label="主机名"><Input placeholder="localhost" /></Form.Item>
          <Form.Item name="ip_address" label="IP 地址"><Input placeholder="127.0.0.1" /></Form.Item>
          <Form.Item name="asset_type" label="类型"><Select options={[{ value: 'host' }, { value: 'web' }, { value: 'api' }]} /></Form.Item>
          <Form.Item name="environment" label="环境"><Select options={[{ value: 'lab' }, { value: 'internal' }, { value: 'production' }]} /></Form.Item>
          <Form.Item name="criticality" label="重要性"><Select options={[{ value: 'low' }, { value: 'medium' }, { value: 'high' }]} /></Form.Item>
          <Form.Item name="description" label="说明"><Input.TextArea rows={2} /></Form.Item>
        </Form>
        <Space><Typography.Text type="secondary">新增资产不会自动获得执行授权，必须由管理员建立授权记录。</Typography.Text></Space>
      </Modal>
    </Card>
  )
}
