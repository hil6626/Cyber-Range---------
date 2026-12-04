import { Alert, Button, Card, Col, Form, Input, InputNumber, message, Row, Select, Space, Table, Tag, Typography } from 'antd'
import { useEffect, useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'

interface Asset { id: string; name: string; hostname: string; ip_address: string }
interface Tool { tool_key: string; name: string; category: string; enabled: boolean }
interface Execution { execution_id: string; tool_key: string; target: string; status: string; duration_ms: number; summary: string; created_at: string }

export default function ManualTasks() {
  const [form] = Form.useForm()
  const [assets, setAssets] = useState<Asset[]>([])
  const [tools, setTools] = useState<Tool[]>([])
  const [executions, setExecutions] = useState<Execution[]>([])
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<Record<string, unknown> | null>(null)

  const loadExecutions = () => apiGet<Execution[]>('/tools/executions').then(setExecutions).catch(() => undefined)

  useEffect(() => {
    apiGet<{ items: Asset[] }>('/assets').then((d) => setAssets(d.items)).catch(() => undefined)
    apiGet<{ items: Tool[] }>('/tools').then((d) => setTools(d.items)).catch(() => undefined)
    loadExecutions()
  }, [])

  const run = async () => {
    const v = await form.validateFields()
    setRunning(true)
    setResult(null)
    try {
      const params = v.params ? JSON.parse(v.params) : {}
      const res = await apiPost<Record<string, unknown>>(`/tools/${v.tool_key}/run`, {
        target: { host: v.host, port: v.port ?? 443, protocol: v.protocol ?? 'https' },
        params,
      })
      setResult(res)
      message.success(`执行状态：${String(res.status)}`)
      loadExecutions()
    } catch (e) { message.error(String(e)) }
    finally { setRunning(false) }
  }

  return (
    <Card title="手动任务编排" extra={<Typography.Text type="secondary">直接调用工具执行器；仍强制授权白名单、熔断、速率与证据落盘</Typography.Text>}>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="手动任务只执行已注册工具，不生成利用代码、不做横向移动。"
        description="目标必须属于授权资产；未安装工具会返回 TOOL_NOT_INSTALLED，不会伪造结果。" />
      <Row gutter={16}>
        <Col xs={24} lg={10}>
          <Form form={form} layout="vertical" initialValues={{ protocol: 'https', port: 443, params: '{"path":"/","method":"GET","timeout":15}' }}>
            <Form.Item name="tool_key" label="工具" rules={[{ required: true, message: '请选择工具' }]}>
              <Select options={tools.filter((t) => t.enabled).map((t) => ({ value: t.tool_key, label: `${t.name}（${t.tool_key}）` }))} />
            </Form.Item>
            <Form.Item name="host" label="授权目标 Host" rules={[{ required: true }]}><Input placeholder="127.0.0.1" /></Form.Item>
            <Row gutter={8}>
              <Col span={8}><Form.Item name="port" label="端口"><InputNumber min={1} max={65535} style={{ width: '100%' }} /></Form.Item></Col>
              <Col span={16}><Form.Item name="protocol" label="协议"><Select options={[{ value: 'http' }, { value: 'https' }, { value: 'tcp' }]} /></Form.Item></Col>
            </Row>
            <Form.Item name="params" label="工具参数（JSON）"><Input.TextArea rows={7} /></Form.Item>
            <Button type="primary" loading={running} onClick={run}>立即执行</Button>
          </Form>
        </Col>
        <Col xs={24} lg={14}>
          <Card size="small" title="本次执行结果">
            <pre style={{ maxHeight: 360, overflow: 'auto', fontSize: 12 }}>{result ? JSON.stringify(result, null, 2) : '尚未执行'}</pre>
          </Card>
        </Col>
      </Row>
      <Card size="small" title="最近工具执行" style={{ marginTop: 16 }}
        extra={<Space><Button size="small" onClick={loadExecutions}>刷新</Button></Space>}>
        <Table<Execution> rowKey="execution_id" size="small" dataSource={executions} pagination={{ pageSize: 8 }}
          columns={[
            { title: '工具', dataIndex: 'tool_key' },
            { title: '目标', dataIndex: 'target' },
            { title: '状态', dataIndex: 'status', render: (s: string) => <Tag color={s === 'success' ? 'green' : s === 'failed' ? 'red' : 'blue'}>{s}</Tag> },
            { title: '耗时(ms)', dataIndex: 'duration_ms' },
            { title: '摘要', dataIndex: 'summary', ellipsis: true },
            { title: '时间', dataIndex: 'created_at' },
          ]} />
      </Card>
    </Card>
  )
}
