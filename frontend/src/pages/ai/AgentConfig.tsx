import { Button, Card, Form, InputNumber, message, Slider, Switch, Table, Tag, Typography } from 'antd'
import { useEffect } from 'react'
import { apiGet, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Capability {
  automation_enabled: boolean; planner_enabled: boolean; auto_retry_enabled: boolean
  lateral_move_enabled: boolean; auto_sample_enabled: boolean
  auto_execute_confidence: number; manual_review_confidence: number
  max_global_concurrency: number; max_target_concurrency: number; max_target_rps: number
  knowledge_weights: { github_src: number; cve: number; history_case: number }
  tools: Array<{ tool_key: string; name: string; enabled: boolean }>
  boundary: Record<string, string>
}

export default function AgentConfig() {
  const { data, loading, reload } = useFetch<Capability>(() => apiGet('/ai/agent/capability'))
  const [form] = Form.useForm()
  useEffect(() => { if (data) form.setFieldsValue(data) }, [data, form])
  const save = async () => {
    const values = await form.validateFields()
    try { await apiPut('/ai/agent/capability', values); message.success('Agent 配置已更新（立即生效）'); reload() }
    catch (e) { message.error(String(e)) }
  }
  return (
    <Card title="Agent 能力与熔断配置" loading={loading} extra={<Button type="primary" onClick={save}>保存</Button>}>
      <Form form={form} layout="vertical">
        {[
          ['automation_enabled', '全局自动执行总开关'], ['planner_enabled', 'Agent 规划引擎'],
          ['auto_retry_enabled', '自动重试'], ['auto_sample_enabled', '自动样本生成'],
        ].map(([key, label]) => (
          <Form.Item key={key} name={key} label={label} valuePropName="checked"><Switch /></Form.Item>
        ))}
        <Form.Item name="lateral_move_enabled" label="横向移动（平台硬边界，永久关闭）" valuePropName="checked">
          <Switch disabled />
        </Form.Item>
        <Form.Item name="manual_review_confidence" label="人工复核阈值"><Slider min={0} max={1} step={0.05} /></Form.Item>
        <Form.Item name="auto_execute_confidence" label="自动执行置信度阈值"><Slider min={0} max={1} step={0.05} /></Form.Item>
        <Form.Item name="max_global_concurrency" label="全局并发上限"><InputNumber min={1} max={64} /></Form.Item>
        <Form.Item name="max_target_concurrency" label="单目标并发上限"><InputNumber min={1} max={16} /></Form.Item>
        <Form.Item name="max_target_rps" label="单目标 RPS"><InputNumber min={1} max={100} /></Form.Item>
        <Typography.Title level={5}>知识权重</Typography.Title>
        {['github_src', 'cve', 'history_case'].map((k) => (
          <Form.Item key={k} name={['knowledge_weights', k]} label={k}><Slider min={0} max={1} step={0.05} /></Form.Item>
        ))}
      </Form>
      <Table size="small" rowKey="tool_key" pagination={false} dataSource={data?.tools ?? []}
        columns={[
          { title: '工具', dataIndex: 'tool_key' }, { title: '名称', dataIndex: 'name' },
          { title: '启用', dataIndex: 'enabled', render: (v: boolean) => <Tag color={v ? 'green' : 'default'}>{v ? '启用' : '停用'}</Tag> },
        ]} />
      <pre style={{ marginTop: 12, fontSize: 12 }}>{JSON.stringify(data?.boundary ?? {}, null, 2)}</pre>
    </Card>
  )
}
