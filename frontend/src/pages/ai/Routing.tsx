import { useEffect, useState } from 'react'
import {
  Button, Card, Divider, Form, InputNumber, message, Select, Slider, Space, Switch, Table, Tag, Typography,
} from 'antd'
import { apiGet, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Routing {
  weights: Record<string, number>
  auto_execute_confidence: number
  manual_review_confidence: number
  providers: Array<{ provider_id: string; name: string; type: string }>
  models: Array<{ model_id: string; model_name: string; type: string }>
  task_bindings?: Record<string, string>
  task_purposes?: Record<string, string>
  circuit?: Record<string, unknown>
}

interface EnsembleConfig {
  ensemble_enabled: boolean
  ensemble_bindings: Record<string, string[]>
  ensemble_min_agreement: number
  task_purposes: Record<string, string>
}

export default function Routing() {
  const { data, loading, reload } = useFetch<Routing>(() => apiGet('/ai/routing'))
  const ensemble = useFetch<EnsembleConfig>(() => apiGet('/ai/ensemble/config'))
  const [form] = Form.useForm()
  const [bindings, setBindings] = useState<Record<string, string | undefined>>({})
  const [ensBindings, setEnsBindings] = useState<Record<string, string[]>>({})
  const [ensEnabled, setEnsEnabled] = useState(false)
  const [ensThreshold, setEnsThreshold] = useState(0.66)

  useEffect(() => {
    if (data) {
      form.setFieldsValue({
        ...data.weights,
        auto_execute_confidence: data.auto_execute_confidence,
        manual_review_confidence: data.manual_review_confidence,
      })
      setBindings(data.task_bindings ?? {})
    }
  }, [data, form])

  useEffect(() => {
    if (ensemble.data) {
      setEnsBindings(ensemble.data.ensemble_bindings ?? {})
      setEnsEnabled(ensemble.data.ensemble_enabled)
      setEnsThreshold(ensemble.data.ensemble_min_agreement)
    }
  }, [ensemble.data])

  const save = async () => {
    const v = await form.getFieldsValue()
    try {
      await apiPut('/ai/routing', {
        knowledge_weights: { github_src: v.github_src, cve: v.cve, history_case: v.history_case },
        auto_execute_confidence: v.auto_execute_confidence,
        manual_review_confidence: v.manual_review_confidence,
        task_model_bindings: bindings,
      })
      message.success('路由、阈值与任务模型绑定已更新')
      reload()
    } catch (e) { message.error(String(e)) }
  }

  const saveEnsemble = async () => {
    try {
      await apiPut('/ai/ensemble/config', {
        ensemble_enabled: ensEnabled,
        ensemble_bindings: ensBindings,
        ensemble_min_agreement: ensThreshold,
      })
      message.success('多模型协同配置已更新')
      ensemble.reload()
    } catch (e) { message.error(String(e)) }
  }

  const chatModels = (data?.models ?? []).filter((m) => m.type === 'chat')

  return (
    <Card title="模型路由与检索权重" loading={loading} extra={<Button type="primary" onClick={save}>保存</Button>}>
      <Form form={form} layout="vertical">
        <Space wrap>
          {['github_src', 'cve', 'history_case'].map((k) => (
            <Form.Item key={k} name={k} label={k} style={{ width: 260 }}>
              <Slider min={0} max={1} step={0.05} />
            </Form.Item>
          ))}
        </Space>
        <Space wrap>
          <Form.Item name="manual_review_confidence" label="人工复核阈值">
            <InputNumber min={0} max={1} step={0.05} />
          </Form.Item>
          <Form.Item name="auto_execute_confidence" label="自动执行阈值">
            <InputNumber min={0} max={1} step={0.05} />
          </Form.Item>
        </Space>
      </Form>

      <Divider orientation="left" plain>任务 → 模型绑定</Divider>
      <Typography.Paragraph type="secondary">
        仅对分析类任务生效（源码抽取 / 漏洞推理 / 样本静态分析 / 防御方案 / 报告摘要）；
        未绑定的用途回落到默认 chat 模型。绑定模型需先在模型列表中启用。
      </Typography.Paragraph>
      <Table size="small" rowKey="purpose" pagination={false}
        dataSource={Object.entries(data?.task_purposes ?? {}).map(([purpose, label]) => ({ purpose, label }))}
        columns={[
          { title: '任务用途', dataIndex: 'label', width: 220 },
          { title: '用途键', dataIndex: 'purpose', width: 200, render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
          {
            title: '绑定模型', render: (_: unknown, r: { purpose: string }) => (
              <Select allowClear placeholder="默认 chat 模型" style={{ width: 260 }}
                value={bindings[r.purpose]}
                onChange={(v) => setBindings((prev) => ({ ...prev, [r.purpose]: v }))}
                options={chatModels.map((m) => ({ value: m.model_id, label: `${m.model_name}（${m.model_id.slice(0, 8)}）` }))} />
            ),
          },
        ]} />

      <Divider orientation="left" plain>多模型协同（投票 / 仲裁）</Divider>
      <Space wrap style={{ marginBottom: 12 }}>
        <Space size={4}>
          <Typography.Text>启用</Typography.Text>
          <Switch checked={ensEnabled} onChange={setEnsEnabled} />
        </Space>
        <Space size={4}>
          <Typography.Text>最低一致率</Typography.Text>
          <InputNumber min={0.1} max={1} step={0.05} value={ensThreshold}
            onChange={(v) => setEnsThreshold(Number(v ?? 0.66))} />
        </Space>
        <Button onClick={saveEnsemble}>保存协同配置</Button>
      </Space>
      <Typography.Paragraph type="secondary">
        每个用途至少选择 2 个 chat 模型；各模型独立调用后按规范化结果分组投票。
        低于一致率或平票时返回 needs_review，人工复核后才允许进入执行。
      </Typography.Paragraph>
      <Table size="small" rowKey="purpose" pagination={false}
        dataSource={Object.entries(ensemble.data?.task_purposes ?? data?.task_purposes ?? {})
          .map(([purpose, label]) => ({ purpose, label }))}
        columns={[
          { title: '任务用途', dataIndex: 'label', width: 220 },
          {
            title: '协同模型（可多选）', render: (_: unknown, r: { purpose: string }) => (
              <Select mode="multiple" allowClear style={{ minWidth: 340 }}
                value={ensBindings[r.purpose] ?? []}
                onChange={(v) => setEnsBindings((prev) => ({ ...prev, [r.purpose]: v }))}
                options={chatModels.map((m) => ({ value: m.model_id, label: `${m.model_name}（${m.model_id.slice(0, 8)}）` }))} />
            ),
          },
        ]} />

      <Divider orientation="left" plain>供应商与熔断状态</Divider>
      <Table rowKey="provider_id" pagination={false} dataSource={data?.providers ?? []}
        columns={[
          { title: '供应商', dataIndex: 'name' },
          { title: '类型', dataIndex: 'type', render: (v: string) => <Tag>{v}</Tag> },
        ]} />
      {!chatModels.length && (
        <Typography.Paragraph type="warning" style={{ marginTop: 12 }}>
          当前没有启用的 chat 模型；请先在「模型管理」登记供应商与模型，否则分析类任务会显式返回 MODEL_UNAVAILABLE。
        </Typography.Paragraph>
      )}
      <pre style={{ marginTop: 12, fontSize: 12 }}>{JSON.stringify(data?.circuit ?? {}, null, 2)}</pre>
    </Card>
  )
}
