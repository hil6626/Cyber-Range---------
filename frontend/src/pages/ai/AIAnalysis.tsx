import { useState } from 'react'
import {
  Alert, Button, Card, Col, Form, Input, Modal, Radio, Row, Select, Space, Statistic, Table,
  Tag, Typography, message,
} from 'antd'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Model { model_id: string; model_name: string; enabled: boolean; model_type: string }
interface Run {
  run_id: string; mode: string; task_type: string; status: string; consensus_score: number
  needs_review: boolean; summary: string; citations?: unknown[]; error?: string
  started_at?: string; finished_at?: string
}
interface ResultItem {
  model_id: string; status: string; confidence: number
  normalized?: { summary?: string; findings?: unknown[]; citations?: unknown[]; needs_review?: boolean }
  duration_ms: number; input_tokens: number; output_tokens: number; error?: string
}
interface Quality {
  measured: boolean; reason?: string; runs?: number; needs_review?: number; review_rate?: number
  model_agreement?: number; citation_coverage?: number; avg_latency_ms?: number; token_total?: number
  hallucination_rate?: number | null; classification_accuracy?: number | null; note?: string
}

export default function AIAnalysis() {
  const { data: models } = useFetch<Model[]>(() => apiGet('/ai/models'))
  const { data: runs, loading: runLoading, reload } = useFetch<Run[]>(() => apiGet('/ai/analysis/runs'))
  const { data: quality, reload: reloadQuality } = useFetch<Quality>(() => apiGet('/ai/analysis/quality'))
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)
  const [detail, setDetail] = useState<{ run: Run; items: ResultItem[] } | null>(null)

  const run = async () => {
    try {
      const v = await form.validateFields()
      setBusy(true)
      const r = await apiPost<{ run_id: string; needs_review: boolean; consensus_score: number }>(
        '/ai/analysis/run', {
          question: v.question, mode: v.mode, task_type: v.task_type,
          model_ids: v.model_ids, context: v.context ?? '',
        })
      message.success(`分析完成；needs_review=${r.needs_review}，一致率 ${r.consensus_score}`)
      reload(); reloadQuality()
    } catch (e) { message.error(String(e)) } finally { setBusy(false) }
  }

  const openDetail = async (row: Run) => {
    try {
      const r = await apiGet<{ items: ResultItem[] }>(`/ai/analysis/runs/${row.run_id}/results`)
      setDetail({ run: row, items: r.items ?? [] })
    } catch (e) { message.error(String(e)) }
  }

  return (
    <Card title="AI 多模型分析">
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="四种模式：single 单模型 / multi 独立并行 / consensus 一致性判断 / review 独立复核。每个模型独立保存，分歧大或任一失败一律标记 needs_review，不静默选答案。" />
      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col span={6}><Statistic title="已完成运行" value={quality?.runs ?? 0} /></Col>
        <Col span={6}><Statistic title="需人工复核" value={quality?.needs_review ?? 0} /></Col>
        <Col span={6}><Statistic title="模型一致率" value={quality?.model_agreement ?? 0} precision={3} /></Col>
        <Col span={6}><Statistic title="引用覆盖率" value={quality?.citation_coverage ?? 0} precision={3} /></Col>
      </Row>
      {!quality?.measured && <Typography.Paragraph type="secondary">{quality?.reason ?? '统计中…'}</Typography.Paragraph>}
      <Form form={form} layout="vertical" initialValues={{ mode: 'consensus', task_type: 'security_analysis' }}>
        <Form.Item name="question" label="安全问题" rules={[{ required: true, min: 2 }]}>
          <Input.TextArea rows={3} placeholder="例如：这个 CVE 是否影响当前资产？请给出证据与修复建议" />
        </Form.Item>
        <Space size="large" wrap>
          <Form.Item name="mode" label="分析模式">
            <Radio.Group optionType="button" buttonStyle="solid">
              <Radio.Button value="single">单模型</Radio.Button>
              <Radio.Button value="multi">多模型</Radio.Button>
              <Radio.Button value="consensus">共识</Radio.Button>
              <Radio.Button value="review">复核</Radio.Button>
            </Radio.Group>
          </Form.Item>
          <Form.Item name="task_type" label="任务类型">
            <Select style={{ width: 200 }} options={[
              'security_analysis', 'cve_impact', 'log_analysis', 'remediation_review',
            ].map((v) => ({ value: v, label: v }))} />
          </Form.Item>
          <Form.Item name="model_ids" label="模型（留空按任务路由）">
            <Select mode="multiple" allowClear style={{ minWidth: 300 }}
              options={(models ?? []).filter((m) => m.enabled).map((m) => ({
                value: m.model_id, label: `${m.model_name} (${m.model_type})`,
              }))} />
          </Form.Item>
        </Space>
        <Form.Item name="context" label="上下文（可选）"><Input.TextArea rows={2} /></Form.Item>
        <Button type="primary" onClick={run} loading={busy}>运行分析</Button>
      </Form>

      <Table<Run> rowKey="run_id" loading={runLoading} dataSource={runs ?? []} style={{ marginTop: 20 }}
        pagination={{ pageSize: 10 }}
        columns={[
          { title: '运行', dataIndex: 'run_id', ellipsis: true },
          { title: '模式', dataIndex: 'mode', width: 100 },
          { title: '任务', dataIndex: 'task_type', width: 150 },
          { title: '状态', dataIndex: 'status', width: 100 },
          { title: '一致率', dataIndex: 'consensus_score', width: 90 },
          { title: '复核', dataIndex: 'needs_review', width: 80,
            render: (v: boolean) => <Tag color={v ? 'red' : 'green'}>{v ? '需要' : '否'}</Tag> },
          { title: '摘要', dataIndex: 'summary', ellipsis: true },
          { title: '操作', width: 90,
            render: (_: unknown, r: Run) => <Button size="small" onClick={() => openDetail(r)}>结果</Button> },
        ]} />

      <Modal title={`分析结果 ${detail?.run.run_id ?? ''}`} open={Boolean(detail)}
        onCancel={() => setDetail(null)} footer={null} width={900}>
        {detail?.run.needs_review && <Alert type="warning" showIcon style={{ marginBottom: 12 }}
          message="该结论存在分歧或模型失败，必须人工复核后才能采用。" />}
        <Table<ResultItem> rowKey={(r) => `${r.model_id}-${r.status}`} dataSource={detail?.items ?? []}
          pagination={false}
          columns={[
            { title: '模型', dataIndex: 'model_id', width: 220 },
            { title: '状态', dataIndex: 'status', width: 90 },
            { title: '置信度', dataIndex: 'confidence', width: 90 },
            { title: '耗时(ms)', dataIndex: 'duration_ms', width: 100 },
            { title: 'Tokens', width: 100,
              render: (_: unknown, r) => `${r.input_tokens}/${r.output_tokens}` },
            { title: '摘要', ellipsis: true,
              render: (_: unknown, r) => r.normalized?.summary ?? r.error ?? '—' },
          ]} />
      </Modal>
    </Card>
  )
}
