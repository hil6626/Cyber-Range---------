import { useEffect, useState } from 'react'
import {
  Alert, Badge, Button, Card, Checkbox, Descriptions, Form, Input, List, message,
  Modal, Popconfirm, Progress, Select, Space, Table, Tag, Typography,
} from 'antd'
import { apiGet, apiPost } from '../../api/modules'
import { request } from '../../api/client'

interface InstalledModel {
  name: string
  model: string
  size_bytes: number
  digest: string
  modified_at: string
  family: string
  parameter_size: string
  quantization: string
}
interface CatalogModel {
  name: string
  label: string
  type: 'chat' | 'embedding'
  size_bytes: number
  size_label: string
  min_ram_gb: number
  languages: string[]
  quantization: string
  description: string
  recommended: boolean
  preinstalled: boolean
  context_tokens: number
  installed: boolean
  registered: boolean
  actual_size_bytes?: number
}
interface PullJob {
  job_id: string
  model: string
  status: 'queued' | 'running' | 'completed' | 'failed' | 'canceled' | 'cancel_requested'
  percent: number
  completed_bytes: number
  total_bytes: number
  phase: string
  error: string
  updated_at: string
}
interface Status {
  base_url: string
  binary: string
  binary_source: string
  installed: boolean
  running: boolean
  version: string
  models_dir: string
  managed: boolean
  error: string
  models: InstalledModel[]
  catalog: CatalogModel[]
  jobs: PullJob[]
  default_model: string
  registered_models: Array<{ model_id: string; model_name: string; model_type: string }>
}

function formatBytes(bytes: number) {
  if (!bytes) return '—'
  if (bytes > 1_000_000_000) return `${(bytes / 1_000_000_000).toFixed(1)} GB`
  return `${Math.round(bytes / 1_000_000)} MB`
}

export default function LocalModels() {
  const [data, setData] = useState<Status | null>(null)
  const [loading, setLoading] = useState(false)
  const [starting, setStarting] = useState(false)
  const [probeOpen, setProbeOpen] = useState(false)
  const [probeModel, setProbeModel] = useState('')
  const [probePrompt, setProbePrompt] = useState('请用一句话说明：本平台只做授权安全测试，不做未授权攻击。')
  const [probeResult, setProbeResult] = useState<Record<string, unknown> | null>(null)
  const [probing, setProbing] = useState(false)
  const [defaultOpen, setDefaultOpen] = useState(false)
  const [defaultModel, setDefaultModel] = useState('')
  const [bindTasks, setBindTasks] = useState(true)
  const [form] = Form.useForm()

  const load = async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const result = await apiGet<Status>('/ai/ollama/status')
      setData(result)
    } catch (e) { if (!quiet) message.error(String(e)) }
    finally { if (!quiet) setLoading(false) }
  }

  useEffect(() => {
    load()
    const timer = setInterval(() => load(true), 4000)
    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    if (!data?.models.length) return
    const chat = data.models.filter((m) => !m.name.includes('embed'))
    if (!probeModel && chat.length) setProbeModel(chat[0].name)
    if (!defaultModel && chat.length) setDefaultModel(data.default_model || chat[0].name)
  }, [data, probeModel, defaultModel])

  const activeJobs = (data?.jobs ?? []).filter((j) => ['queued', 'running', 'cancel_requested'].includes(j.status))

  const startRuntime = async () => {
    setStarting(true)
    try {
      const result = await request<Status>({ url: '/ai/ollama/start', method: 'POST', timeout: 45000 })
      if (result.running) message.success(`本地 Ollama 已启动（${result.version}）`)
      else message.warning(result.error || '本地 Ollama 未启动')
      await load(true)
    } catch (e) { message.error(String(e)) }
    finally { setStarting(false) }
  }

  const pull = async (model: string) => {
    try {
      await apiPost('/ai/ollama/pull', { model })
      message.success(`已开始下载 ${model}，进度将实时刷新`)
      await load(true)
    } catch (e) { message.error(String(e)) }
  }

  const cancel = async (model: string) => {
    try { await apiPost('/ai/ollama/cancel', { model }); message.info('已请求取消'); await load(true) }
    catch (e) { message.error(String(e)) }
  }

  const remove = async (model: string) => {
    try { await apiPost('/ai/ollama/delete', { model }); message.success('模型已删除'); await load(true) }
    catch (e) { message.error(String(e)) }
  }

  const runProbe = async () => {
    setProbing(true); setProbeResult(null)
    try {
      const result = await request<Record<string, unknown>>({
        url: '/ai/ollama/probe', method: 'POST',
        data: { model: probeModel, mode: 'chat', prompt: probePrompt }, timeout: 240000,
      })
      setProbeResult(result)
      await load(true)
    } catch (e) { message.error(String(e)) }
    finally { setProbing(false) }
  }

  const setDefault = async () => {
    try {
      await apiPost('/ai/ollama/default', { model: defaultModel, model_type: 'chat', bind_tasks: bindTasks })
      message.success(bindTasks ? '已设为默认分析模型并绑定 5 类分析任务' : '已记录默认模型')
      setDefaultOpen(false); await load(true)
    } catch (e) { message.error(String(e)) }
  }

  return (
    <div>
      <Card
        loading={loading}
        title={<Space><Badge status={data?.running ? 'processing' : 'error'} /><b>内嵌 Ollama 本地模型</b>
          <Tag color="blue">LOCAL ONLY</Tag></Space>}
        extra={<Space>
          <Button onClick={() => load()}>刷新</Button>
          {!data?.running && <Button type="primary" loading={starting} onClick={startRuntime}>启动本地运行时</Button>}
        </Space>}
      >
        {!data?.running && (
          <Alert type="warning" showIcon style={{ marginBottom: 16 }}
            message="本地 Ollama 未运行"
            description={<span>
              {data?.error || '未探测到 11434 端口。'} 可点击“启动本地运行时”自动拉起；若未安装，请先执行
              <Typography.Text code>backend/scripts/bootstrap_ollama.ps1</Typography.Text>。
            </span>} />
        )}
        <Descriptions column={2} size="small" bordered>
          <Descriptions.Item label="运行状态">
            <Tag color={data?.running ? 'green' : 'red'}>{data?.running ? 'RUNNING' : 'OFFLINE'}</Tag>
            {data?.managed && <Tag color="cyan">平台托管</Tag>}
          </Descriptions.Item>
          <Descriptions.Item label="版本">{data?.version || '—'}</Descriptions.Item>
          <Descriptions.Item label="接口地址">{data?.base_url || '—'}</Descriptions.Item>
          <Descriptions.Item label="二进制来源">{data?.binary_source || '—'}</Descriptions.Item>
          <Descriptions.Item label="已装模型">{data?.models.length ?? 0} 个</Descriptions.Item>
          <Descriptions.Item label="默认分析模型">{data?.default_model || '未设置'}</Descriptions.Item>
          <Descriptions.Item label="模型目录" span={2}><Typography.Text ellipsis>{data?.models_dir || '—'}</Typography.Text></Descriptions.Item>
          <Descriptions.Item label="二进制" span={2}><Typography.Text ellipsis>{data?.binary || '未找到'}</Typography.Text></Descriptions.Item>
        </Descriptions>
        {activeJobs.length > 0 && (
          <div style={{ marginTop: 16 }}>
            {activeJobs.map((job) => (
              <Card key={job.job_id} size="small" style={{ marginBottom: 8 }}>
                <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                  <b>{job.model}</b>
                  <Space>
                    <Tag color="blue">{job.status}</Tag>
                    <Button size="small" danger onClick={() => cancel(job.model)}>取消</Button>
                  </Space>
                </Space>
                <Progress percent={job.percent} status="active" />
                <Typography.Text type="secondary">
                  {job.phase} · {formatBytes(job.completed_bytes)} / {job.total_bytes ? formatBytes(job.total_bytes) : '解析中'}
                </Typography.Text>
              </Card>
            ))}
          </div>
        )}
      </Card>

      <Card title="可选择下载的本地模型" style={{ marginTop: 16 }}
        extra={<Typography.Text type="secondary">全部来自 Ollama 官方 registry；下载后在本机 GPU/CPU 推理，不出网</Typography.Text>}>
        <Alert type="info" showIcon style={{ marginBottom: 12 }}
          message="本机 10GB 内存、纯 CPU：建议优先 0.5B / 1.5B / 3B，7B 会明显变慢；embedding 模型切换后需重建知识库向量索引。" />
        <Table<CatalogModel> rowKey="name" pagination={false} dataSource={data?.catalog ?? []}
          expandable={{
            expandedRowRender: (row) => <Typography.Paragraph style={{ margin: 0 }}>{row.description}</Typography.Paragraph>,
          }}
          columns={[
            { title: '模型', dataIndex: 'name',
              render: (v: string, row) => (
                <div>
                  <Space><b>{v}</b>{row.preinstalled && <Tag color="gold">预装</Tag>}{row.recommended && <Tag color="blue">推荐</Tag>}</Space>
                  <div style={{ fontSize: 12, color: '#8c8c8c', marginTop: 2 }}>
                    <Tag color={row.type === 'chat' ? 'purple' : 'cyan'} style={{ marginRight: 6 }}>{row.type}</Tag>
                    {row.size_label} / ≥{row.min_ram_gb}GB · {row.languages.join(' / ')}
                  </div>
                </div>
              ) },
            { title: '状态', width: 130, render: (_: unknown, row) => {
              if (row.installed) return <Space><Tag color="green">已安装</Tag>{row.registered && <Tag>已注册</Tag>}</Space>
              const job = (data?.jobs ?? []).find((j) => j.model === row.name && ['queued', 'running'].includes(j.status))
              if (job) return <Progress percent={job.percent} size="small" style={{ width: 110 }} />
              return <Tag>未安装</Tag>
            } },
            { title: '操作', width: 170, render: (_: unknown, row) => (
              row.installed
                ? <Space>
                  {row.type === 'chat' && <Button size="small" onClick={() => { setProbeModel(row.name); setProbeResult(null); setProbeOpen(true) }}>试运行</Button>}
                  {row.type === 'chat' && <Button size="small" type="link" onClick={() => { setDefaultModel(row.name); setDefaultOpen(true) }}>设为默认</Button>}
                </Space>
                : <Button size="small" type="primary" ghost onClick={() => pull(row.name)}>下载</Button>
            ) },
          ]} />
      </Card>

      <Card title="本机已安装模型" style={{ marginTop: 16 }}
        extra={<Button size="small" onClick={() => load()}>重新探测</Button>}>
        {(data?.models ?? []).length === 0 ? <Alert type="warning" showIcon message="暂无已安装模型，请从上方目录下载。" /> : (
          <Table<InstalledModel> rowKey="name" pagination={false} dataSource={data?.models ?? []}
            columns={[
              { title: '模型', dataIndex: 'name', render: (v: string) => <b>{v}</b> },
              { title: '大小', dataIndex: 'size_bytes', width: 100, render: (v: number) => formatBytes(v) },
              { title: '家族 / 参数', width: 150, render: (_: unknown, r) => `${r.family || '—'} / ${r.parameter_size || '—'}` },
              { title: '量化', dataIndex: 'quantization', width: 100 },
              { title: '更新时间', dataIndex: 'modified_at', width: 180, render: (v: string) => v ? new Date(v).toLocaleString('zh-CN') : '—' },
              { title: '操作', width: 220, render: (_: unknown, row) => (
                <Space>
                  {data?.default_model === row.name && <Tag color="green">默认</Tag>}
                  {!row.name.includes('embed') && <Button size="small" onClick={() => { setProbeModel(row.name); setProbeResult(null); setProbeOpen(true) }}>试运行</Button>}
                  {!row.name.includes('embed') && <Button size="small" type="link" onClick={() => { setDefaultModel(row.name); setDefaultOpen(true) }}>设为默认</Button>}
                  <Popconfirm title={`从本机删除 ${row.name}？`} description="删除后需重新下载；绑定的分析任务需先解除。"
                    onConfirm={() => remove(row.name)}>
                    <Button size="small" danger type="link">删除</Button>
                  </Popconfirm>
                </Space>
              ) },
            ]} />
        )}
      </Card>

      <Card title="下载任务" style={{ marginTop: 16 }} size="small">
        <List<PullJob> dataSource={data?.jobs ?? []} locale={{ emptyText: '本次后端进程暂无下载任务（重启后任务历史清空，模型文件与配置保留）' }}
          renderItem={(job) => (
            <List.Item actions={['queued', 'running'].includes(job.status)
              ? [<Button key="c" size="small" onClick={() => cancel(job.model)}>取消</Button>] : []}>
              <List.Item.Meta
                title={<Space><b>{job.model}</b><Tag color={job.status === 'completed' ? 'green' : job.status === 'failed' ? 'red' : 'blue'}>{job.status}</Tag></Space>}
                description={<span>{job.phase}{job.error ? ` · ${job.error}` : ''}</span>} />
              <Progress percent={job.percent} size="small" style={{ width: 180 }} />
            </List.Item>
          )} />
      </Card>

      <Modal title={`试运行本地模型 ${probeModel}`} open={probeOpen} width={760}
        onCancel={() => setProbeOpen(false)} footer={[
          <Button key="close" onClick={() => setProbeOpen(false)}>关闭</Button>,
          <Button key="run" type="primary" loading={probing} onClick={runProbe}>发送并实测</Button>,
        ]}>
        <Form form={form} layout="vertical">
          <Form.Item label="模型">
            <Select value={probeModel} onChange={setProbeModel}
              options={(data?.models ?? []).filter((m) => !m.name.includes('embed')).map((m) => ({ value: m.name, label: m.name }))} />
          </Form.Item>
          <Form.Item label="提示词">
            <Input.TextArea rows={3} value={probePrompt} onChange={(e) => setProbePrompt(e.target.value)} maxLength={2000} showCount />
          </Form.Item>
        </Form>
        {probeResult && (
          <Card size="small" title="真实返回">
            <Typography.Paragraph style={{ whiteSpace: 'pre-wrap' }}>{String(probeResult.reply || '')}</Typography.Paragraph>
            <Descriptions size="small" column={3}>
              <Descriptions.Item label="耗时">{String(probeResult.latency_ms)} ms</Descriptions.Item>
              <Descriptions.Item label="输出 token">{String(probeResult.output_tokens)}</Descriptions.Item>
              <Descriptions.Item label="速度">{String(probeResult.tokens_per_second)} tok/s</Descriptions.Item>
            </Descriptions>
          </Card>
        )}
      </Modal>

      <Modal title="设为本地默认分析模型" open={defaultOpen} onOk={setDefault} onCancel={() => setDefaultOpen(false)}
        okText="确认设置">
        <Alert type="info" showIcon style={{ marginBottom: 12 }}
          message="将写入 runtime_config，仅影响源码抽取/漏洞推理/样本分析/防御方案/报告摘要；不改变执行策略边界。" />
        <Form layout="vertical">
          <Form.Item label="模型">
            <Select value={defaultModel} onChange={setDefaultModel}
              options={(data?.models ?? []).filter((m) => !m.name.includes('embed')).map((m) => ({ value: m.name, label: m.name }))} />
          </Form.Item>
          <Form.Item>
            <Checkbox checked={bindTasks} onChange={(e) => setBindTasks(e.target.checked)}>
              同时绑定 5 类分析任务（推荐）
            </Checkbox>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
