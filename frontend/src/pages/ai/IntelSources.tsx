import { useState } from 'react'
import {
  Alert, Button, Card, Drawer, Form, Input, InputNumber, message, Space, Statistic, Switch,
  Table, Tabs, Tag, Typography,
} from 'antd'
import { apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Source {
  id: string; source_key: string; name: string; source_type: string; base_url: string
  auth_type: string; credential_ref: string; sync_mode: string; interval_minutes: number
  license: string; enabled: boolean; status: string; last_sync_at?: string
  last_error?: string; source_version?: string; config?: Record<string, unknown>
}

interface IntelItem {
  id: string; source_id: string; external_id: string; item_type: string; title: string
  summary: string; url: string; severity: string; cvss_score?: number
  published_at?: string; review_status: string; license: string
  cve_ids?: string[]; cwe_ids?: string[]; tags?: string[]; index_status: string
  content_hash?: string
}

interface EvalRun {
  run_id: string; status: string; total: number; passed: number; recall_at_k: number
  citation_accuracy: number; stale_recognition: number; tenant_leak: number
  unsupported_answers: number; degraded_runs: number; started_at?: string
}

const REVIEW_COLOR: Record<string, string> = {
  pending: 'gold', approved: 'green', rejected: 'red', withdrawn: 'default',
}

export default function IntelSources() {
  const { data: sourceData, loading: sourceLoading, error: sourceError, reload: reloadSources } =
    useFetch<{ items: Source[]; total: number }>(() => apiGet('/knowledge/sources'))
  const { data: items, loading: itemLoading, reload: reloadItems } =
    useFetch<IntelItem[]>(() => apiGet('/knowledge/items?limit=200'))
  const { data: runs, loading: runLoading, reload: reloadRuns } =
    useFetch<EvalRun[]>(() => apiGet('/knowledge/evaluation/runs'))
  const [editing, setEditing] = useState<Source | null>(null)
  const [form] = Form.useForm()
  const [busy, setBusy] = useState('')
  const [lastEval, setLastEval] = useState<EvalRun | null>(null)

  const bootstrap = async () => {
    setBusy('bootstrap')
    try {
      await apiPost('/knowledge/sources/bootstrap-defaults')
      message.success('已补齐多源情报模板；默认未启用')
      reloadSources()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const sync = async (row: Source) => {
    setBusy(row.id)
    try {
      const r = await apiPost<{ fetched: number; created: number; updated: number }>(
        `/knowledge/sources/${row.id}/sync`)
      message.success(`同步完成：抓取 ${r.fetched}，新增 ${r.created}，更新 ${r.updated}；待审核`)
      reloadSources(); reloadItems()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const save = async () => {
    if (!editing) return
    try {
      const values = await form.validateFields()
      const payload: Record<string, unknown> = { ...values }
      if (typeof values.config_json === 'string') {
        payload.config = values.config_json.trim() ? JSON.parse(values.config_json) : {}
      }
      delete payload.config_json
      await apiPut(`/knowledge/sources/${editing.id}`, payload)
      message.success('知识源配置已更新')
      setEditing(null); reloadSources()
    } catch (e) { message.error(String(e)) }
  }

  const review = async (row: IntelItem, decision: string) => {
    setBusy(row.id)
    try {
      await apiPut(`/knowledge/items/${row.id}/review`, { decision, comment: '' })
      message.success(`已标记 ${decision}`)
      reloadItems()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const indexApproved = async () => {
    setBusy('index')
    try {
      const r = await apiPost<{ indexed: number; backend: string; skipped?: number }>(
        '/knowledge/items/index')
      message.success(`索引完成：${r.indexed} 条，后端 ${r.backend}`)
      reloadItems()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const seedEval = async () => {
    setBusy('seed')
    try {
      await apiPost('/knowledge/evaluation/seed')
      message.success('已写入 200 条合成基线；请安全分析师复核后冻结')
      reloadRuns()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const runEval = async () => {
    setBusy('run')
    try {
      const r = await apiPost<EvalRun & { gate: { passed: boolean; failed: string[] } }>(
        '/knowledge/evaluation/run', { limit: 200 })
      setLastEval(r)
      message.success(r.gate?.passed ? 'RAG 质量门禁通过' : 'RAG 质量门禁未通过，请查看失败项')
      reloadRuns()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  return (
    <Card title="多源安全情报中心" extra={
      <Space>
        <Button onClick={bootstrap} loading={busy === 'bootstrap'}>补齐内置源</Button>
        <Button onClick={indexApproved} loading={busy === 'index'}>索引已审核条目</Button>
      </Space>
    }>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="情报先审核后入库：新条目一律 pending；只有 approved 才进入 RAG 检索。CVE/OSV 查询模式必须显式配置 cve_ids / packages。" />
      {sourceError && <Typography.Text type="danger">{sourceError}</Typography.Text>}
      <Tabs items={[
        {
          key: 'sources', label: `知识源（${sourceData?.total ?? 0}）`,
          children: (
            <Table<Source> rowKey="id" loading={sourceLoading} dataSource={sourceData?.items ?? []}
              pagination={{ pageSize: 20 }} scroll={{ x: 1100 }}
              columns={[
                { title: '源', dataIndex: 'source_key', width: 130 },
                { title: '名称', dataIndex: 'name', width: 220 },
                { title: '类型', dataIndex: 'source_type', width: 110 },
                { title: '同步模式', dataIndex: 'sync_mode', width: 100 },
                { title: '间隔(分)', dataIndex: 'interval_minutes', width: 90 },
                { title: '状态', dataIndex: 'status', width: 110,
                  render: (v: string, r) => <Tag color={r.enabled ? 'blue' : 'default'}>{v}{r.enabled ? '' : ' / 停用'}</Tag> },
                { title: '许可', dataIndex: 'license', width: 160, ellipsis: true },
                { title: '最近同步', dataIndex: 'last_sync_at', width: 170,
                  render: (v?: string) => v ?? '—' },
                { title: '错误', dataIndex: 'last_error', width: 180, ellipsis: true },
                { title: '操作', width: 190, fixed: 'right' as const,
                  render: (_: unknown, r: Source) => (
                    <Space>
                      <Button size="small" loading={busy === r.id} onClick={() => sync(r)}>同步</Button>
                      <Button size="small" onClick={() => {
                        setEditing(r)
                        form.setFieldsValue({ ...r, config_json: JSON.stringify(r.config ?? {}, null, 2) })
                      }}>配置</Button>
                    </Space>
                  ) },
              ]} />
          ),
        },
        {
          key: 'items', label: `情报条目（${items?.length ?? 0}）`,
          children: (
            <Table<IntelItem> rowKey="id" loading={itemLoading} dataSource={items ?? []}
              pagination={{ pageSize: 15 }} scroll={{ x: 1300 }}
              columns={[
                { title: '外部 ID', dataIndex: 'external_id', width: 150 },
                { title: '标题', dataIndex: 'title', width: 360, ellipsis: true },
                { title: '类型', dataIndex: 'item_type', width: 130 },
                { title: '严重度', dataIndex: 'severity', width: 90,
                  render: (v: string, r) => <Tag>{v}{r.cvss_score ? ` ${r.cvss_score}` : ''}</Tag> },
                { title: '审核', dataIndex: 'review_status', width: 90,
                  render: (v: string) => <Tag color={REVIEW_COLOR[v] ?? 'default'}>{v}</Tag> },
                { title: '索引', dataIndex: 'index_status', width: 110 },
                { title: '来源链接', dataIndex: 'url', width: 220, ellipsis: true,
                  render: (v: string) => v ? <a href={v} target="_blank" rel="noreferrer">打开</a> : '—' },
                { title: '操作', width: 210, fixed: 'right' as const,
                  render: (_: unknown, r: IntelItem) => (
                    <Space>
                      <Button size="small" disabled={busy === r.id}
                        onClick={() => review(r, 'approved')}>通过</Button>
                      <Button size="small" danger disabled={busy === r.id}
                        onClick={() => review(r, 'rejected')}>拒绝</Button>
                    </Space>
                  ) },
              ]} />
          ),
        },
        {
          key: 'evaluation', label: `RAG 质量门禁`,
          children: (
            <Space direction="vertical" size="large" style={{ width: '100%' }}>
              {lastEval && (
                <Card size="small">
                  <Space size="large" wrap>
                    <Statistic title="Recall@10" value={lastEval.recall_at_k} precision={3} />
                    <Statistic title="引用准确率" value={lastEval.citation_accuracy} precision={3} />
                    <Statistic title="过期识别率" value={lastEval.stale_recognition} precision={3} />
                    <Statistic title="跨租户泄露" value={lastEval.tenant_leak} />
                    <Statistic title="无来源回答" value={lastEval.unsupported_answers} />
                    <Statistic title="降级次数" value={lastEval.degraded_runs} />
                  </Space>
                </Card>
              )}
              <Space>
                <Button onClick={seedEval} loading={busy === 'seed'}>写入合成基线</Button>
                <Button type="primary" onClick={runEval} loading={busy === 'run'}>运行质量门禁</Button>
                <Typography.Text type="secondary">目标：Recall≥0.90，引用≥0.98，过期≥0.95，泄露/无来源/降级=0</Typography.Text>
              </Space>
              <Table<EvalRun> rowKey="run_id" loading={runLoading} dataSource={runs ?? []}
                pagination={{ pageSize: 10 }}
                columns={[
                  { title: '运行', dataIndex: 'run_id', ellipsis: true },
                  { title: '状态', dataIndex: 'status', width: 90 },
                  { title: '通过/总数', width: 110,
                    render: (_: unknown, r) => `${r.passed}/${r.total}` },
                  { title: 'Recall@10', dataIndex: 'recall_at_k', width: 110 },
                  { title: '引用', dataIndex: 'citation_accuracy', width: 90 },
                  { title: '过期', dataIndex: 'stale_recognition', width: 90 },
                  { title: '泄露', dataIndex: 'tenant_leak', width: 80 },
                  { title: '无来源', dataIndex: 'unsupported_answers', width: 90 },
                  { title: '开始', dataIndex: 'started_at', width: 180 },
                ]} />
            </Space>
          ),
        },
      ]} />

      <Drawer title={`配置知识源：${editing?.name ?? ''}`} open={Boolean(editing)}
        onClose={() => setEditing(null)} width={520} extra={<Button type="primary" onClick={save}>保存</Button>}>
        <Form form={form} layout="vertical">
          <Form.Item name="enabled" label="启用" valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="sync_mode" label="同步模式">
            <Input placeholder="full / incremental / query" />
          </Form.Item>
          <Form.Item name="interval_minutes" label="同步间隔（分钟）"><InputNumber min={5} max={525600} style={{ width: '100%' }} /></Form.Item>
          <Form.Item name="base_url" label="官方入口"><Input /></Form.Item>
          <Form.Item name="auth_type" label="认证方式"><Input placeholder="none / bearer / api_key / basic" /></Form.Item>
          <Form.Item name="credential_ref" label="保险箱凭据引用"><Input placeholder="secret ref，禁止填写明文" /></Form.Item>
          <Form.Item name="config_json" label="源配置 JSON">
            <Input.TextArea rows={8} placeholder='{"cve_ids": ["CVE-2024-3400"], "page_size": 100}' />
          </Form.Item>
          <Typography.Paragraph type="secondary">
            CVE Program / OSV 为查询模式，需在 config 中配置 cve_ids 或 packages；保存后仅登记，不会自动外呼。
          </Typography.Paragraph>
        </Form>
      </Drawer>
    </Card>
  )
}
