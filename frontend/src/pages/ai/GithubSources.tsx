import { useState } from 'react'
import {
  Button, Card, Drawer, Form, Input, InputNumber, message, Modal, Space, Switch, Table, Tag,
  Typography, Select, Empty,
} from 'antd'
import { apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Repo {
  repository_id: string; name: string; repository_url: string; branch: string; enabled: boolean
  sync_status: string; last_sync_at?: string; sync_mode?: string
  file_include?: string; file_exclude?: string; max_depth?: number
  auto_sync?: boolean; sync_interval_hours?: number
  credential_ref?: string
}

interface SyncJob {
  job_id: string; status: string; progress: number; message: string
  result?: Record<string, unknown> | null; created_at?: string; updated_at?: string
}

export default function GithubSources() {
  const { data, loading, error, reload } = useFetch<Repo[]>(() => apiGet('/knowledge/repositories'))
  const [open, setOpen] = useState(false)
  const [editOpen, setEditOpen] = useState(false)
  const [editRepo, setEditRepo] = useState<Repo | null>(null)
  const [jobsOpen, setJobsOpen] = useState(false)
  const [jobs, setJobs] = useState<SyncJob[]>([])
  const [form] = Form.useForm()
  const [editForm] = Form.useForm()
  const [busy, setBusy] = useState('')

  const create = async () => {
    try {
      const values = await form.validateFields()
      await apiPost('/knowledge/repositories', values)
      message.success('仓库已登记')
      setOpen(false)
      reload()
    } catch (e) { message.error(String(e)) }
  }

  const saveEdit = async () => {
    if (!editRepo) return
    try {
      const values = await editForm.validateFields()
      await apiPut(`/knowledge/repositories/${editRepo.repository_id}`, values)
      message.success('配置已更新，下次同步生效')
      setEditOpen(false)
      reload()
    } catch (e) { message.error(String(e)) }
  }

  const sync = async (repo: Repo, force = false) => {
    setBusy(repo.repository_id)
    try {
      const res = await apiPost<{ job_id: string }>(
        `/knowledge/repositories/${repo.repository_id}/sync?force=${force}`, {})
      message.success(`同步任务已排队：${res.job_id}`)
      reload()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const openJobs = async (repo: Repo) => {
    setJobsOpen(true)
    setJobs([])
    try {
      const list = await apiGet<SyncJob[]>(`/knowledge/repositories/${repo.repository_id}/jobs`)
      setJobs(list ?? [])
    } catch (e) { message.error(String(e)) }
  }

  return (
    <Card title="GitHub / 本地源码知识源" extra={<Button type="primary" onClick={() => setOpen(true)}>登记仓库</Button>}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Typography.Paragraph type="secondary">
        仅抓取源码并切片；新文档默认 pending，审核通过后才可被 Agent 检索。
        同步范围、自动同步与频率均为本地配置，失败（含 429 限流 / Token 失效）只写入本地任务日志，不外发通知。
      </Typography.Paragraph>
      <Table<Repo> rowKey="repository_id" loading={loading} dataSource={data ?? []}
        columns={[
          { title: '名称', dataIndex: 'name' },
          { title: '地址', dataIndex: 'repository_url', ellipsis: true },
          { title: '分支', dataIndex: 'branch', width: 110 },
          {
            title: '模式', dataIndex: 'sync_mode', width: 110,
            render: (v: string) => <Tag>{v === 'full' ? '全量' : '增量'}</Tag>,
          },
          {
            title: '范围', width: 200,
            render: (_: unknown, r: Repo) => (
              <Space size={4} wrap>
                {r.file_include ? <Tag color="blue">{`含 ${r.file_include}`}</Tag> : <Tag>默认后缀</Tag>}
                {r.file_exclude ? <Tag color="orange">{`排除 ${r.file_exclude.split(',').length} 条`}</Tag> : null}
                <Tag>{`深度 ${r.max_depth ?? 8}`}</Tag>
              </Space>
            ),
          },
          {
            title: '自动同步', width: 120,
            render: (_: unknown, r: Repo) => (r.auto_sync
              ? <Tag color="green">{`每 ${r.sync_interval_hours ?? 24}h`}</Tag>
              : <Tag>关闭</Tag>),
          },
          { title: '状态', dataIndex: 'sync_status', width: 100, render: (v: string) => <Tag>{v}</Tag> },
          { title: '最近同步', dataIndex: 'last_sync_at', width: 170 },
          {
            title: '操作', width: 260, render: (_: unknown, r: Repo) => (
              <Space size={0} wrap>
                <Button size="small" type="link" loading={busy === r.repository_id}
                  onClick={() => sync(r)}>同步</Button>
                <Button size="small" type="link" onClick={() => sync(r, true)}>全量覆盖</Button>
                <Button size="small" type="link" onClick={() => {
                  setEditRepo(r)
                  editForm.setFieldsValue({
                    name: r.name, branch: r.branch, enabled: r.enabled,
                    sync_mode: r.sync_mode ?? 'incremental',
                    file_include: r.file_include ?? '', file_exclude: r.file_exclude ?? '',
                    max_depth: r.max_depth ?? 8, auto_sync: r.auto_sync ?? false,
                    sync_interval_hours: r.sync_interval_hours ?? 24,
                    credential_ref: r.credential_ref ?? '',
                  })
                  setEditOpen(true)
                }}>配置</Button>
                <Button size="small" type="link" onClick={() => openJobs(r)}>日志</Button>
              </Space>
            ),
          },
        ]} />

      <Modal title="登记知识仓库" open={open} onOk={create} onCancel={() => setOpen(false)} width={620}>
        <Form form={form} layout="vertical" initialValues={{ branch: 'main', sync_mode: 'incremental', max_depth: 8, sync_interval_hours: 24, auto_sync: false }}>
          <Form.Item name="name" label="名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="repository_url" label="仓库地址" rules={[{ required: true }]}>
            <Input placeholder="https://github.com/org/repo 或 E:\path\repo" />
          </Form.Item>
          <Space>
            <Form.Item name="branch" label="分支/tag"><Input style={{ width: 180 }} /></Form.Item>
            <Form.Item name="sync_mode" label="同步模式">
              <Select style={{ width: 160 }} options={[{ value: 'incremental', label: '增量' }, { value: 'full', label: '全量' }]} />
            </Form.Item>
            <Form.Item name="max_depth" label="抓取深度"><InputNumber min={1} max={20} /></Form.Item>
          </Space>
          <Form.Item name="file_include" label="文件白名单后缀(逗号分隔)">
            <Input placeholder=".py,.go,.java,.ts（留空按默认支持清单）" />
          </Form.Item>
          <Form.Item name="file_exclude" label="排除规则(glob 或目录名)">
            <Input placeholder="test/,tests/,vendor/,node_modules/,*.min.js" />
          </Form.Item>
          <Form.Item name="credential_ref" label="凭据引用（生产必填）">
            <Input placeholder="先在系统配置·凭据保险箱创建；留空则回退全局 GITHUB_TOKEN" />
          </Form.Item>
          <Space>
            <Form.Item name="auto_sync" label="自动同步" valuePropName="checked"><Switch /></Form.Item>
            <Form.Item name="sync_interval_hours" label="间隔(小时)"><InputNumber min={1} max={720} /></Form.Item>
          </Space>
          <Typography.Text type="secondary">
            GitHub 无 Token 时受匿名速率限制；429 只会记录在本地任务日志，请在间隔上保持 ≥1 小时。
          </Typography.Text>
        </Form>
      </Modal>

      <Modal title={`仓库配置 · ${editRepo?.name ?? ''}`} open={editOpen} onOk={saveEdit}
        onCancel={() => setEditOpen(false)} width={620}>
        <Form form={editForm} layout="vertical">
          <Form.Item name="name" label="名称"><Input /></Form.Item>
          <Space>
            <Form.Item name="branch" label="分支/tag"><Input style={{ width: 180 }} /></Form.Item>
            <Form.Item name="sync_mode" label="同步模式">
              <Select style={{ width: 160 }} options={[{ value: 'incremental', label: '增量' }, { value: 'full', label: '全量' }]} />
            </Form.Item>
            <Form.Item name="max_depth" label="抓取深度"><InputNumber min={1} max={20} /></Form.Item>
          </Space>
          <Form.Item name="file_include" label="文件白名单"><Input /></Form.Item>
          <Form.Item name="file_exclude" label="排除规则"><Input /></Form.Item>
          <Form.Item name="credential_ref" label="凭据引用（生产必填）">
            <Input placeholder="引用保险箱中的凭据名；生产留空会被拒绝同步" />
          </Form.Item>
          <Space>
            <Form.Item name="auto_sync" label="自动同步" valuePropName="checked"><Switch /></Form.Item>
            <Form.Item name="sync_interval_hours" label="间隔(小时)"><InputNumber min={1} max={720} /></Form.Item>
            <Form.Item name="enabled" label="启用" valuePropName="checked"><Switch /></Form.Item>
          </Space>
        </Form>
      </Modal>

      <Drawer width={560} title="同步任务日志" open={jobsOpen} onClose={() => setJobsOpen(false)}>
        <Space style={{ marginBottom: 12 }}>
          <Button size="small" onClick={() => editRepo && openJobs(editRepo)}>刷新</Button>
          <Typography.Text type="secondary">日志仅保存在本平台数据库</Typography.Text>
        </Space>
        <Table size="small" rowKey="job_id" pagination={{ pageSize: 8 }} dataSource={jobs}
          locale={{ emptyText: <Empty description="暂无同步记录" /> }}
          columns={[
            { title: '时间', dataIndex: 'created_at', width: 160, render: (v: string) => (v ? new Date(v).toLocaleString() : '-') },
            { title: '状态', dataIndex: 'status', width: 90, render: (v: string) => (
              <Tag color={v === 'completed' ? 'green' : v === 'failed' ? 'red' : 'blue'}>{v}</Tag>
            ) },
            { title: '进度', dataIndex: 'progress', width: 70, render: (v: number) => `${v ?? 0}%` },
            { title: '结果 / 失败原因', dataIndex: 'message', ellipsis: true },
          ]}
          expandable={{
            expandedRowRender: (row) => (
              <Typography.Paragraph style={{ margin: 0, fontSize: 12 }}>
                {JSON.stringify(row.result ?? {}, null, 2)}
              </Typography.Paragraph>
            ),
          }} />
      </Drawer>
    </Card>
  )
}
