import { useState } from 'react'
import {
  Alert, Button, Card, Form, Input, message, Modal, Space, Table, Tag, Typography,
} from 'antd'
import { apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Component {
  id: string; component_key: string; name: string; component_type: string; vendor: string
  version: string; latest_version: string; homepage: string; download_url: string
  repository_url: string; sha256: string; license: string; dependencies?: string[]
  supported_os?: string[]; required_privileges?: string[]; risk_level: string
  install_status: string; update_status: string; last_checked_at?: string; enabled: boolean
}

const RISK_COLOR: Record<string, string> = { low: 'green', medium: 'gold', high: 'orange', critical: 'red' }

export default function SupplyChain() {
  const { data, loading, error, reload } = useFetch<{ items: Component[]; total: number; note: string }>(
    () => apiGet('/supply-chain'))
  const [editing, setEditing] = useState<Component | null>(null)
  const [verifying, setVerifying] = useState<Component | null>(null)
  const [form] = Form.useForm()
  const [verifyForm] = Form.useForm()
  const [busy, setBusy] = useState('')

  const bootstrap = async () => {
    setBusy('bootstrap')
    try {
      await apiPost('/supply-chain/bootstrap-defaults')
      message.success('已补齐第三方工具/服务清单')
      reload()
    } catch (e) { message.error(String(e)) } finally { setBusy('') }
  }

  const save = async () => {
    if (!editing) return
    try {
      const v = await form.validateFields()
      await apiPut(`/supply-chain/${editing.id}`, v)
      message.success('组件清单已更新')
      setEditing(null); reload()
    } catch (e) { message.error(String(e)) }
  }

  const verify = async () => {
    if (!verifying) return
    try {
      const v = await verifyForm.validateFields()
      const r = await apiPost<{ ok: boolean; actual?: string; expected?: string; error?: string }>(
        `/supply-chain/${verifying.id}/verify`, { path: v.path })
      if (r.ok) message.success(`SHA-256 一致：${r.actual}`)
      else message.error(`校验未通过：${r.error ?? '哈希不一致'}`)
      setVerifying(null); reload()
    } catch (e) { message.error(String(e)) }
  }

  return (
    <Card title="工具与依赖治理" extra={
      <Space>
        <Button onClick={bootstrap} loading={busy === 'bootstrap'}>补齐内置清单</Button>
        <Button onClick={() => reload()}>刷新</Button>
      </Space>
    }>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="记录官方地址、版本、SHA-256、许可证、依赖、权限与风险等级。平台只做离线哈希校验；Dependabot / Trivy / Gitleaks / Semgrep / CodeQL / Syft / Grype 由 CI 执行，未运行时不伪造扫描结果。" />
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Table<Component> rowKey="id" loading={loading} dataSource={data?.items ?? []}
        pagination={{ pageSize: 15 }} scroll={{ x: 1400 }}
        columns={[
          { title: '组件', dataIndex: 'component_key', width: 120 },
          { title: '名称', dataIndex: 'name', width: 180 },
          { title: '类型', dataIndex: 'component_type', width: 90 },
          { title: '版本', dataIndex: 'version', width: 100 },
          { title: '最新', dataIndex: 'latest_version', width: 100 },
          { title: '风险', dataIndex: 'risk_level', width: 90,
            render: (v: string) => <Tag color={RISK_COLOR[v] ?? 'default'}>{v}</Tag> },
          { title: '安装', dataIndex: 'install_status', width: 100 },
          { title: '更新', dataIndex: 'update_status', width: 90 },
          { title: '许可证', dataIndex: 'license', width: 130, ellipsis: true },
          { title: 'SHA-256', dataIndex: 'sha256', width: 150, ellipsis: true },
          { title: '最近校验', dataIndex: 'last_checked_at', width: 170,
            render: (v?: string) => v ?? '—' },
          { title: '操作', width: 220, fixed: 'right' as const,
            render: (_: unknown, r: Component) => (
              <Space>
                <Button size="small" onClick={() => { setEditing(r); form.setFieldsValue(r) }}>编辑</Button>
                <Button size="small" onClick={() => { setVerifying(r); verifyForm.resetFields() }}>校验</Button>
              </Space>
            ) },
        ]} />

      <Modal title={`编辑组件：${editing?.name ?? ''}`} open={Boolean(editing)}
        onCancel={() => setEditing(null)} onOk={save} width={720}>
        <Form form={form} layout="vertical">
          <Space size="large" wrap>
            <Form.Item name="version" label="当前版本"><Input /></Form.Item>
            <Form.Item name="latest_version" label="最新版本"><Input /></Form.Item>
            <Form.Item name="risk_level" label="风险等级"><Input placeholder="low / medium / high / critical" /></Form.Item>
          </Space>
          <Form.Item name="homepage" label="官方主页"><Input /></Form.Item>
          <Form.Item name="repository_url" label="官方仓库"><Input /></Form.Item>
          <Form.Item name="download_url" label="官方下载地址"><Input /></Form.Item>
          <Form.Item name="sha256" label="期望 SHA-256"><Input /></Form.Item>
          <Form.Item name="license" label="许可证"><Input /></Form.Item>
          <Form.Item name="install_status" label="安装状态"><Input placeholder="installed / not_installed / verified" /></Form.Item>
          <Form.Item name="update_status" label="更新状态"><Input placeholder="current / outdated / unknown" /></Form.Item>
        </Form>
      </Modal>

      <Modal title={`SHA-256 校验：${verifying?.name ?? ''}`} open={Boolean(verifying)}
        onCancel={() => setVerifying(null)} onOk={verify} okText="校验">
        <Form form={verifyForm} layout="vertical">
          <Form.Item name="path" label="本地文件或可执行文件路径" rules={[{ required: true }]}>
            <Input placeholder="C:\\tools\\nuclei.exe 或 /usr/local/bin/ffuf" />
          </Form.Item>
          <Typography.Paragraph type="secondary">
            期望值为空时会明确返回“无法判定”，不会把未校验当成通过。
          </Typography.Paragraph>
        </Form>
      </Modal>
    </Card>
  )
}
