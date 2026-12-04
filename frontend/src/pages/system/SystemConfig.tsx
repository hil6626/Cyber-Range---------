import {
  Button, Card, Form, Input, message, Modal, Select, Space, Table, Tag, Typography,
} from 'antd'
import { useEffect, useState } from 'react'
import { apiDelete, apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface ConfigData { values: Record<string, unknown>; defaults: Record<string, unknown>; boundary: string }
interface Backup { backup_id: string; filename: string; size_bytes: number; sha256: string; status: string; created_at: string }

interface JurisdictionProfile {
  code: string; name: string; rules: Record<string, unknown>; enabled: boolean; is_default: boolean
}
interface JurisdictionData {
  active_code: string; active_rules: Record<string, unknown>; profiles: JurisdictionProfile[]; boundary: string
}
interface SecretItem { ref: string; name: string; key_version: number; created_at: string; updated_at: string; fingerprint: string }
interface SecretData { vault: { configured: boolean; mode: string }; items: SecretItem[] }

export default function SystemConfig() {
  const { data, loading, reload } = useFetch<ConfigData>(() => apiGet('/system/config'))
  const backups = useFetch<Backup[]>(() => apiGet('/backups'))
  const jurisdictions = useFetch<JurisdictionData>(() => apiGet('/system/jurisdictions'))
  const secrets = useFetch<SecretData>(() => apiGet('/system/secrets'))

  const [text, setText] = useState('{}')
  const [activeCode, setActiveCode] = useState<string>()
  const [editProfile, setEditProfile] = useState<JurisdictionProfile | null>(null)
  const [rulesText, setRulesText] = useState('{}')
  const [secretOpen, setSecretOpen] = useState(false)
  const [secretForm] = Form.useForm()

  useEffect(() => { if (data) setText(JSON.stringify(data.values, null, 2)) }, [data])
  useEffect(() => {
    if (jurisdictions.data) setActiveCode(jurisdictions.data.active_code)
  }, [jurisdictions.data])

  const save = async () => {
    try { await apiPut('/system/config', JSON.parse(text)); message.success('配置已更新'); reload() }
    catch (e) { message.error(`保存失败：${String(e)}`) }
  }
  const createBackup = async () => {
    try { await apiPost('/backups', {}); message.success('备份完成'); backups.reload() }
    catch (e) { message.error(String(e)) }
  }
  const verify = async (b: Backup) => {
    try { const r = await apiPost<Record<string, unknown>>(`/backups/${b.backup_id}/verify`, {}); message.success(`校验：${JSON.stringify(r)}`) }
    catch (e) { message.error(String(e)) }
  }

  const applyJurisdiction = async () => {
    if (!activeCode) return
    try {
      await apiPut('/system/jurisdictions/active', { code: activeCode })
      message.success(`已启用区域规则 ${activeCode}`)
      jurisdictions.reload()
    } catch (e) { message.error(String(e)) }
  }

  const saveProfile = async () => {
    if (!editProfile) return
    try {
      const rules = JSON.parse(rulesText)
      await apiPut(`/system/jurisdictions/${editProfile.code}`, {
        name: editProfile.name, rules, enabled: editProfile.enabled,
      })
      message.success('区域规则已保存')
      setEditProfile(null)
      jurisdictions.reload()
    } catch (e) { message.error(`保存失败：${String(e)}`) }
  }

  const createSecret = async () => {
    try {
      const values = await secretForm.validateFields()
      await apiPost('/system/secrets', values)
      message.success('凭据已加密写入保险箱')
      setSecretOpen(false)
      secretForm.resetFields()
      secrets.reload()
    } catch (e) { message.error(String(e)) }
  }

  const deleteSecret = async (item: SecretItem) => {
    try {
      await apiDelete(`/system/secrets/${encodeURIComponent(item.ref)}`)
      message.success(`已删除凭据引用 ${item.ref}`)
      secrets.reload()
    } catch (e) { message.error(String(e)) }
  }

  return (
    <div>
      <Card title="运行时配置" loading={loading} extra={<Space><Button onClick={() => setText(JSON.stringify(data?.defaults ?? {}, null, 2))}>载入默认值</Button><Button type="primary" onClick={save}>保存</Button></Space>}>
        <Typography.Paragraph type="secondary">{data?.boundary}</Typography.Paragraph>
        <Form layout="vertical"><Form.Item label="配置 JSON"><Input.TextArea rows={14} value={text} onChange={(e) => setText(e.target.value)} style={{ fontFamily: 'monospace' }} /></Form.Item></Form>
      </Card>

      <Card title="国家/地区运行规则" style={{ marginTop: 16 }}
        extra={<Space>
          <Select style={{ width: 220 }} value={activeCode} onChange={setActiveCode}
            options={(jurisdictions.data?.profiles ?? []).filter((p) => p.enabled).map((p) => ({ value: p.code, label: `${p.name} (${p.code})` }))} />
          <Button type="primary" onClick={applyJurisdiction}>设为当前规则</Button>
        </Space>}>
        <Typography.Paragraph type="secondary">{jurisdictions.data?.boundary}</Typography.Paragraph>
        <Table<JurisdictionProfile> size="small" rowKey="code" loading={jurisdictions.loading}
          dataSource={jurisdictions.data?.profiles ?? []} pagination={false}
          columns={[
            { title: 'Code', dataIndex: 'code', width: 90 },
            { title: '名称', dataIndex: 'name' },
            { title: '状态', width: 150, render: (_: unknown, r: JurisdictionProfile) => (
              <Space size={4}>
                <Tag color={r.code === jurisdictions.data?.active_code ? 'green' : 'default'}>
                  {r.code === jurisdictions.data?.active_code ? '当前生效' : '未启用'}
                </Tag>
                {!r.enabled && <Tag color="red">已停用</Tag>}
              </Space>
            ) },
            { title: '关键规则', render: (_: unknown, r: JurisdictionProfile) => (
              <Space size={4} wrap>
                <Tag>{`外部模型 ${r.rules.external_model_egress ? '允许' : '禁止'}`}</Tag>
                <Tag>{`源码外发 ${r.rules.source_code_egress ? '允许' : '禁止'}`}</Tag>
                <Tag>{`保留 ${String(r.rules.audit_retention_days ?? '-')} 天`}</Tag>
              </Space>
            ) },
            { title: '操作', width: 90, render: (_: unknown, r: JurisdictionProfile) => (
              <Button size="small" type="link" onClick={() => {
                setEditProfile(r); setRulesText(JSON.stringify(r.rules, null, 2))
              }}>编辑规则</Button>
            ) },
          ]} />
      </Card>

      <Card title="凭据保险箱" style={{ marginTop: 16 }}
        extra={<Button type="primary" onClick={() => setSecretOpen(true)}>新增/轮换凭据</Button>}>
        <Typography.Paragraph type="secondary">
          保险箱模式：{secrets.data?.vault.mode ?? '-'}；API 只回发引用名与密文指纹，明文不落库、不回发。
          GitHub 仓库与模型供应商通过 credential_ref 引用这里的凭据。
        </Typography.Paragraph>
        <Table<SecretItem> size="small" rowKey="ref" loading={secrets.loading}
          dataSource={secrets.data?.items ?? []} pagination={false}
          columns={[
            { title: '引用名', dataIndex: 'ref' },
            { title: '说明', dataIndex: 'name' },
            { title: '版本', dataIndex: 'key_version', width: 70 },
            { title: '密文指纹', dataIndex: 'fingerprint', width: 130 },
            { title: '更新时间', dataIndex: 'updated_at', width: 180 },
            { title: '操作', width: 80, render: (_: unknown, r: SecretItem) => (
              <Button size="small" danger type="link" onClick={() => deleteSecret(r)}>删除</Button>
            ) },
          ]} />
      </Card>

      <Card title="数据库备份与校验" style={{ marginTop: 16 }} extra={<Button type="primary" onClick={createBackup}>立即备份</Button>}>
        <Table<Backup> rowKey="backup_id" loading={backups.loading} dataSource={backups.data ?? []}
          columns={[
            { title: '文件', dataIndex: 'filename' }, { title: '大小', dataIndex: 'size_bytes' },
            { title: '状态', dataIndex: 'status', render: (v: string) => <Tag color={v === 'completed' ? 'green' : 'gold'}>{v}</Tag> },
            { title: 'SHA256', dataIndex: 'sha256', ellipsis: true },
            { title: '时间', dataIndex: 'created_at' },
            { title: '操作', render: (_: unknown, b: Backup) => <Button size="small" onClick={() => verify(b)}>校验</Button> },
          ]} />
      </Card>

      <Modal title={`编辑区域规则 · ${editProfile?.name ?? ''}`} open={!!editProfile}
        onOk={saveProfile} onCancel={() => setEditProfile(null)} width={760}>
        <Typography.Paragraph type="secondary">
          rules 为 JSON；external_model_egress=false 表示禁止外部模型，source_code_egress=false 表示禁止源码外发。
        </Typography.Paragraph>
        <Input.TextArea rows={18} value={rulesText} onChange={(e) => setRulesText(e.target.value)}
          style={{ fontFamily: 'monospace' }} />
      </Modal>

      <Modal title="新增/轮换凭据" open={secretOpen} onOk={createSecret}
        onCancel={() => setSecretOpen(false)}>
        <Form form={secretForm} layout="vertical">
          <Form.Item name="ref" label="引用名（credential_ref）" rules={[{ required: true }]}>
            <Input placeholder="github_repo_a / model_vendor_x" />
          </Form.Item>
          <Form.Item name="name" label="说明"><Input /></Form.Item>
          <Form.Item name="value" label="明文凭据（仅本次提交）" rules={[{ required: true }]}>
            <Input.Password autoComplete="new-password" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
