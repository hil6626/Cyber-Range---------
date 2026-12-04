import { Button, Card, Form, Input, message, Modal, Select, Table, Tag } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost, apiPut } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Role { id: string; role_key: string; name: string; description: string; is_system: boolean; permissions: string[] }
interface Permission { permission_key: string; module: string; description: string }

export default function Roles() {
  const roles = useFetch<Role[]>(() => apiGet('/roles'))
  const perms = useFetch<Permission[]>(() => apiGet('/permissions'))
  const [createOpen, setCreateOpen] = useState(false)
  const [edit, setEdit] = useState<Role | null>(null)
  const [form] = Form.useForm(); const [permForm] = Form.useForm()

  const create = async () => {
    try { await apiPost('/roles', await form.validateFields()); message.success('角色已创建'); setCreateOpen(false); roles.reload() }
    catch (e) { message.error(String(e)) }
  }
  const savePerms = async () => {
    if (!edit) return
    try {
      await apiPut(`/roles/${edit.id}/permissions`, { permissions: permForm.getFieldValue('permissions') })
      message.success('角色权限已更新'); setEdit(null); roles.reload()
    } catch (e) { message.error(String(e)) }
  }
  return (
    <Card title="角色与权限" extra={<Button type="primary" onClick={() => setCreateOpen(true)}>新增角色</Button>}>
      <Table<Role> rowKey="id" loading={roles.loading} dataSource={roles.data ?? []}
        columns={[
          { title: '标识', dataIndex: 'role_key' }, { title: '名称', dataIndex: 'name' },
          { title: '系统内置', dataIndex: 'is_system', render: (v: boolean) => <Tag color={v ? 'gold' : 'default'}>{v ? '是' : '否'}</Tag> },
          { title: '权限数', dataIndex: 'permissions', render: (v: string[]) => v?.length ?? 0 },
          { title: '说明', dataIndex: 'description' },
          { title: '操作', render: (_: unknown, r: Role) => <Button size="small" disabled={r.is_system} onClick={() => { setEdit(r); permForm.setFieldsValue({ permissions: r.permissions }) }}>配置权限</Button> },
        ]} />
      <Modal title="新增角色" open={createOpen} onOk={create} onCancel={() => setCreateOpen(false)}>
        <Form form={form} layout="vertical">
          <Form.Item name="role_key" label="角色标识" rules={[{ required: true, pattern: /^[a-z0-9_.-]+$/ }]}><Input /></Form.Item>
          <Form.Item name="name" label="名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label="说明"><Input.TextArea rows={2} /></Form.Item>
        </Form>
      </Modal>
      <Modal title={`配置权限：${edit?.name ?? ''}`} open={!!edit} onOk={savePerms} onCancel={() => setEdit(null)} width={720}>
        <Form form={permForm} layout="vertical">
          <Form.Item name="permissions" label="权限点">
            <Select mode="multiple" optionFilterProp="label"
              options={(perms.data ?? []).map((p) => ({ value: p.permission_key, label: `${p.module} / ${p.permission_key} - ${p.description}` }))} />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  )
}
