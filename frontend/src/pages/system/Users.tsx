import { Button, Card, Form, Input, message, Modal, Select, Space, Table, Tag } from 'antd'
import { useState } from 'react'
import { apiGet, apiPatch, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface User { id: string; username: string; display_name: string; status: string; role_ids: string[] }
interface Role { id: string; role_key: string; name: string }

export default function Users() {
  const users = useFetch<User[]>(() => apiGet('/users'))
  const roles = useFetch<Role[]>(() => apiGet('/roles'))
  const [open, setOpen] = useState(false); const [form] = Form.useForm()
  const create = async () => {
    try { await apiPost('/users', await form.validateFields()); message.success('用户已创建'); setOpen(false); users.reload() }
    catch (e) { message.error(String(e)) }
  }
  const toggle = async (u: User) => {
    try { await apiPatch(`/users/${u.id}`, { status: u.status === 'active' ? 'disabled' : 'active' }); users.reload() }
    catch (e) { message.error(String(e)) }
  }
  return (
    <Card title="用户管理" extra={<Button type="primary" onClick={() => setOpen(true)}>新增用户</Button>}>
      <Table<User> rowKey="id" loading={users.loading} dataSource={users.data ?? []}
        columns={[
          { title: '用户名', dataIndex: 'username' }, { title: '显示名', dataIndex: 'display_name' },
          { title: '状态', dataIndex: 'status', render: (v: string) => <Tag color={v === 'active' ? 'green' : 'default'}>{v}</Tag> },
          { title: '角色', dataIndex: 'role_ids', render: (v: string[]) => (v ?? []).map((id) => <Tag key={id}>{roles.data?.find((r) => r.id === id)?.name ?? id}</Tag>) },
          { title: '操作', render: (_: unknown, u: User) => <Button size="small" onClick={() => toggle(u)}>{u.status === 'active' ? '停用' : '启用'}</Button> },
        ]} />
      <Modal title="新增用户" open={open} onOk={create} onCancel={() => setOpen(false)}>
        <Form form={form} layout="vertical">
          <Form.Item name="username" label="用户名" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="password" label="初始密码（≥10 位）" rules={[{ required: true, min: 10 }]}><Input.Password /></Form.Item>
          <Form.Item name="display_name" label="显示名"><Input /></Form.Item>
          <Form.Item name="role_ids" label="角色">
            <Select mode="multiple" options={(roles.data ?? []).map((r) => ({ value: r.id, label: `${r.name}（${r.role_key}）` }))} />
          </Form.Item>
        </Form>
        <Space><span /></Space>
      </Modal>
    </Card>
  )
}

