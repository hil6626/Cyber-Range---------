import { Card, Table, Tag } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Permission { permission_key: string; module: string; description: string }

export default function Permissions() {
  const { data, loading } = useFetch<Permission[]>(() => apiGet('/permissions'))
  return (
    <Card title="权限字典">
      <Table<Permission> rowKey="permission_key" loading={loading} dataSource={data ?? []} pagination={{ pageSize: 30 }}
        columns={[
          { title: '模块', dataIndex: 'module', render: (v: string) => <Tag>{v}</Tag> },
          { title: '权限键', dataIndex: 'permission_key' },
          { title: '说明', dataIndex: 'description' },
        ]} />
    </Card>
  )
}
