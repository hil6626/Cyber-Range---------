import { Card, Table, Tag, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface ToolItem {
  id: string
  tool_key: string
  name: string
  category: string
  description: string
  kind: string
  entrypoint: string
  enabled: boolean
  config: Record<string, unknown>
}

export default function ToolsRegistry() {
  const tools = useFetch<{ items: ToolItem[] }>(() => apiGet('/tools'))

  return (
    <Card title="工具注册中心" extra={<Typography.Text type="secondary">仅登记授权范围内的防御性检查类工具</Typography.Text>}>
      {tools.error && <Typography.Text type="danger">{tools.error}</Typography.Text>}
      <Table<ToolItem>
        rowKey="id"
        loading={tools.loading}
        dataSource={tools.data?.items ?? []}
        pagination={{ pageSize: 10 }}
        columns={[
          { title: '工具键', dataIndex: 'tool_key' },
          { title: '名称', dataIndex: 'name' },
          { title: '类别', dataIndex: 'category' },
          { title: '类型', dataIndex: 'kind' },
          {
            title: '启用',
            dataIndex: 'enabled',
            render: (v: boolean) => (v ? <Tag color="green">启用</Tag> : <Tag>停用</Tag>),
          },
          { title: '说明', dataIndex: 'description' },
        ]}
      />
    </Card>
  )
}
