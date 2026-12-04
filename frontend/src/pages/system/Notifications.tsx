import { Button, Card, List, message, Tag, Typography } from 'antd'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Notification { id: string; type: string; title: string; body: string; read: boolean; created_at: string }

export default function Notifications() {
  const { data, loading, reload } = useFetch<Notification[]>(() => apiGet('/notifications'))
  const read = async (id: string) => {
    try { await apiPost(`/notifications/${id}/read`, {}); reload() } catch (e) { message.error(String(e)) }
  }
  const readAll = async () => {
    try { await apiPost('/notifications/read-all', {}); reload() } catch (e) { message.error(String(e)) }
  }
  return (
    <Card title="通知中心" loading={loading} extra={<Button onClick={readAll}>全部已读</Button>}>
      <List dataSource={data ?? []} locale={{ emptyText: '暂无通知' }}
        renderItem={(n) => (
          <List.Item actions={n.read ? [] : [<Button key="r" size="small" onClick={() => read(n.id)}>标记已读</Button>]}>
            <List.Item.Meta
              title={<span>{n.title} {!n.read && <Tag color="blue">未读</Tag>} <Tag>{n.type}</Tag></span>}
              description={<><Typography.Text>{n.body}</Typography.Text><br /><Typography.Text type="secondary">{n.created_at}</Typography.Text></>}
            />
          </List.Item>
        )} />
    </Card>
  )
}
