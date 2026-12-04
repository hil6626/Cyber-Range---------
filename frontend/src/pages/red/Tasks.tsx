import { Button, Card, Table, Tag, Typography } from 'antd'
import { Link } from 'react-router-dom'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Task { task_id: string; name: string; task_type: string; status: string; plan_id: string; attempt_count: number; max_attempts: number; result_summary: string }

export default function Tasks() {
  const { data, loading } = useFetch<Task[]>(() => apiGet('/agents/tasks'))
  return (
    <Card title="任务执行记录" extra={<Link to="/red/tasks/planner"><Button type="primary">进入规划工作台</Button></Link>}>
      <Table<Task> rowKey="task_id" loading={loading} dataSource={data ?? []} pagination={{ pageSize: 20 }}
        columns={[
          { title: '任务', dataIndex: 'name' }, { title: '类型', dataIndex: 'task_type' },
          { title: '状态', dataIndex: 'status', render: (v: string) => <Tag>{v}</Tag> },
          { title: '尝试', render: (_: unknown, r: Task) => `${r.attempt_count}/${r.max_attempts}` },
          { title: '结果', dataIndex: 'result_summary', ellipsis: true },
          { title: '规划', dataIndex: 'plan_id', render: (v: string) => <Link to={`/red/tasks/planner/${v}`}>{v.slice(0, 8)}</Link> },
        ]} />
      <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>重试与裁剪由调度器真实执行；失败原因、证据与复盘均落库。</Typography.Paragraph>
    </Card>
  )
}
