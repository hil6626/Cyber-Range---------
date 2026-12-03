import { Card, Col, Row, Statistic, Tag, Typography } from 'antd'
import { useAuth } from '../auth/AuthContext'

export default function Dashboard() {
  const { user } = useAuth()
  return (
    <Row gutter={[16, 16]}>
      <Col span={24}>
        <Card>
          <Typography.Title level={4}>欢迎，{user?.display_name ?? user?.username}</Typography.Title>
          <Typography.Paragraph type="secondary">
            本平台面向已授权资产的安全管理、非侵入式检查编排、风险归档与修复复测；不提供自动化利用、绕过防护或横向移动能力。
          </Typography.Paragraph>
          <SpaceTags roles={user?.roles ?? []} permissions={user?.permissions ?? []} />
        </Card>
      </Col>
      <Col span={8}>
        <Card><Statistic title="角色数量" value={user?.roles.length ?? 0} /></Card>
      </Col>
      <Col span={8}>
        <Card><Statistic title="权限点数量" value={user?.permissions.length ?? 0} /></Card>
      </Col>
      <Col span={8}>
        <Card><Statistic title="环境" value="开发脚手架" /></Card>
      </Col>
    </Row>
  )
}

function SpaceTags({ roles, permissions }: { roles: string[]; permissions: string[] }) {
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
      {roles.map((r) => (
        <Tag key={r} color="geekblue">{r}</Tag>
      ))}
      {permissions.slice(0, 12).map((p) => (
        <Tag key={p}>{p}</Tag>
      ))}
      {permissions.length > 12 ? <Tag>+{permissions.length - 12}</Tag> : null}
    </div>
  )
}
