import { Layout, Menu, Dropdown, Avatar, Space, Tag } from 'antd'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import type { MenuProps } from 'antd'
import { useAuth } from '../auth/AuthContext'
import { PANEL_LABELS, ROUTES, type PanelKey, type RouteMeta } from '../routes'

const { Header, Sider, Content } = Layout

function hasPermission(userPerms: string[], meta: RouteMeta): boolean {
  if (!meta.permission) return true
  return userPerms.includes(meta.permission) || userPerms.includes('*')
}

export default function AppLayout() {
  const { user, logout } = useAuth()
  const location = useLocation()
  const navigate = useNavigate()
  const perms = user?.permissions ?? []

  const panels = (Object.keys(PANEL_LABELS) as PanelKey[]).map((panel) => {
    const items = ROUTES.filter((r) => r.panel === panel && hasPermission(perms, r))
    if (items.length === 0) return null
    return {
      key: panel,
      label: PANEL_LABELS[panel],
      children: items.map((r) => ({ key: r.path, label: r.title })),
    }
  }).filter(Boolean) as MenuProps['items']

  const userMenu: MenuProps['items'] = [
    {
      key: 'logout',
      label: '退出登录',
      onClick: async () => {
        await logout()
        navigate('/login', { replace: true })
      },
    },
  ]

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider width={232} theme="dark">
        <div style={{ color: '#fff', padding: '16px 20px', fontWeight: 600, fontSize: 15 }}>
          Cyber Range 演习平台
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[location.pathname]}
          defaultOpenKeys={['ai', 'red', 'blue', 'system']}
          items={panels}
          onClick={({ key }) => navigate(key)}
        />
      </Sider>
      <Layout>
        <Header style={{ background: '#fff', display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0 24px' }}>
          <Space>
            <span style={{ fontWeight: 600 }}>安全管理与非侵入式检查编排平台</span>
            {user?.organization_id ? <Tag color="blue">组织 {user.organization_id}</Tag> : null}
          </Space>
          <Dropdown menu={{ items: userMenu }}>
            <Space style={{ cursor: 'pointer' }}>
              <Avatar>{(user?.display_name ?? 'U').slice(0, 1)}</Avatar>
              <span>{user?.display_name ?? user?.username}</span>
            </Space>
          </Dropdown>
        </Header>
        <Content style={{ padding: 24, background: '#f5f5f5' }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  )
}
