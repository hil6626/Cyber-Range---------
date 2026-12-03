import { Card, Empty, Typography } from 'antd'
import { useLocation } from 'react-router-dom'
import { matchRouteMeta } from '../routes'

/**
 * 业务页面脚手架占位：路由、导航、权限呈现与布局已接通；
 * 具体业务表格/表单/图表按第三部分交付规范在后续迭代实现，
 * 所有页面数据必须来自后端 API，不在前端伪造。
 */
export default function Placeholder() {
  const location = useLocation()
  const meta = matchRouteMeta(location.pathname)

  return (
    <Card title={meta?.title ?? '页面'}>
      <Empty
        description={
          <Typography.Text type="secondary">
            页面骨架已就位（{location.pathname}）；业务内容待按第三部分交付规范实现。
            页面数据将来自后端 API，前端仅做展示与交互，不内置伪造数据。
          </Typography.Text>
        }
      />
    </Card>
  )
}
