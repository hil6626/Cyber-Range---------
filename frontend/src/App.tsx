import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Spin } from 'antd'
import type { ReactElement } from 'react'
import { AuthProvider, useAuth } from './auth/AuthContext'
import AppLayout from './layout/AppLayout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Placeholder from './pages/Placeholder'
import NotFound from './pages/NotFound'
import BlueRisks from './pages/blue/Risks'
import BlueRemediations from './pages/blue/Remediations'
import BlueRetests from './pages/blue/Retests'
import RedProfiles from './pages/red/Profiles'
import PlannerQueue from './pages/red/PlannerQueue'
import KnowledgeSearch from './pages/ai/KnowledgeSearch'
import ToolsRegistry from './pages/ai/ToolsRegistry'
import { ROUTES } from './routes'

const PAGE_BY_PATH: Record<string, ReactElement> = {
  '/blue/risks': <BlueRisks />,
  '/blue/remediation': <BlueRemediations />,
  '/blue/retest': <BlueRetests />,
  '/red/assets/profiles': <RedProfiles />,
  '/red/tasks/planner': <PlannerQueue />,
  '/ai/knowledge/source-search': <KnowledgeSearch />,
  '/tools/registry': <ToolsRegistry />,
}

function RequireAuth({ children }: { children: ReactElement }) {
  const { user, loading } = useAuth()
  const location = useLocation()
  if (loading) {
    return <Spin fullscreen tip="正在恢复会话…" />
  }
  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />
  }
  return children
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<RequireAuth><AppLayout /></RequireAuth>}>
            <Route path="/dashboard" element={<Dashboard />} />
            {ROUTES.filter((r) => r.path !== '/dashboard').map((r) => (
              <Route key={r.path} path={r.path} element={PAGE_BY_PATH[r.path] ?? <Placeholder />} />
            ))}
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  )
}
