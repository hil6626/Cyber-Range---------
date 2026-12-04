import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Spin } from 'antd'
import type { ReactElement } from 'react'
import { AuthProvider, useAuth } from './auth/AuthContext'
import AppLayout from './layout/AppLayout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import LiveDelivery from './pages/LiveDelivery'
import Placeholder from './pages/Placeholder'
import NotFound from './pages/NotFound'
import BlueRisks from './pages/blue/Risks'
import BlueRemediations from './pages/blue/Remediations'
import BlueRetests from './pages/blue/Retests'
import BlueOverview from './pages/blue/Overview'
import RiskDetail from './pages/blue/RiskDetail'
import Reports from './pages/blue/Reports'
import RedProfiles from './pages/red/Profiles'
import ProfileDetail from './pages/red/ProfileDetail'
import PlannerWorkbench from './pages/red/PlannerWorkbench'
import ManualTasks from './pages/red/ManualTasks'
import KnowledgeSearch from './pages/ai/KnowledgeSearch'
import ToolsRegistry from './pages/ai/ToolsRegistry'
import Assets from './pages/red/Assets'
import Topology from './pages/red/Topology'
import AttackGraph from './pages/red/AttackGraph'
import CapabilityCenter from './pages/red/CapabilityCenter'
import SecurityModules from './pages/red/SecurityModules'
import EvidencePage from './pages/red/Evidence'
import Sandbox from './pages/red/Sandbox'
import Tasks from './pages/red/Tasks'
import RedOverview from './pages/red/Overview'
import AiOverview from './pages/ai/AiOverview'
import Models from './pages/ai/Models'
import LocalModels from './pages/ai/LocalModels'
import Routing from './pages/ai/Routing'
import KnowledgeCenter from './pages/ai/KnowledgeCenter'
import KnowledgeReview from './pages/ai/KnowledgeReview'
import GithubSources from './pages/ai/GithubSources'
import IntelSources from './pages/ai/IntelSources'
import AIAnalysis from './pages/ai/AIAnalysis'
import Experiences from './pages/ai/Experiences'
import AgentConfig from './pages/ai/AgentConfig'
import Users from './pages/system/Users'
import Roles from './pages/system/Roles'
import Permissions from './pages/system/Permissions'
import Authorization from './pages/system/Authorization'
import Audit from './pages/system/Audit'
import Notifications from './pages/system/Notifications'
import SystemConfig from './pages/system/SystemConfig'
import StoragePage from './pages/system/Storage'
import Monitoring from './pages/system/Monitoring'
import Connectors from './pages/system/Connectors'
import SupplyChain from './pages/system/SupplyChain'
import PlatformObservability from './pages/system/PlatformObservability'
import { ROUTES } from './routes'

const PAGE_BY_PATH: Record<string, ReactElement> = {
  '/delivery/live': <LiveDelivery />,
  '/ai/overview': <AiOverview />,  '/ai/models': <Models />,
  '/ai/local-models': <LocalModels />,
  '/ai/model-routing': <Routing />,
  '/ai/knowledge': <KnowledgeCenter />,
  '/ai/knowledge/github': <GithubSources />,
  '/ai/knowledge/source-search': <KnowledgeSearch />,
  '/ai/knowledge/review': <KnowledgeReview />,
  '/ai/knowledge/history': <Experiences />,
  '/ai/knowledge/intel': <IntelSources />,
  '/ai/analysis': <AIAnalysis />,
  '/ai/agent': <AgentConfig />,
  '/ai/agent/config': <AgentConfig />,
  '/ai/agent/planner-debug': <PlannerWorkbench />,
  '/ai/agent/experience': <Experiences />,
  '/tools/registry': <ToolsRegistry />,

  '/red/overview': <RedOverview />,
  '/red/assets': <Assets />,
  '/red/assets/topology': <Topology />,
  '/red/assets/profiles': <RedProfiles />,
  '/red/tasks': <Tasks />,
  '/red/tasks/manual': <ManualTasks />,
  '/red/tasks/planner': <PlannerWorkbench />,
  '/red/attack-graph': <AttackGraph />,
  '/red/capabilities': <CapabilityCenter />,
  '/red/modules': <SecurityModules />,
  '/red/sandbox': <Sandbox />,
  '/red/evidence': <EvidencePage />,

  '/blue/overview': <BlueOverview />,
  '/blue/risks': <BlueRisks />,
  '/blue/remediation': <BlueRemediations />,
  '/blue/retest': <BlueRetests />,
  '/blue/reports': <Reports />,

  '/system/users': <Users />,
  '/system/roles': <Roles />,
  '/system/permissions': <Permissions />,
  '/system/authorization': <Authorization />,
  '/system/audit': <Audit />,
  '/system/notifications': <Notifications />,
  '/system/config': <SystemConfig />,
  '/system/storage': <StoragePage />,
  '/system/monitoring': <Monitoring />,
  '/system/observability': <PlatformObservability />,
  '/system/connectors': <Connectors />,
  '/system/supply-chain': <SupplyChain />,
}

function RequireAuth({ children }: { children: ReactElement }) {
  const { user, loading } = useAuth()
  const location = useLocation()
  if (loading) return <Spin fullscreen tip="正在恢复会话…" />
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />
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
            {ROUTES.filter((r) => r.path !== '/dashboard' && !r.path.includes(':')).map((r) => (
              <Route key={r.path} path={r.path} element={PAGE_BY_PATH[r.path] ?? <Placeholder />} />
            ))}
            <Route path="/red/assets/profiles/:profileId" element={<ProfileDetail />} />
            <Route path="/red/tasks/planner/:planId" element={<PlannerWorkbench />} />
            <Route path="/blue/risks/:riskId" element={<RiskDetail />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  )
}
