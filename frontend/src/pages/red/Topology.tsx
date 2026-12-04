import { useMemo, useState } from 'react'
import {
  Badge, Button, Card, Descriptions, Divider, Drawer, Empty, Select, Space, Switch,
  Table, Tag, Tooltip, Typography,
} from 'antd'
import { useNavigate } from 'react-router-dom'
import LayeredGraph, { LayerNode, LayerEdge, ROLE_LABEL } from '../../components/LayeredGraph'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Topo { nodes: LayerNode[]; edges: LayerEdge[]; note?: string; summary?: Record<string, number> }

const RISK_COLOR: Record<string, string> = { critical: 'red', high: 'volcano', medium: 'orange', low: 'blue' }

export default function Topology() {
  const navigate = useNavigate()
  const { data, loading, error, reload } = useFetch<Topo>(() => apiGet('/assets/topology'))
  const [role, setRole] = useState<string | undefined>()
  const [highRiskOnly, setHighRiskOnly] = useState(false)
  const [unprobedOnly, setUnprobedOnly] = useState(false)
  const [selected, setSelected] = useState<LayerNode | null>(null)
  const [services, setServices] = useState<Array<Record<string, unknown>>>([])

  const blockedAssetIds = new Set(
    (data?.nodes ?? [])
      .filter((node) => node.type === 'asset' && node.authorized === false)
      .map((node) => node.id),
  )
  const allEdges = (data?.edges ?? []).filter(
    (edge) => !blockedAssetIds.has(edge.source) && !blockedAssetIds.has(edge.target),
  )
  const connectedIds = new Set(allEdges.flatMap((edge) => [edge.source, edge.target]))
  const allNodes = (data?.nodes ?? []).filter(
    (node) => !(node.type === 'asset' && blockedAssetIds.has(node.id)) &&
      (node.type === 'asset' || connectedIds.has(node.id)),
  )

  const visibleIds = useMemo(() => {
    const ids = new Set<string>()
    allNodes.forEach((node) => {
      if (role && (node.role !== role && node.type !== role)) return
      if (highRiskOnly && !(node.type === 'risk' && ['critical', 'high'].includes(String(node.severity)))) {
        if (node.type !== 'asset') return
      }
      if (highRiskOnly && node.type === 'asset' && !(Number(node.risk_count) > 0)) return
      if (unprobedOnly && node.type === 'asset' && node.profile_status !== '待画像') return
      if (unprobedOnly && node.type !== 'asset') return
      ids.add(node.id)
    })
    return ids
  }, [allNodes, role, highRiskOnly, unprobedOnly])

  const nodes = allNodes.filter((n) => visibleIds.has(n.id))
  const edges = allEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))

  const openDetail = async (node: LayerNode) => {
    setSelected(node)
    setServices([])
    if (node.type === 'asset') {
      try {
        const list = await apiGet<Array<Record<string, unknown>>>(`/assets/${node.id}/services`)
        setServices(list ?? [])
      } catch {
        setServices([])
      }
    }
  }

  const auth = (selected?.authorization ?? {}) as Record<string, unknown>

  return (
    <Card
      title="资产拓扑"
      loading={loading}
      extra={<Typography.Text type="secondary">{data?.note}</Typography.Text>}
    >
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Space wrap style={{ marginBottom: 12 }}>
        <Select allowClear placeholder="按角色过滤" style={{ width: 160 }} value={role} onChange={setRole}
          options={Object.entries(ROLE_LABEL).map(([v, l]) => ({ value: v, label: l }))} />
        <Space size={4}>
          <Switch size="small" checked={highRiskOnly} onChange={setHighRiskOnly} />
          <Typography.Text>仅高危</Typography.Text>
        </Space>
        <Space size={4}>
          <Switch size="small" checked={unprobedOnly} onChange={setUnprobedOnly} />
          <Typography.Text>仅待画像</Typography.Text>
        </Space>
        <Button size="small" onClick={() => reload()}>刷新</Button>
        <Tooltip title="拓扑来自授权资产、画像与真实风险记录；不推断未知攻击路径">
          <Tag color="blue">节点 {nodes.length} / 连线 {edges.length}</Tag>
        </Tooltip>
        {data?.summary && (
          <Tag color="geekblue">
            已验证 {data.summary.verified_assets} · 待画像 {data.summary.unprobed_assets}
          </Tag>
        )}
      </Space>
      <LayeredGraph nodes={nodes} edges={edges} onNodeClick={openDetail} selectedId={selected?.id}
        emptyText="当前过滤条件下无节点" />
      <Table size="small" style={{ marginTop: 16 }} rowKey="id" pagination={{ pageSize: 10 }}
        dataSource={nodes}
        columns={[
          { title: '节点', dataIndex: 'label' },
          { title: '角色', dataIndex: 'role', render: (v: string) => <Tag>{ROLE_LABEL[v] || v}</Tag> },
          {
            title: '画像/授权', render: (_: unknown, r: LayerNode) => (
              <Space size={4}>
                <Tag color={r.profile_status === '已完成' ? 'green' : r.profile_status === '待画像' ? 'default' : 'gold'}>
                  {String(r.profile_status ?? '-')}
                </Tag>
                <Tag color={(r.authorization as Record<string, unknown>)?.state === '有效' ? 'green' : 'orange'}>
                  {String((r.authorization as Record<string, unknown>)?.state ?? '-')}
                </Tag>
              </Space>
            ),
          },
          { title: '风险', dataIndex: 'risk_count', render: (v: number) => (v ? <Badge count={v} /> : '-') },
          { title: '状态', dataIndex: 'status' },
          {
            title: '操作', width: 200, render: (_: unknown, r: LayerNode) => (
              <Space>
                <Button size="small" type="link" onClick={() => openDetail(r)}>详情</Button>
                {r.type === 'asset' && (
                  <Button size="small" type="link"
                    onClick={() => navigate(`/red/tasks/planner?asset_id=${r.id}`)}>评估规划</Button>
                )}
              </Space>
            ),
          },
        ]} />

      <Drawer width={480} title={selected?.label ?? '节点详情'} open={!!selected} onClose={() => setSelected(null)}>
        {!selected ? <Empty /> : (
          <>
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label="节点类型">{selected.type}</Descriptions.Item>
              <Descriptions.Item label="角色">{ROLE_LABEL[selected.role || ''] || selected.role || '-'}</Descriptions.Item>
              {selected.type === 'asset' && (
                <>
                  <Descriptions.Item label="主机 / IP">
                    {String((selected.data as Record<string, unknown>)?.hostname || '-')} /
                    {String((selected.data as Record<string, unknown>)?.ip_address || '-')}
                  </Descriptions.Item>
                  <Descriptions.Item label="环境">
                    {String((selected.data as Record<string, unknown>)?.environment || '-')}
                  </Descriptions.Item>
                  <Descriptions.Item label="画像状态">{String(selected.profile_status || '-')}</Descriptions.Item>
                  <Descriptions.Item label="授权状态">
                    <Tag color={auth.state === '有效' ? 'green' : 'orange'}>{String(auth.state || '未授权')}</Tag>
                  </Descriptions.Item>
                  <Descriptions.Item label="授权有效期">
                    {auth.expires_at ? new Date(String(auth.expires_at)).toLocaleString() : '长期 / 未登记'}
                  </Descriptions.Item>
                  <Descriptions.Item label="授权范围">
                    {Array.isArray(auth.scope) && auth.scope.length
                      ? (auth.scope as string[]).join(', ')
                      : '-'}
                  </Descriptions.Item>
                  <Descriptions.Item label="关联风险">{String(selected.risk_count ?? 0)}</Descriptions.Item>
                </>
              )}
              {selected.type === 'service' && (
                <>
                  <Descriptions.Item label="端口">
                    {String((selected.data as Record<string, unknown>)?.port ?? '-')}
                  </Descriptions.Item>
                  <Descriptions.Item label="协议">
                    {String((selected.data as Record<string, unknown>)?.protocol ?? '-')}
                  </Descriptions.Item>
                  <Descriptions.Item label="版本">
                    {String((selected.data as Record<string, unknown>)?.version || '未识别')}
                  </Descriptions.Item>
                </>
              )}
              {selected.type === 'risk' && (
                <>
                  <Descriptions.Item label="等级">{String(selected.severity ?? '-')}</Descriptions.Item>
                  <Descriptions.Item label="类别">
                    {String((selected.data as Record<string, unknown>)?.category ?? '-')}
                  </Descriptions.Item>
                  <Descriptions.Item label="证据数">
                    {String((selected.data as Record<string, unknown>)?.evidence_count ?? 0)}
                  </Descriptions.Item>
                </>
              )}
            </Descriptions>
            {selected.type === 'asset' && (
              <>
                <Divider orientation="left" plain>端口与服务</Divider>
                <Table size="small" rowKey="service_id" pagination={false} dataSource={services}
                  locale={{ emptyText: '未登记服务' }}
                  columns={[
                    { title: '端口', dataIndex: 'port' },
                    { title: '协议', dataIndex: 'protocol' },
                    { title: '服务', dataIndex: 'service_name' },
                    { title: '版本', dataIndex: 'version' },
                  ]} />
                <Divider />
                <Space>
                  <Button type="primary"
                    onClick={() => navigate(`/red/tasks/planner?asset_id=${selected.id}`)}>创建评估规划</Button>
                  <Button onClick={() => navigate(`/red/assets/profiles?asset_id=${selected.id}`)}>查看画像</Button>
                </Space>
                <Typography.Paragraph type="secondary" style={{ marginTop: 12, fontSize: 12 }}>
                  动作仅限授权范围内的配置核查、被动分析与证据采集；样本下发与主动利用不在平台能力边界内。
                </Typography.Paragraph>
              </>
            )}
            {selected.type === 'risk' && (
              <Button style={{ marginTop: 12 }}
                onClick={() => navigate(`/blue/risks?risk_id=${String((selected.data as Record<string, unknown>)?.risk_id)}`)}>
                查看风险详情
              </Button>
            )}
            {selected.type === 'service' && (
              <Typography.Paragraph type="secondary" style={{ marginTop: 12, fontSize: 12 }}>
                关联资产：{String((selected.data as Record<string, unknown>)?.asset_id ?? '-')}
              </Typography.Paragraph>
            )}
          </>
        )}
      </Drawer>
    </Card>
  )
}
