import { Empty } from 'antd'

export interface GraphNode { id: string; label: string; type?: string; status?: string; data?: Record<string, unknown> }
export interface GraphEdge { id: string; source: string; target: string; relation?: string }

/** 轻量 SVG 图：围绕圆心分层布局，真实渲染后端 Cytoscape JSON，不依赖额外图形库。 */
export default function GraphView({ nodes, edges, height = 480 }: { nodes: GraphNode[]; edges: GraphEdge[]; height?: number }) {
  if (!nodes.length) return <Empty description="暂无可视化节点" />
  const width = 960
  const cx = width / 2
  const cy = height / 2
  const radius = Math.min(width, height) / 2 - 70
  const positions = new Map<string, { x: number; y: number }>()
  nodes.forEach((node, index) => {
    const angle = (2 * Math.PI * index) / nodes.length - Math.PI / 2
    positions.set(node.id, {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    })
  })
  return (
    <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', background: '#0b1220', borderRadius: 8 }}>
      {edges.map((edge) => {
        const a = positions.get(edge.source)
        const b = positions.get(edge.target)
        if (!a || !b) return null
        return <line key={edge.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#3b4b63" strokeWidth={1.4} />
      })}
      {nodes.map((node) => {
        const p = positions.get(node.id)!
        const color = node.type === 'service' ? '#13c2c2' : node.status === 'failed' ? '#ff4d4f' : '#1677ff'
        return (
          <g key={node.id}>
            <circle cx={p.x} cy={p.y} r={26} fill={color} fillOpacity={0.18} stroke={color} strokeWidth={2} />
            <text x={p.x} y={p.y + 4} textAnchor="middle" fill="#e6f4ff" fontSize={10}>
              {node.label.length > 14 ? `${node.label.slice(0, 14)}…` : node.label}
            </text>
          </g>
        )
      })}
    </svg>
  )
}
