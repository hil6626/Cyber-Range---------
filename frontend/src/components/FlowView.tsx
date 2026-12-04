import { Empty } from 'antd'

export interface FlowNode {
  id: string
  label: string
  status: string
  groupIndex: number
  row: number
}
export interface FlowEdge { source: string; target: string }

const COLORS: Record<string, string> = {
  completed: '#52c41a', failed: '#ff4d4f', skipped: '#faad14',
  running: '#1677ff', pending: '#8c8c8c', queued: '#8c8c8c',
}

/** 时序流程图：按队列分组从左到右分列，同组任务纵向排列，点击节点打开任务详情。 */
export default function FlowView({
  nodes, edges, onNodeClick,
}: { nodes: FlowNode[]; edges: FlowEdge[]; onNodeClick?: (id: string) => void }) {
  if (!nodes.length) return <Empty description="暂无任务节点" />
  const colWidth = 240
  const rowHeight = 74
  const maxRow = Math.max(...nodes.map((n) => n.row), 0)
  const width = Math.max(960, (Math.max(...nodes.map((n) => n.groupIndex), 0) + 1) * colWidth + 40)
  const height = Math.max(320, (maxRow + 1) * rowHeight + 60)
  const pos = new Map<string, { x: number; y: number }>()
  nodes.forEach((n) => pos.set(n.id, { x: 40 + n.groupIndex * colWidth, y: 40 + n.row * rowHeight }))

  return (
    <div style={{ overflowX: 'auto' }}>
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', minWidth: width, background: '#0b1220', borderRadius: 8 }}>
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,0 L8,4 L0,8 z" fill="#3b4b63" />
          </marker>
        </defs>
        {edges.map((e, i) => {
          const a = pos.get(e.source); const b = pos.get(e.target)
          if (!a || !b) return null
          const x1 = a.x + 190; const y1 = a.y + 18
          const x2 = b.x; const y2 = b.y + 18
          const mid = (x1 + x2) / 2
          return <path key={i} d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`}
            fill="none" stroke="#3b4b63" strokeWidth={1.4} markerEnd="url(#arrow)" />
        })}
        {nodes.map((n) => {
          const p = pos.get(n.id)!
          const color = COLORS[n.status] ?? '#8c8c8c'
          return (
            <g key={n.id} style={{ cursor: onNodeClick ? 'pointer' : 'default' }}
              onClick={() => onNodeClick?.(n.id)}>
              <rect x={p.x} y={p.y} width={190} height={36} rx={6}
                fill={`${color}22`} stroke={color} strokeWidth={1.6} />
              <text x={p.x + 8} y={p.y + 22} fill="#e6f4ff" fontSize={11}>
                {n.label.length > 20 ? `${n.label.slice(0, 20)}…` : n.label}
              </text>
            </g>
          )
        })}
      </svg>
    </div>
  )
}
