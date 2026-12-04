import { Empty, Space, Button, Tooltip } from 'antd'
import { useMemo, useRef, useState } from 'react'

export interface LayerNode {
  id: string
  label: string
  type?: string
  status?: string
  role?: string
  stage?: number
  data?: Record<string, unknown>
  [key: string]: unknown
}

export interface LayerEdge { id: string; source: string; target: string; relation?: string; kind?: string }

export const ROLE_ORDER = ['gateway', 'web', 'backend', 'endpoint', 'service', 'marker']
export const ROLE_LABEL: Record<string, string> = {
  gateway: '网关/WAF', web: 'Web 应用', backend: '后端服务',
  endpoint: '终端/沙箱', service: '服务端口', marker: '风险标记',
}
export const STAGE_ORDER = ['入口', '探测', '利用', '中间状态', '拓展', '终点']

const EDGE_STYLE: Record<string, { stroke: string; dash?: string; width: number; label: string }> = {
  business: { stroke: '#3b4b63', width: 1.4, label: '已知业务链路' },
  verified: { stroke: '#ff4d4f', width: 2, label: '已验证风险' },
  possible: { stroke: '#fa8c16', dash: '6 4', width: 1.8, label: '潜在风险（未验证）' },
  unprobed: { stroke: '#8c8c8c', dash: '3 5', width: 1.4, label: '待探测/待画像' },
}

const STATUS_COLOR: Record<string, string> = {
  success: '#52c41a', completed: '#52c41a', failed: '#ff4d4f', error: '#ff4d4f',
  running: '#1677ff', executing: '#1677ff', reasoning: '#722ed1', planned: '#722ed1',
  bypassed: '#faad14', skipped: '#faad14', blocked: '#faad14',
}

export function nodeColor(node: LayerNode): string {
  if (node.type === 'risk' || node.type === 'marker') {
    return node.severity === 'critical' || node.severity === 'high' ? '#ff4d4f' : '#fa8c16'
  }
  if (node.type === 'service') return '#13c2c2'
  if (node.type === 'plan') return '#722ed1'
  if (node.status && STATUS_COLOR[node.status]) return STATUS_COLOR[node.status]
  if (node.role === 'gateway') return '#eb2f96'
  if (node.role === 'web') return '#1677ff'
  if (node.role === 'backend') return '#2f54eb'
  if (node.role === 'endpoint') return '#faad14'
  return '#1677ff'
}

export default function LayeredGraph({
  nodes, edges, groupOrder = ROLE_ORDER, groupOf, height = 520,
  onNodeClick, selectedId, emptyText = '暂无可视化节点',
}: {
  nodes: LayerNode[]
  edges: LayerEdge[]
  groupOrder?: string[]
  groupOf?: (node: LayerNode) => string
  height?: number
  onNodeClick?: (node: LayerNode) => void
  selectedId?: string
  emptyText?: string
}) {
  const svgRef = useRef<SVGSVGElement | null>(null)
  const [scale, setScale] = useState(1)
  const [offset, setOffset] = useState({ x: 0, y: 0 })
  const dragRef = useRef<{ x: number; y: number; ox: number; oy: number } | null>(null)
  const [dragMoved, setDragMoved] = useState(false)

  const layout = useMemo(() => {
    const width = 1100
    const resolveGroup = groupOf ?? ((n: LayerNode) => n.role || 'web')
    const groups = new Map<string, LayerNode[]>()
    nodes.forEach((node) => {
      const key = resolveGroup(node)
      if (!groups.has(key)) groups.set(key, [])
      groups.get(key)!.push(node)
    })
    const ordered = [...groups.keys()].sort((a, b) => {
      const ia = groupOrder.indexOf(a)
      const ib = groupOrder.indexOf(b)
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib)
    })
    const colWidth = Math.max(180, width / Math.max(1, ordered.length))
    const positions = new Map<string, { x: number; y: number; group: string }>()
    ordered.forEach((group, ci) => {
      const members = groups.get(group)!
      const rows = Math.max(1, members.length)
      const rowGap = Math.min(110, (height - 90) / rows)
      members.forEach((node, ri) => {
        positions.set(node.id, {
          x: colWidth * ci + colWidth / 2,
          y: 60 + rowGap * ri + rowGap / 2,
          group,
        })
      })
    })
    return { width, positions, ordered }
  }, [nodes, groupOf, groupOrder, height])

  const exportSvg = () => {
    const svg = svgRef.current
    if (!svg) return
    const source = svg.outerHTML
    const blob = new Blob([`<?xml version="1.0" encoding="UTF-8"?>${source}`],
      { type: 'image/svg+xml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `graph-${Date.now()}.svg`
    a.click()
    URL.revokeObjectURL(url)
  }

  const exportPng = () => {
    const svg = svgRef.current
    if (!svg) return
    const source = new Blob([svg.outerHTML], { type: 'image/svg+xml;charset=utf-8' })
    const url = URL.createObjectURL(source)
    const img = new Image()
    img.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = layout.width * 2
      canvas.height = height * 2
      const ctx = canvas.getContext('2d')
      if (!ctx) return
      ctx.fillStyle = '#0b1220'
      ctx.fillRect(0, 0, canvas.width, canvas.height)
      ctx.scale(2, 2)
      ctx.drawImage(img, 0, 0, layout.width, height)
      URL.revokeObjectURL(url)
      const a = document.createElement('a')
      a.href = canvas.toDataURL('image/png')
      a.download = `graph-${Date.now()}.png`
      a.click()
    }
    img.src = url
  }

  if (!nodes.length) return <Empty description={emptyText} />

  const usedKinds = Array.from(new Set(edges.map((e) => e.kind || 'business')))
  const radius = (node: LayerNode) => (node.type === 'asset' || node.type === 'plan' ? 30 : 22)

  return (
    <div>
      <Space style={{ marginBottom: 8 }} wrap>
        <Button size="small" onClick={() => setScale((s) => Math.min(3, s * 1.2))}>放大</Button>
        <Button size="small" onClick={() => setScale((s) => Math.max(0.4, s / 1.2))}>缩小</Button>
        <Button size="small" onClick={() => { setScale(1); setOffset({ x: 0, y: 0 }) }}>重置</Button>
        <Button size="small" onClick={exportSvg}>导出 SVG</Button>
        <Button size="small" onClick={exportPng}>导出 PNG</Button>
        <span style={{ fontSize: 12, color: '#8c8c8c' }}>滚轮缩放 / 拖拽平移 / 点击节点查看详情</span>
      </Space>
      <svg
        ref={svgRef}
        xmlns="http://www.w3.org/2000/svg"
        viewBox={`0 0 ${layout.width} ${height}`}
        style={{ width: '100%', height, background: '#0b1220', borderRadius: 8, cursor: 'grab', touchAction: 'none' }}
        onWheel={(e) => {
          e.preventDefault()
          setScale((s) => Math.max(0.4, Math.min(3, s * (e.deltaY < 0 ? 1.1 : 0.9))))
        }}
        onPointerDown={(e) => {
          dragRef.current = { x: e.clientX, y: e.clientY, ox: offset.x, oy: offset.y }
          setDragMoved(false)
        }}
        onPointerMove={(e) => {
          const d = dragRef.current
          if (!d) return
          const dx = e.clientX - d.x
          const dy = e.clientY - d.y
          if (Math.abs(dx) + Math.abs(dy) > 3) setDragMoved(true)
          setOffset({ x: d.ox + dx, y: d.oy + dy })
        }}
        onPointerUp={() => { dragRef.current = null }}
        onPointerLeave={() => { dragRef.current = null }}
      >
        <g transform={`translate(${offset.x} ${offset.y}) scale(${scale})`}>
          {layout.ordered.map((group, ci) => (
            <text key={`g-${group}`} x={layout.width / Math.max(1, layout.ordered.length) * ci
              + layout.width / Math.max(1, layout.ordered.length) / 2}
              y={20} textAnchor="middle" fill="#8c8c8c" fontSize={12}>
              {ROLE_LABEL[group] || group}
            </text>
          ))}
          {edges.map((edge) => {
            const a = layout.positions.get(edge.source)
            const b = layout.positions.get(edge.target)
            if (!a || !b) return null
            const style = EDGE_STYLE[edge.kind || 'business'] || EDGE_STYLE.business
            return (
              <line key={edge.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                stroke={style.stroke} strokeWidth={style.width}
                strokeDasharray={style.dash} opacity={0.9} />
            )
          })}
          {nodes.map((node) => {
            const p = layout.positions.get(node.id)
            if (!p) return null
            const color = nodeColor(node)
            const r = radius(node)
            return (
              <g key={node.id} transform={`translate(${p.x} ${p.y})`}
                style={{ cursor: 'pointer' }}
                onClick={() => {
                  if (dragMoved) return
                  onNodeClick?.(node)
                }}>
                <circle r={r + 4} fill="transparent" />
                <circle r={r} fill={color} fillOpacity={node.id === selectedId ? 0.5 : 0.16}
                  stroke={color} strokeWidth={node.id === selectedId ? 3.5 : 2} />
                <text y={3} textAnchor="middle" fill="#e6f4ff" fontSize={9.5}>
                  {node.label.length > 12 ? `${node.label.slice(0, 12)}…` : node.label}
                </text>
                {typeof node.risk_count === 'number' && node.risk_count > 0 && (
                  <text x={r} y={-r + 4} textAnchor="middle" fill="#ffccc7" fontSize={10}>
                    {`风险${node.risk_count}`}
                  </text>
                )}
              </g>
            )
          })}
        </g>
      </svg>
      <Space style={{ marginTop: 8, fontSize: 12 }} wrap>
        {usedKinds.map((kind) => {
          const style = EDGE_STYLE[kind] || EDGE_STYLE.business
          return (
            <span key={kind} style={{ color: style.stroke, fontSize: 12 }}>
              <span style={{
                display: 'inline-block', width: 22, height: 0, marginRight: 6,
                borderTop: `${style.width + 1}px ${style.dash ? 'dashed' : 'solid'} ${style.stroke}`,
              }} />
              {style.label}
            </span>
          )
        })}
        <Tooltip title="图中仅展示授权资产与真实风险记录，不推断未知攻击路径">
          <span style={{ color: '#8c8c8c' }}>数据来源：授权资产 / 画像 / 风险记录</span>
        </Tooltip>
      </Space>
    </div>
  )
}
