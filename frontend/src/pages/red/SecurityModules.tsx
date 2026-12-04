import { Alert, Button, Card, Descriptions, Form, Input, InputNumber, message, Select, Space, Table, Tabs, Tag, Typography } from 'antd'
import { useEffect, useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'

interface Asset { id: string; name: string; hostname: string; ip_address: string; environment: string }
interface Execution { execution_id: string; tool_key: string; target: string; status: string; duration_ms: number; summary: string; created_at: string }

type ModuleState = 'PASS' | 'PARTIAL' | 'BLOCKED'

interface ModuleDef {
  key: string
  name: string
  state: ModuleState
  taskType: string
  toolKey: string
  purpose: string
  boundary: string
  evidence: string
  defaultParams: Record<string, unknown>
}

const MODULES: ModuleDef[] = [
  {
    key: 'sample', name: '样本实验室', state: 'PARTIAL', taskType: 'sample_static_analysis',
    toolKey: 'sample_static_analysis',
    purpose: '哈希、文件类型、PE 头、字符串、测试标记的只读静态分析，生成检测报告。',
    boundary: '不执行样本、不联网、不生成恶意载荷；路径限定在 storage/samples。完整动态执行不自建，推荐外部隔离移动沙箱（MobSF/企业移动沙箱）编排。',
    evidence: 'E2E 实测 PE 样本：machine=0x14c、sections=2、sha256 已归档；executed=false。',
    defaultParams: { sample_path: 'lab_static_probe.bin' },
  },
  {
    key: 'c2', name: 'C2 行为模拟中心', state: 'PASS', taskType: 'c2_simulation',
    toolKey: 'c2_simulation',
    purpose: '本机回环模拟客户端注册、心跳、任务队列、结果上报与通信时间线。',
    boundary: '仅监听 127.0.0.1；无远程 Shell、无任意命令、无外部外联、无持久化；任务仅三类无害动作。',
    evidence: '实测 3 次心跳、3 个无害任务、8 次请求、2016 字节，external_egress=false。',
    defaultParams: { heartbeat_count: 3, sim_actions: ['report_status', 'write_test_log', 'read_virtual_data'] },
  },
  {
    key: 'edr', name: 'EDR / 遥测评估', state: 'PARTIAL', taskType: 'edr_validation',
    toolKey: 'edr_telemetry',
    purpose: '只读评估 Windows Security/Sysmon/Defender/PowerShell 通道与近 24h 关键事件覆盖。',
    boundary: '不修改审计策略、不装驱动、不读取进程内存；推荐接入 Wazuh（监控）与 Velociraptor（取证调查），不绕过或卸载安全产品。',
    evidence: '实测 Security 通道无权限、Sysmon 未安装、Defender 2 条、PowerShell 14 条，覆盖 2/6 类并列出缺口。',
    defaultParams: {},
  },
  {
    key: 'persistence', name: '持久化行为检测', state: 'PASS', taskType: 'persistence_audit',
    toolKey: 'persistence_audit',
    purpose: '只读枚举 Run/RunOnce、启动目录、自启服务、计划任务与可疑命令特征。',
    boundary: '只读；不创建、不修改、不植入后门；自动回滚测试未开放。',
    evidence: '实测 registry_run 7、startup_folder 2、auto_service 44、scheduled_task 59，read_only=true。',
    defaultParams: {},
  },
  {
    key: 'credential', name: '凭据安全中心', state: 'PARTIAL', taskType: 'credential_hygiene',
    toolKey: 'credential_hygiene',
    purpose: '合成凭据、密码策略、存储目录明文密钥模式扫描（值脱敏）。',
    boundary: '只用合成/诱饵凭据，不读取真实密码、Cookie、令牌；诱饵账号生命周期未实现。',
    evidence: '实测 synthetic=true、real_credentials_accessed=false、secret_hits=0；策略取值受本机权限影响。',
    defaultParams: { generate: true, scan_storage: true },
  },
  {
    key: 'auth', name: 'Web 身份认证安全', state: 'PARTIAL', taskType: 'web_auth_check',
    toolKey: 'http_security_audit',
    purpose: 'Cookie 属性、CORS、CSRF token、未认证访问边界检查。',
    boundary: '不伪造真实用户 Cookie、不劫持会话；JWT 算法与过期测试尚未接入目标服务。',
    evidence: '实测 demo 目标 4 条发现：CSP/XFO/Referrer/Server；未认证边界检查已执行。',
    defaultParams: { path: '/', probe_profile: 'auth', protected_paths: ['/admin', '/api/me'] },
  },
  {
    key: 'network', name: '网络安全分析', state: 'PASS', taskType: 'network_posture',
    toolKey: 'network_posture',
    purpose: '本机连接状态、监听端口、远端主机与 DNS 解析基线。',
    boundary: '只读 netstat 元数据，不抓取未授权流量；PCAP 解析与网络行为分析推荐 Wireshark、Zeek、Suricata。',
    evidence: '实测 LISTENING 35、ESTABLISHED 54、UDP 22、监听端口 25。',
    defaultParams: {},
  },
  {
    key: 'segment', name: '横向移动模拟', state: 'PARTIAL', taskType: 'network_segment_check',
    toolKey: 'network_segment_check',
    purpose: '对同组授权资产做 TCP 可达矩阵，验证分段与访问控制。',
    boundary: '仅 TCP 可达性验证；不做凭据访问、远程服务利用或入侵执行链。',
    evidence: '实测未授权资产返回 AUTH_SCOPE_DENIED 且不发起连接；攻击路径图仍由规划任务生成。',
    defaultParams: { max_ports: 2, non_destructive: true },
  },
  {
    key: 'vuln', name: '漏洞验证中心', state: 'PARTIAL', taskType: 'vuln_assessment',
    toolKey: 'nuclei',
    purpose: '模板化、非破坏的漏洞与暴露面匹配，输出命中与证据。',
    boundary: '不生成武器化 EXP、Shellcode 或自动入侵载荷；CVE 库/版本/补丁对比未接入。',
    evidence: 'Nuclei v3.11.1 对授权 demo 目标实测 9 条命中。',
    defaultParams: { templates: 'resources/nuclei/headers.yaml', severity: 'info,low,medium', rate_limit: 5 },
  },
  {
    key: 'forensics', name: '审计与数字取证', state: 'PARTIAL', taskType: 'log_integrity_check',
    toolKey: 'log_integrity_check',
    purpose: '审计日志顺序 SHA-256 链与锚点比对，检测篡改与断链。',
    boundary: '只校验平台审计日志；文件/进程/网络证据采集推荐 Velociraptor/Wazuh；痕迹清理不提供。',
    evidence: '实测 67 条记录、verdict=extended、链哈希已留存。',
    defaultParams: {},
  },
]

function stateColor(state: ModuleState) {
  return state === 'PASS' ? 'green' : state === 'PARTIAL' ? 'orange' : 'red'
}

function ModulePanel({ module, assets }: { module: ModuleDef; assets: Asset[] }) {
  const [form] = Form.useForm()
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<Record<string, unknown> | null>(null)
  const [executions, setExecutions] = useState<Execution[]>([])

  const load = () => apiGet<Execution[]>('/tools/executions')
    .then((rows) => setExecutions(rows.filter((r) => r.tool_key === module.toolKey).slice(0, 5)))
    .catch(() => undefined)

  useEffect(() => { load() }, [module.toolKey])
  useEffect(() => {
    const preferred = assets.find((a) => a.environment === 'lab') ?? assets[0]
    if (!form.getFieldValue('asset_id') && preferred) form.setFieldValue('asset_id', preferred.id)
  }, [assets])

  const run = async () => {
    const v = await form.validateFields()
    let params: Record<string, unknown>
    try { params = v.params ? JSON.parse(v.params) : {} } catch { message.error('参数不是合法 JSON'); return }
    setRunning(true)
    setResult(null)
    try {
      const asset = assets.find((a) => a.id === v.asset_id)
      const res = await apiPost<Record<string, unknown>>(`/tools/${module.toolKey}/run`, {
        target: { asset_id: v.asset_id, host: asset?.ip_address || asset?.hostname, port: v.port, protocol: v.port === 443 ? 'https' : 'http' },
        task_type: module.taskType,
        params,
      })
      setResult(res)
      message.success(`执行状态：${String(res.status)}`)
      load()
    } catch (e) { message.error(String(e)) }
    finally { setRunning(false) }
  }

  return (
    <Space direction="vertical" style={{ width: '100%' }} size={16}>
      <Alert type={module.state === 'PASS' ? 'success' : module.state === 'PARTIAL' ? 'warning' : 'error'} showIcon
        message={<Space><span>{module.name}</span><Tag color={stateColor(module.state)}>{module.state}</Tag></Space>}
        description={<div><div>{module.purpose}</div><div style={{ marginTop: 4 }}><b>边界：</b>{module.boundary}</div><div style={{ marginTop: 4 }}><b>证据：</b>{module.evidence}</div></div>} />
      <Card size="small" title="执行一次授权验证">
        <Form form={form} layout="vertical" initialValues={{
          asset_id: assets.find((a) => a.environment === 'lab')?.id ?? assets[0]?.id,
          port: 18080,
          params: JSON.stringify(module.defaultParams, null, 2),
        }}>
          <Form.Item name="asset_id" label="授权资产" rules={[{ required: true }]}>
            <Select options={assets.map((a) => ({ value: a.id, label: `${a.name}（${a.ip_address || a.hostname}，${a.environment}）` }))} />
          </Form.Item>
          <Form.Item name="port" label="目标端口" rules={[{ required: true }]}>
            <InputNumber min={1} max={65535} style={{ width: 200 }} />
          </Form.Item>
          <Form.Item name="params" label="工具参数（JSON）">
            <Input.TextArea rows={6} />
          </Form.Item>
          <Button type="primary" loading={running} onClick={run}>执行并归档证据</Button>
        </Form>
      </Card>
      <Card size="small" title="本次结构化结果">
        <pre style={{ maxHeight: 320, overflow: 'auto', fontSize: 12 }}>{result ? JSON.stringify(result, null, 2) : '尚未执行'}</pre>
      </Card>
      <Table<Execution> rowKey="execution_id" size="small" dataSource={executions} pagination={false}
        columns={[
          { title: '状态', dataIndex: 'status', width: 90, render: (s: string) => <Tag color={s === 'success' ? 'green' : 'red'}>{s}</Tag> },
          { title: '目标', dataIndex: 'target' },
          { title: '耗时(ms)', dataIndex: 'duration_ms', width: 90 },
          { title: '摘要', dataIndex: 'summary', ellipsis: true },
        ]} />
    </Space>
  )
}

export default function SecurityModules() {
  const [assets, setAssets] = useState<Asset[]>([])
  useEffect(() => { apiGet<{ items: Asset[] }>('/assets').then((d) => setAssets(d.items)).catch(() => undefined) }, [])

  return (
    <Card title="安全测试与威胁模拟模块"
      extra={<Typography.Text type="secondary">10 个一级模块；真实执行前仍强制授权、策略、审批、限速与证据归档</Typography.Text>}>
      <Descriptions size="small" column={3} style={{ marginBottom: 16 }}>
        <Descriptions.Item label="策略版本">policy-3.0</Descriptions.Item>
        <Descriptions.Item label="统一执行入口">/api/v1/tools/{'{tool_key}'}/run</Descriptions.Item>
        <Descriptions.Item label="禁止能力">武器化 / 隐蔽 C2 / 免杀 / 真实凭据窃取 / 后门 / 隧道外传</Descriptions.Item>
        <Descriptions.Item label="推荐技术体系">Wazuh、Velociraptor、Wireshark、Zeek、Suricata、CALDERA、Atomic Red Team、Sigma、ATT&CK</Descriptions.Item>
      </Descriptions>
      <Tabs tabPosition="left" items={MODULES.map((m) => ({
        key: m.key,
        label: <Space>{m.name}<Tag color={stateColor(m.state)}>{m.state}</Tag></Space>,
        children: <ModulePanel module={m} assets={assets} />,
      }))} />
    </Card>
  )
}
