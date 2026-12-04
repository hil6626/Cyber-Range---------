import { Alert, Button, Card, Col, Form, Input, Row, Select, Space, Table, Tag, Typography, message } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Capability {
  task_type: string
  label: string
  scopes: string[]
  tool_keys: string[]
  requires?: string[]
}

interface Matrix {
  policy_version: string
  states: Record<string, string>
  allowed: Capability[]
  controlled: Capability[]
  prohibited: string[]
}

interface Decision {
  allowed: boolean
  decision: string
  execution_class: string
  reasons: string[]
  required_controls?: string[]
  missing_controls?: string[]
  policy_version: string
}

interface StackItem {
  id: string
  module: string
  module_label: string
  technology: string
  purpose: string
  integration_status: string
  integration_label: string
  connector_key: string
  policy_task_type: string
  execution_class: string
  recommended_controls?: string[]
  recommended_use: string
  boundary: string
}

interface SecurityStack {
  version: string
  source: string
  principles: string[]
  items: StackItem[]
  android_dynamic: {
    module: string
    recommendation: string
    example_products: string[]
    integration_label: string
    policy_task_type: string
    execution_class: string
    recommended_use: string
    boundary: string
  }
  prohibited_boundary: { category: string; platform_policy: string; recommended_defense: string }[]
}

const STACK_STATUS_COLOR: Record<string, string> = {
  connector_template: 'blue',
  external_process: 'cyan',
  external_orchestrator: 'purple',
  rule_standard: 'gold',
  knowledge_source: 'green',
}

const CLASS_COLOR: Record<string, string> = { ALLOWED: 'green', CONTROLLED: 'orange', PROHIBITED: 'red' }

export default function CapabilityCenter() {
  const matrix = useFetch<Matrix>(() => apiGet('/policy/capabilities'))
  const stack = useFetch<SecurityStack>(() => apiGet('/policy/security-stack'))
  const [form] = Form.useForm()
  const [decision, setDecision] = useState<Decision | null>(null)
  const [busy, setBusy] = useState(false)

  const evaluate = async () => {
    setBusy(true)
    try {
      const values = await form.validateFields()
      const res = await apiPost<Decision>('/policy/evaluate', {
        task_type: values.task_type,
        objective: values.objective ?? '',
        constraints: {
          rate_limit: Number(values.rate_limit ?? 0),
          lab_isolation: Boolean(values.lab_isolation),
          non_destructive: true,
        },
        stage: 'execute',
        approved: Boolean(values.approved),
        asset_count: Number(values.asset_count ?? 0),
      })
      setDecision(res)
    } catch (e) { message.error(String(e)) } finally { setBusy(false) }
  }

  const capabilityColumns = [
    { title: '任务类型', dataIndex: 'task_type', width: 200 },
    { title: '说明', dataIndex: 'label' },
    { title: '授权范围', dataIndex: 'scopes', render: (v: string[]) => (v ?? []).map((s) => <Tag key={s}>{s}</Tag>) },
    { title: '工具', dataIndex: 'tool_keys', render: (v: string[]) => (v ?? []).length ? v.map((s) => <Tag color="blue" key={s}>{s}</Tag>) : '分析类' },
    { title: '执行控制', dataIndex: 'requires', render: (v: string[] = []) => v.length ? v.map((s) => <Tag color="orange" key={s}>{s}</Tag>) : '无' },
  ]

  const stackColumns = [
    { title: '技术模块', dataIndex: 'module', width: 120, render: (v: string, r: StackItem) => <Space direction="vertical" size={0}><b>{v}</b><Typography.Text type="secondary" style={{ fontSize: 12 }}>{r.module_label}</Typography.Text></Space> },
    { title: '推荐技术', dataIndex: 'technology', width: 160, render: (v: string) => <Tag color="blue">{v}</Tag> },
    { title: '主要用途', dataIndex: 'purpose', width: 180 },
    { title: '接入形态', dataIndex: 'integration_label', width: 150, render: (v: string, r: StackItem) => <Tag color={STACK_STATUS_COLOR[r.integration_status] ?? 'default'}>{v}</Tag> },
    { title: '策略映射', dataIndex: 'policy_task_type', width: 190, render: (v: string, r: StackItem) => <Space direction="vertical" size={0}><Tag color={CLASS_COLOR[r.execution_class]}>{r.execution_class}</Tag><Typography.Text code>{v}</Typography.Text></Space> },
    { title: '推荐用法', dataIndex: 'recommended_use' },
    { title: '边界', dataIndex: 'boundary', width: 280 },
  ]


  const options = [
    ...(matrix.data?.allowed ?? []).map((i) => ({ value: i.task_type, label: `ALLOWED · ${i.label}` })),
    ...(matrix.data?.controlled ?? []).map((i) => ({ value: i.task_type, label: `CONTROLLED · ${i.label}` })),
  ]

  return (
    <Card title="授权测试能力中心" loading={matrix.loading}>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message={`策略版本 ${matrix.data?.policy_version ?? '-'}：三态执行模型`}
        description="ALLOWED 只读/本地分析直接执行；CONTROLLED 主动但非破坏，需审批、限速、证据，隔离类需实验室标记；PROHIBITED 武器化、隐蔽入侵、真实凭据窃取永远拒绝。防御、取证与授权验证优先采用下方推荐安全产品技术体系。" />

      <Row gutter={16}>
        <Col xs={24} lg={14}>
          <Card size="small" title="ALLOWED（只读与本地分析）">
            <Table<Capability> rowKey="task_type" size="small" pagination={false}
              dataSource={matrix.data?.allowed ?? []} columns={capabilityColumns} />
          </Card>
          <Card size="small" title="CONTROLLED（审批 + 限速 + 证据）" style={{ marginTop: 16 }}>
            <Table<Capability> rowKey="task_type" size="small" pagination={false}
              dataSource={matrix.data?.controlled ?? []} columns={capabilityColumns} />
          </Card>
          <Card size="small" title="PROHIBITED（永远拒绝）" style={{ marginTop: 16 }}>
            <Space wrap>{(matrix.data?.prohibited ?? []).map((p) => <Tag color="red" key={p}>{p}</Tag>)}</Space>
          </Card>
        </Col>
        <Col xs={24} lg={10}>
          <Card size="small" title="策略试算（不产生执行）">
            <Form form={form} layout="vertical" initialValues={{
              task_type: 'vuln_assessment', rate_limit: 5, approved: false,
              asset_count: 1, objective: '授权范围内的模板化漏洞评估',
            }}>
              <Form.Item name="task_type" label="任务类型" rules={[{ required: true }]}>
                <Select options={options} showSearch optionFilterProp="label" />
              </Form.Item>
              <Form.Item name="objective" label="目标说明"><Input.TextArea rows={2} /></Form.Item>
              <Row gutter={8}>
                <Col span={8}><Form.Item name="rate_limit" label="速率 req/s"><Input type="number" /></Form.Item></Col>
                <Col span={8}><Form.Item name="asset_count" label="授权资产数"><Input type="number" /></Form.Item></Col>
                <Col span={8}><Form.Item name="lab_isolation" label="实验室隔离"><Select options={[{ value: true, label: '是' }, { value: false, label: '否' }]} /></Form.Item></Col>
              </Row>
              <Form.Item name="approved" label="已审批">
                <Select options={[{ value: true, label: '是' }, { value: false, label: '否' }]} />
              </Form.Item>
              <Button type="primary" loading={busy} onClick={evaluate}>试算执行判定</Button>
            </Form>
            {decision && (
              <Card size="small" style={{ marginTop: 12 }}>
                <Space wrap>
                  <Tag color={decision.allowed ? 'green' : 'red'}>{decision.allowed ? '允许' : '拒绝'}</Tag>
                  <Tag color={CLASS_COLOR[decision.execution_class]}>{decision.execution_class}</Tag>
                  <Tag>{decision.decision}</Tag>
                </Space>
                {!!decision.required_controls?.length && (
                  <Typography.Paragraph style={{ marginTop: 8 }} type="secondary">
                    控制项：{decision.required_controls.join(' / ')}
                  </Typography.Paragraph>
                )}
                {!!decision.missing_controls?.length && (
                  <Alert type="warning" showIcon message={`缺少：${decision.missing_controls.join('、')}`} />
                )}
                {(decision.reasons ?? []).map((r, i) => <Typography.Paragraph key={i} type="danger">{r}</Typography.Paragraph>)}
              </Card>
            )}
          </Card>
          <Alert style={{ marginTop: 16 }} type="warning" showIcon
            message="能力边界"
            description="可执行真实的授权安全验证；不提供武器化利用、隐蔽 C2、免杀与沙箱绕过、后门持久化、真实凭据窃取、隧道外传或真实横向入侵链。平台策略不覆盖模型提供商自身的安全限制。" />
        </Col>
      </Row>

      <Card
        size="small"
        title="推荐安全产品技术体系"
        style={{ marginTop: 16 }}
        loading={stack.loading}
        extra={<Tag color="blue">{stack.data?.version ?? 'security-stack'}</Tag>}
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          message="商业 EDR、PCAP、完整 Android 动态分析不再作为平台自建目标"
          description="平台推荐接入成熟安全产品做监控、检测、取证和规则标准化；平台只负责授权、隔离、审批、证据与结果归一化。CALDERA/Atomic Red Team 仅在授权隔离环境、非破坏约束下用于检测验证。"
        />
        <Table<StackItem>
          rowKey="id"
          size="small"
          pagination={false}
          scroll={{ x: 1250 }}
          dataSource={stack.data?.items ?? []}
          columns={stackColumns}
        />
        {stack.data?.android_dynamic && (
          <Alert
            style={{ marginTop: 12 }}
            type="warning"
            showIcon
            message={`${stack.data.android_dynamic.module}：${stack.data.android_dynamic.recommendation}`}
            description={
              <div>
                <div>推荐形态：{stack.data.android_dynamic.example_products.join(' / ')}</div>
                <div>用法：{stack.data.android_dynamic.recommended_use}</div>
                <div>边界：{stack.data.android_dynamic.boundary}</div>
              </div>
            }
          />
        )}
        {!!stack.data?.prohibited_boundary?.length && (
          <Card size="small" title="PROHIBITED → 推荐防御/验证路径" style={{ marginTop: 12 }}>
            <Table
              rowKey="category"
              size="small"
              pagination={false}
              dataSource={stack.data.prohibited_boundary}
              columns={[
                { title: '禁止项', dataIndex: 'category', width: 300 },
                { title: '平台策略', dataIndex: 'platform_policy', width: 120, render: (v: string) => <Tag color="red">{v}</Tag> },
                { title: '推荐替代路径（仅防御/取证/授权验证）', dataIndex: 'recommended_defense' },
              ]}
            />
          </Card>
        )}
        <Space direction="vertical" style={{ marginTop: 12, width: '100%' }}>
          {(stack.data?.principles ?? []).map((p) => <Typography.Text key={p} type="secondary">· {p}</Typography.Text>)}
        </Space>
      </Card>
    </Card>
  )
}
