import { Button, Card, Descriptions, Form, Input, message, Modal, Select, Space, Tag, Typography } from 'antd'
import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { apiGet, apiPatch, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Risk {
  id: string; title: string; severity: string; category: string; asset_id?: string
  description: string; evidence_ids: string[]; status: string; source: string
}

export default function RiskDetail() {
  const { riskId } = useParams()
  const { data, loading, error, reload } = useFetch<Risk>(() => apiGet(`/blue/risks/${riskId}`), [riskId])
  const [remediationOpen, setRemediationOpen] = useState(false)
  const [retestOpen, setRetestOpen] = useState(false)
  const [form] = Form.useForm()
  const [retestForm] = Form.useForm()
  const [lastRemediation, setLastRemediation] = useState('')

  const createRemediation = async () => {
    const values = await form.validateFields()
    try {
      const res = await apiPost<{ id: string }>('/blue/remediations', { risk_id: riskId, ...values })
      message.success('修复任务已创建'); setLastRemediation(res.id); setRemediationOpen(false); reload()
    } catch (e) { message.error(String(e)) }
  }

  const createRetest = async () => {
    const values = await retestForm.validateFields()
    try {
      await apiPost('/blue/retests', { risk_id: riskId, remediation_id: lastRemediation || undefined, ...values })
      message.success('复测申请已创建'); setRetestOpen(false); reload()
    } catch (e) { message.error(String(e)) }
  }

  const changeStatus = async (status: string) => {
    try { await apiPatch(`/blue/risks/${riskId}/status`, { status }); message.success('状态已更新'); reload() }
    catch (e) { message.error(String(e)) }
  }

  return (
    <Card title={data?.title ?? '风险详情'} loading={loading}
      extra={<Space>
        <Button onClick={() => setRemediationOpen(true)}>创建修复任务</Button>
        <Button onClick={() => setRetestOpen(true)}>发起复测</Button>
        <Select placeholder="更新状态" style={{ width: 140 }} onChange={changeStatus}
          options={['acknowledged', 'in_remediation', 'resolved', 'closed', 'reopened'].map((v) => ({ value: v, label: v }))} />
      </Space>}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Descriptions bordered size="small" column={1}>
        <Descriptions.Item label="风险 ID">{data?.id}</Descriptions.Item>
        <Descriptions.Item label="等级"><Tag color="red">{data?.severity}</Tag></Descriptions.Item>
        <Descriptions.Item label="类别">{data?.category}</Descriptions.Item>
        <Descriptions.Item label="状态">{data?.status}</Descriptions.Item>
        <Descriptions.Item label="资产">{data?.asset_id ?? '-'}</Descriptions.Item>
        <Descriptions.Item label="来源">{data?.source}</Descriptions.Item>
        <Descriptions.Item label="证据">{data?.evidence_ids?.join(', ') || '-'}</Descriptions.Item>
        <Descriptions.Item label="描述">{data?.description}</Descriptions.Item>
      </Descriptions>
      <Modal title="创建修复任务" open={remediationOpen} onOk={createRemediation} onCancel={() => setRemediationOpen(false)}>
        <Form form={form} layout="vertical" initialValues={{ title: '风险修复' }}>
          <Form.Item name="title" label="标题" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label="说明"><Input.TextArea rows={3} /></Form.Item>
        </Form>
      </Modal>
      <Modal title="发起复测" open={retestOpen} onOk={createRetest} onCancel={() => setRetestOpen(false)}>
        <Form form={retestForm} layout="vertical">
          <Form.Item name="result_summary" label="复测说明"><Input.TextArea rows={3} /></Form.Item>
          <Typography.Text type="secondary">修复任务 ID：{lastRemediation || '未关联（可先在修复管理中完成修复）'}</Typography.Text>
        </Form>
      </Modal>
    </Card>
  )
}
