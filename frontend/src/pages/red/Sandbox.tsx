import { Alert, Button, Card, Form, Input, message, Modal, Select, Table, Tag, Typography, Upload } from 'antd'
import type { UploadFile } from 'antd'
import { useState } from 'react'
import { apiGet, apiPost } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Node { node_id: string; name: string; endpoint: string; status: string; capacity: number }
interface Run { run_id: string; sample_name: string; sample_sha256: string; status: string; result: unknown }

const MAX_SAMPLE_BYTES = 64 * 1024 * 1024

async function readAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onerror = () => reject(new Error('读取样本失败'))
    reader.onload = () => {
      const result = String(reader.result ?? '')
      resolve(result.includes(',') ? result.split(',', 2)[1] : result)
    }
    reader.readAsDataURL(file)
  })
}

async function sha256Base64(base64: string): Promise<string> {
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('')
}

export default function Sandbox() {
  const status = useFetch<Record<string, unknown>>(() => apiGet('/sandbox/status'))
  const nodes = useFetch<Node[]>(() => apiGet('/sandbox/nodes'))
  const runs = useFetch<Run[]>(() => apiGet('/sandbox/runs'))
  const [open, setOpen] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [fileList, setFileList] = useState<UploadFile[]>([])
  const [sampleBase64, setSampleBase64] = useState('')
  const [sampleSha256, setSampleSha256] = useState('')
  const [form] = Form.useForm()

  const resetSample = () => {
    setFileList([])
    setSampleBase64('')
    setSampleSha256('')
  }

  const pickSample = async (file: File) => {
    if (file.size > MAX_SAMPLE_BYTES) {
      message.error(`样本超过上限 ${MAX_SAMPLE_BYTES / 1024 / 1024}MB`)
      return Upload.LIST_IGNORE
    }
    try {
      const base64 = await readAsBase64(file)
      const digest = await sha256Base64(base64)
      setSampleBase64(base64)
      setSampleSha256(digest)
      form.setFieldValue('sample_name', file.name)
      message.success(`已读取 ${file.name}（${(file.size / 1024).toFixed(1)}KB）`)
    } catch (e) {
      message.error(String(e))
      resetSample()
    }
    return false
  }

  const submit = async () => {
    try {
      const values = await form.validateFields()
      if (!sampleBase64) {
        message.error('请先选择样本文件，前端会转换为 sample_base64 提交')
        return
      }
      setSubmitting(true)
      await apiPost('/sandbox/runs', {
        sample_name: values.sample_name,
        sample_sha256: sampleSha256,
        sample_base64: sampleBase64,
        node_id: values.node_id ?? '',
      })
      message.success('样本任务已提交')
      setOpen(false)
      resetSample()
      form.resetFields()
      runs.reload()
    } catch (e) {
      message.error(String(e))
    } finally {
      setSubmitting(false)
    }
  }

  const refreshRun = async (runId: string) => {
    try {
      const result = await apiPost<Record<string, unknown>>(`/sandbox/runs/${runId}/refresh`, {})
      message.success(result?.synced ? '已从外部编排器同步状态' : String(result?.detail ?? '未同步'))
      runs.reload()
    } catch (e) {
      message.error(String(e))
    }
  }

  return (
    <div>
      <Card title="移动样本隔离沙箱编排状态">
        {status.error ? <Alert type="warning" showIcon message="沙箱编排服务不可用" description={`${status.error}（配置 SANDBOX_ORCHESTRATOR_URL 后可用）`} /> :
          <pre style={{ fontSize: 12 }}>{JSON.stringify(status.data, null, 2)}</pre>}
        <Typography.Paragraph type="secondary">
          平台不内置完整 Android 动态执行；推荐接入 MobSF、企业移动沙箱或隔离模拟器/真机农场作为外部编排器。
          平台只负责样本隔离上传、授权、任务编排和证据回流。
        </Typography.Paragraph>
        <Alert type="info" showIcon
          message="policy-3.0 边界"
          description="不生成、修改或签名 APK，不执行规避检测、持久化或横向移动；apk_generate 仍为 PROHIBITED。动态分析只在授权隔离环境运行。" />
      </Card>
      <Card title="沙箱节点" style={{ marginTop: 16 }}>
        <Table<Node> rowKey="node_id" loading={nodes.loading} dataSource={nodes.data ?? []}
          columns={[
            { title: '名称', dataIndex: 'name' }, { title: 'Endpoint', dataIndex: 'endpoint' },
            { title: '状态', dataIndex: 'status', render: (v: string) => <Tag>{v}</Tag> },
            { title: '容量', dataIndex: 'capacity' },
          ]} />
      </Card>
      <Card title="样本执行" style={{ marginTop: 16 }} extra={<Button type="primary" onClick={() => setOpen(true)}>提交样本任务</Button>}>
        <Table<Run> rowKey="run_id" loading={runs.loading} dataSource={runs.data ?? []}
          columns={[
            { title: '样本', dataIndex: 'sample_name' }, { title: 'SHA256', dataIndex: 'sample_sha256', ellipsis: true },
            { title: '状态', dataIndex: 'status', render: (v: string) => <Tag>{v}</Tag> },
            { title: '结果', dataIndex: 'result', ellipsis: true, render: (v: unknown) => <Typography.Text style={{ fontSize: 12 }}>{JSON.stringify(v)}</Typography.Text> },
            { title: '操作', render: (_: unknown, r: Run) => <Button size="small" onClick={() => refreshRun(r.run_id)}>同步状态</Button> },
          ]} />
      </Card>
      <Modal title="提交样本任务" open={open} onOk={submit} confirmLoading={submitting}
        onCancel={() => { setOpen(false); resetSample() }} width={560}>
        <Form form={form} layout="vertical">
          <Form.Item label="样本文件" required>
            <Upload.Dragger
              maxCount={1}
              fileList={fileList}
              accept=".apk,.dex,.jar,.zip,.bin"
              beforeUpload={(file) => pickSample(file as File)}
              onChange={({ fileList: list }) => setFileList(list.slice(-1))}
              onRemove={() => { resetSample(); return true }}
            >
              <p className="ant-upload-text">点击或拖拽样本到此处</p>
              <p className="ant-upload-hint">仅接受 ≤64MB 的 APK/DEX/JAR/ZIP/BIN；文件只在本机转 Base64，提交到已配置的隔离沙箱编排服务。</p>
            </Upload.Dragger>
          </Form.Item>
          <Form.Item name="sample_name" label="样本名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="node_id" label="指定节点（可选）">
            <Select allowClear placeholder="留空由平台选择可用节点"
              options={(nodes.data ?? []).map((n) => ({ value: n.node_id, label: `${n.name} · ${n.status}` }))} />
          </Form.Item>
          <Typography.Text type="secondary">SHA256：{sampleSha256 || '选择文件后自动计算'}</Typography.Text>
        </Form>
      </Modal>
    </div>
  )
}
