import { Card, Descriptions, Progress, Typography } from 'antd'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Storage { evidence_bytes?: number; reports_bytes?: number; backups_bytes?: number; vectors_bytes?: number; disk_total?: number; disk_used?: number; disk_free?: number; disk_used_ratio?: number; s3_configured?: boolean }

export default function StoragePage() {
  const { data, loading } = useFetch<Storage>(() => apiGet('/system/storage'))
  return (
    <Card title="存储状态" loading={loading}>
      <Descriptions bordered column={2}>
        <Descriptions.Item label="证据占用">{data?.evidence_bytes ?? 0} B</Descriptions.Item>
        <Descriptions.Item label="报告占用">{data?.reports_bytes ?? 0} B</Descriptions.Item>
        <Descriptions.Item label="备份占用">{data?.backups_bytes ?? 0} B</Descriptions.Item>
        <Descriptions.Item label="向量占用">{data?.vectors_bytes ?? 0} B</Descriptions.Item>
        <Descriptions.Item label="磁盘可用">{data?.disk_free ?? 0} B</Descriptions.Item>
        <Descriptions.Item label="对象存储">{data?.s3_configured ? '已配置' : '未配置（本地存储）'}</Descriptions.Item>
      </Descriptions>
      <Progress style={{ marginTop: 16 }} percent={Math.round((data?.disk_used_ratio ?? 0) * 100)} status="active" />
      <Typography.Text type="secondary">审计日志、证据与备份均落在本机磁盘（或 S3 兼容存储），不向国内回传。</Typography.Text>
    </Card>
  )
}
