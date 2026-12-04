import { Card, Descriptions, Tag, Typography } from 'antd'
import { useParams } from 'react-router-dom'
import { apiGet } from '../../api/modules'
import { useFetch } from '../../hooks/useFetch'

interface Profile {
  profile_id: string; asset_id: string; snapshot: Record<string, unknown>
  risk_summary: string; verification_status: string; source: string; version: number
  created_at: string; updated_at: string
}

export default function ProfileDetail() {
  const { profileId } = useParams()
  const { data, loading, error } = useFetch<Profile>(() => apiGet(`/red/assets/profiles/${profileId}`), [profileId])
  const snapshot = (data?.snapshot ?? {}) as Record<string, unknown>
  const section = (key: string) => <pre style={{ background: '#fafafa', padding: 12, fontSize: 12, maxHeight: 320, overflow: 'auto' }}>{JSON.stringify(snapshot[key] ?? [], null, 2)}</pre>
  return (
    <Card title={`资产画像 ${data?.profile_id ?? ''}`} loading={loading}>
      {error && <Typography.Text type="danger">{error}</Typography.Text>}
      <Descriptions bordered size="small" column={3}>
        <Descriptions.Item label="资产 ID">{data?.asset_id}</Descriptions.Item>
        <Descriptions.Item label="核验"><Tag>{data?.verification_status}</Tag></Descriptions.Item>
        <Descriptions.Item label="来源">{data?.source}</Descriptions.Item>
        <Descriptions.Item label="版本">{data?.version}</Descriptions.Item>
        <Descriptions.Item label="更新时间" span={2}>{data?.updated_at}</Descriptions.Item>
        <Descriptions.Item label="结论摘要" span={3}>{data?.risk_summary}</Descriptions.Item>
      </Descriptions>
      <Typography.Title level={5} style={{ marginTop: 16 }}>基础信息</Typography.Title>{section('basic_info')}
      <Typography.Title level={5}>发现清单</Typography.Title>{section('discovery_list')}
      <Typography.Title level={5}>依赖清单</Typography.Title>{section('dependency_list')}
      <Typography.Title level={5}>风险与依据</Typography.Title>{section('risk_list')}
      <Typography.Title level={5}>尝试历史</Typography.Title>{section('attempt_history')}
      <Typography.Title level={5}>复盘总结</Typography.Title>{section('review_summary')}
    </Card>
  )
}
