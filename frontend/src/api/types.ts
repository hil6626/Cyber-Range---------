/** 通用 API 类型定义（对齐后端统一响应信封）。 */

export interface UserInfo {
  id: string
  username: string
  display_name: string
  organization_id: string | null
  roles: string[]
  permissions: string[]
}

export interface TokenSession {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  user: UserInfo
}

export interface Envelope<T> {
  success: boolean
  code: string
  message: string
  request_id?: string | null
  data: T
  details?: unknown
}

export interface Pagination<T> {
  items: T[]
  pagination: {
    page: number
    page_size: number
    total: number
  }
}
