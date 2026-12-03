import axios, { AxiosError } from 'axios'
import type { Envelope } from './types'

const TOKEN_KEY = 'cr_access_token'
const REFRESH_KEY = 'cr_refresh_token'

export const tokenStore = {
  get access() {
    return localStorage.getItem(TOKEN_KEY)
  },
  get refresh() {
    return localStorage.getItem(REFRESH_KEY)
  },
  set(access: string, refresh: string) {
    localStorage.setItem(TOKEN_KEY, access)
    localStorage.setItem(REFRESH_KEY, refresh)
  },
  clear() {
    localStorage.removeItem(TOKEN_KEY)
    localStorage.removeItem(REFRESH_KEY)
  },
}

const baseURL = import.meta.env.VITE_API_BASE_URL || '/api/v1'

export const api = axios.create({
  baseURL,
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use((config) => {
  const token = tokenStore.access
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

/** 业务错误：保留后端错误码与消息，不向前端暴露堆栈。 */
export class ApiError extends Error {
  code: string
  status: number
  constructor(code: string, message: string, status: number) {
    super(message)
    this.code = code
    this.status = status
  }
}

api.interceptors.response.use(
  (resp) => resp,
  (error: AxiosError<Envelope<unknown>>) => {
    const status = error.response?.status ?? 0
    const body = error.response?.data
    const code = body?.code ?? 'NETWORK_ERROR'
    const message = body?.message ?? error.message ?? '网络请求失败'
    if (status === 401) {
      tokenStore.clear()
      if (!location.pathname.startsWith('/login')) {
        location.href = '/login'
      }
    }
    return Promise.reject(new ApiError(code, message, status))
  },
)

/** 解包统一响应信封：成功返回 data，失败抛 ApiError。 */
export async function request<T>(
  config: Parameters<typeof api.request>[0],
): Promise<T> {
  const resp = await api.request<Envelope<T>>(config)
  const envelope = resp.data
  if (!envelope.success) {
    throw new ApiError(envelope.code, envelope.message, resp.status)
  }
  return envelope.data
}
