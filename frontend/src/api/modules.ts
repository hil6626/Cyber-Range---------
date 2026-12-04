import { request } from './client'

/** 业务接口封装：统一信封解包、Bearer 注入、401 跳登录由客户端拦截器处理。 */
export const apiGet = <T>(url: string) => request<T>({ url, method: 'GET' })
export const apiPost = <T>(url: string, data?: unknown) =>
  request<T>({ url, method: 'POST', data })
export const apiPatch = <T>(url: string, data?: unknown) =>
  request<T>({ url, method: 'PATCH', data })
export const apiPut = <T>(url: string, data?: unknown) =>
  request<T>({ url, method: 'PUT', data })
export const apiDelete = <T>(url: string) =>
  request<T>({ url, method: 'DELETE' })
