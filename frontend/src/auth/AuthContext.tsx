import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { request, tokenStore } from '../api/client'
import type { TokenSession, UserInfo } from '../api/types'

interface AuthContextValue {
  user: UserInfo | null
  loading: boolean
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserInfo | null>(null)
  const [loading, setLoading] = useState(true)

  const restore = useCallback(async () => {
    if (!tokenStore.access) {
      setLoading(false)
      return
    }
    try {
      const me = await request<UserInfo>({ url: '/auth/me', method: 'GET' })
      setUser(me)
    } catch {
      tokenStore.clear()
      setUser(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void restore()
  }, [restore])

  const login = async (username: string, password: string) => {
    const session = await request<TokenSession>({
      url: '/auth/login',
      method: 'POST',
      data: { username, password },
    })
    tokenStore.set(session.access_token, session.refresh_token)
    setUser(session.user)
  }

  const logout = async () => {
    try {
      await request({ url: '/auth/logout', method: 'POST' })
    } catch {
      // 登出接口失败仍清理本地会话
    }
    tokenStore.clear()
    setUser(null)
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth 必须在 AuthProvider 内使用')
  return ctx
}
