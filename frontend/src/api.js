const base = '/api'

export function token() { return localStorage.getItem('token') || '' }
export function logout() {
  const current = token()
  fetch(base + '/auth/logout', {
    method: 'POST',
    headers: current ? {Authorization: `Bearer ${current}`} : {},
    credentials: 'same-origin',
    keepalive: true,
  }).catch(() => {})
  localStorage.removeItem('token')
  location.reload()
}

export async function api(path, options = {}) {
  const headers = {...(options.headers || {})}
  if (token()) headers.Authorization = `Bearer ${token()}`
  if (options.body && !(options.body instanceof FormData)) headers['Content-Type'] = 'application/json'
  const method = (options.method || 'GET').toUpperCase()
  const attempts = (method === 'GET' || options.retry) ? 3 : 1
  const timeoutMs = options.timeoutMs ?? (method === 'GET' ? 20000 : 60000)
  let lastError
  for (let attempt = 0; attempt < attempts; attempt++) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const response = await fetch(base + path, {credentials: 'same-origin', ...options, headers, signal: options.signal || controller.signal})
      // A 401 returned by the login endpoint is an ordinary validation error.
      // Only clear the current session when an authenticated request expires.
      if (response.status === 401 && path !== '/auth/login') {
        localStorage.removeItem('token')
        window.dispatchEvent(new Event('yunzhou-auth-expired'))
        throw new Error('登录已过期，请重新登录')
      }
      if ([502,503,504].includes(response.status) && attempt + 1 < attempts) {
        await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)))
        continue
      }
      if (!response.ok) {
        let detail = `请求失败 (${response.status})`
        let payload = null
        try {
          payload = await response.json()
          const raw = payload.detail
          if (Array.isArray(raw)) {
            const labels = {slug: '项目标识', name: '项目名称', git_url: 'Git 仓库地址', git_branch: '分支名称'}
            detail = raw.map(item => {
              const field = item.loc?.[item.loc.length - 1]
              if (field === 'slug' && item.type === 'string_pattern_mismatch') {
                return '项目标识格式不正确：请使用 2–63 位小写字母、数字或短横线，并以字母或数字开头'
              }
              const label = labels[field] || field
              const limit = item.ctx?.max_length || item.ctx?.min_length
              const message = item.type === 'string_too_long'
                ? `长度不能超过 ${limit} 个字符`
                : item.type === 'string_too_short'
                  ? `长度不能少于 ${limit} 个字符`
                  : item.type === 'missing'
                    ? '不能为空'
                    : item.type === 'string_pattern_mismatch'
                      ? '格式不正确'
                      : (item.msg || JSON.stringify(item))
              return label ? `${label}：${message}` : message
            }).join('；')
          } else if (raw && typeof raw === 'object') {
            detail = raw.message || raw.msg || JSON.stringify(raw)
          } else {
            detail = raw || detail
          }
        } catch {}
        const error = new Error(detail)
        error.status = response.status
        error.payload = payload
        throw error
      }
      return response.status === 204 ? null : response.json()
    } catch (error) {
      const requestError = error?.name === 'AbortError'
        ? new Error('请求超时，请检查服务器连接后重试')
        : error
      lastError = requestError
      if (attempt + 1 >= attempts || !(requestError instanceof TypeError)) throw requestError
      await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)))
    } finally {
      clearTimeout(timer)
    }
  }
  throw lastError || new Error('网络暂时不可用')
}

export async function login(username, password) {
  const result = await api('/auth/login', {method:'POST', body:JSON.stringify({username,password})})
  // Remove legacy browser-readable tokens after the server has issued the
  // HttpOnly session cookie.
  localStorage.removeItem('token')
  localStorage.removeItem('yunzhou_last_username')
  return result
}

