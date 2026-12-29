// 零外部依赖轻量化 Redis RESP2 TCP/TLS 客户端（支持 redis:// 与 rediss://，可直接传入 createRedisDefenseStore）。
import net from 'node:net'
import tls from 'node:tls'

function encodeCommand(args) {
  let out = `*${args.length}\r\n`
  for (const raw of args) {
    const str = String(raw)
    out += `$${Buffer.byteLength(str, 'utf8')}\r\n${str}\r\n`
  }
  return out
}

function parseResp(buf, offset = 0) {
  if (offset >= buf.length) return null
  const prefix = buf[offset]
  const lineEnd = buf.indexOf('\r\n', offset)
  if (lineEnd === -1) return null
  if (prefix === 43) return { value: buf.toString('utf8', offset + 1, lineEnd), next: lineEnd + 2 }
  if (prefix === 45) return { error: new Error(buf.toString('utf8', offset + 1, lineEnd)), next: lineEnd + 2 }
  if (prefix === 58) return { value: Number(buf.toString('utf8', offset + 1, lineEnd)), next: lineEnd + 2 }
  if (prefix === 36) {
    const len = Number(buf.toString('utf8', offset + 1, lineEnd))
    if (len === -1) return { value: null, next: lineEnd + 2 }
    const start = lineEnd + 2, end = start + len
    if (end + 2 > buf.length) return null
    return { value: buf.toString('utf8', start, end), next: end + 2 }
  }
  if (prefix === 42) {
    const count = Number(buf.toString('utf8', offset + 1, lineEnd))
    if (count === -1) return { value: null, next: lineEnd + 2 }
    const arr = []
    let cursor = lineEnd + 2
    for (let i = 0; i < count; i++) {
      const item = parseResp(buf, cursor)
      if (!item) return null
      if (item.error) return { error: item.error, next: item.next }
      arr.push(item.value)
      cursor = item.next
    }
    return { value: arr, next: cursor }
  }
  throw new Error(`Unsupported RESP prefix: ${prefix}`)
}

export function createLightweightRedisClient({ url = process.env.REDIS_URL || 'redis://127.0.0.1:6379', connectTimeoutMs = 5000 } = {}) {
  const parsed = new URL(url)
  const cfg = {
    host: parsed.hostname || '127.0.0.1',
    port: Number(parsed.port) || 6379,
    password: decodeURIComponent(parsed.password || ''),
    username: decodeURIComponent(parsed.username || ''),
    db: parsed.pathname && parsed.pathname.length > 1 ? Number(parsed.pathname.slice(1)) || 0 : 0,
    useTls: parsed.protocol === 'rediss:'
  }

  let socket = null, connecting = null, closed = false, recvBuf = Buffer.alloc(0)
  const queue = []
  const rejectAll = err => { while (queue.length) queue.shift().reject(err) }

  function rawSend(args) {
    return new Promise((resolve, reject) => {
      if (!socket || socket.destroyed) return reject(new Error('Redis socket not connected'))
      queue.push({ resolve, reject })
      socket.write(encodeCommand(args))
    })
  }

  function connect() {
    if (socket && !socket.destroyed) return Promise.resolve(socket)
    if (connecting) return connecting
    connecting = new Promise((resolve, reject) => {
      const s = cfg.useTls
        ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host })
        : net.createConnection({ host: cfg.host, port: cfg.port })
      const timer = setTimeout(() => { s.destroy(); connecting = null; reject(new Error('Redis connect timeout')) }, connectTimeoutMs)
      s.setNoDelay(true)
      s.once(cfg.useTls ? 'secureConnect' : 'connect', async () => {
        clearTimeout(timer); socket = s; connecting = null
        try {
          if (cfg.password) await rawSend(cfg.username ? ['AUTH', cfg.username, cfg.password] : ['AUTH', cfg.password])
          if (cfg.db > 0) await rawSend(['SELECT', String(cfg.db)])
          resolve(socket)
        } catch (err) { s.destroy(); reject(err) }
      })
      s.on('data', chunk => {
        recvBuf = recvBuf.length ? Buffer.concat([recvBuf, chunk]) : chunk
        let off = 0
        while (off < recvBuf.length) {
          const parsedMsg = parseResp(recvBuf, off)
          if (!parsedMsg) break
          off = parsedMsg.next
          const pending = queue.shift()
          if (pending) parsedMsg.error ? pending.reject(parsedMsg.error) : pending.resolve(parsedMsg.value)
        }
        if (off > 0) recvBuf = recvBuf.subarray(off)
      })
      s.on('error', err => { clearTimeout(timer); connecting = null; if (socket === s) socket = null; rejectAll(err); reject(err) })
      s.on('close', () => { if (socket === s) socket = null; connecting = null; if (!closed) rejectAll(new Error('Redis connection closed')) })
    })
    return connecting
  }

  return {
    async sendCommand(args) {
      if (closed) throw new Error('Redis client is closed')
      await connect()
      return rawSend(args)
    },
    async quit() {
      closed = true
      if (socket && !socket.destroyed) { try { await rawSend(['QUIT']) } catch {} socket.destroy() }
      socket = null
    }
  }
}
