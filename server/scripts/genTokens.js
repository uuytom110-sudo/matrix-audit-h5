#!/usr/bin/env node
// CLI 脚本：批量生成卡密并写入 SQLite (card_keys 表)，同时导出到 tokens.txt
// 用法示例：node server/scripts/genTokens.js --count 20 --uses 5 --days 30
import 'dotenv/config'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createStore } from '../store.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT_DIR = path.resolve(__dirname, '../..')

function parseArgs(argv) {
  const args = {
    count: 10,
    uses: 5,
    days: 30,
    prefix: 'CK',
    out: path.join(ROOT_DIR, 'tokens.txt'),
    db: process.env.DB_PATH || path.join(__dirname, '../data/app.db')
  }
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i]
    const v = argv[i + 1]
    if (k === '--count' && v !== undefined) { args.count = Number(v); i++ }
    else if (k === '--uses' && v !== undefined) { args.uses = Number(v); i++ }
    else if (k === '--days' && v !== undefined) { args.days = Number(v); i++ }
    else if (k === '--prefix' && v !== undefined) { args.prefix = String(v).trim().toUpperCase(); i++ }
    else if (k === '--out' && v !== undefined) { args.out = path.resolve(v); i++ }
    else if (k === '--db' && v !== undefined) { args.db = path.resolve(v); i++ }
    else if (k === '--help' || k === '-h') {
      console.log(`用法: node server/scripts/genTokens.js [选项]
选项:
  --count <数量>     生成卡密数量 (默认 10)
  --uses <次数>      每张卡密最大可用次数 (默认 5)
  --days <天数>      有效期天数，0 表示永不过期 (默认 30)
  --prefix <前缀>    卡密前缀 (默认 CK)
  --out <文件路径>   导出文本路径 (默认 ./tokens.txt)
  --db <数据库路径>  SQLite 文件路径 (默认 server/data/app.db)`)
      process.exit(0)
    }
  }
  if (!Number.isInteger(args.count) || args.count <= 0) throw new Error('--count 必须是正整数')
  if (!Number.isInteger(args.uses) || args.uses <= 0) throw new Error('--uses 必须是正整数')
  if (!Number.isFinite(args.days) || args.days < 0) throw new Error('--days 必须是非负数字')
  return args
}

const args = parseArgs(process.argv.slice(2))
const store = createStore(args.db)

try {
  const created = store.db.createCardKeys({
    count: args.count,
    maxUses: args.uses,
    days: args.days,
    prefix: args.prefix
  })

  const lines = [
    `# 生成时间: ${new Date().toISOString()}`,
    `# 数量: ${created.length} | 可用次数: ${args.uses} | 有效期: ${args.days > 0 ? `${args.days} 天` : '永久'}`,
    ...created.map(t => t.code)
  ]
  fs.mkdirSync(path.dirname(args.out), { recursive: true })
  fs.writeFileSync(args.out, lines.join('\n') + '\n', { encoding: 'utf8', mode: 0o600 })

  console.log(`成功生成 ${created.length} 张卡密 (card_keys)`)
  console.log(`数据库: ${store.dbPath}`)
  console.log(`导出文件: ${args.out}`)
  console.log('示例:', created.slice(0, 3).map(t => t.code).join(', '))
} finally {
  store.close()
}
