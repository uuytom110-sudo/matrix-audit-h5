// 零依赖高清 Canvas 档案绘制 + 标准 ISO PDF 1.4 二进制直出引擎（不依赖在移动端/沙盒 iframe 中常失效的 window.print）
const SANS = '-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif'
const MONO = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace'

function wrapLines(ctx, text, maxW) {
  const s = String(text || '')
  if (!s) return ['']
  const out = []
  let cur = ''
  for (const ch of s) {
    if (ch === '\n') { out.push(cur); cur = ''; continue }
    if (ctx.measureText(cur + ch).width > maxW && cur) { out.push(cur); cur = ch }
    else cur += ch
  }
  if (cur) out.push(cur)
  return out
}

function drawSeal(ctx, cx, cy, sealName, sealDate) {
  ctx.save()
  ctx.translate(cx, cy)
  ctx.rotate(-0.14)
  const red = 'rgba(185,28,28,0.84)'
  ctx.strokeStyle = red
  ctx.fillStyle = red
  ctx.lineWidth = 2.8
  ctx.beginPath(); ctx.arc(0, 0, 54, 0, Math.PI * 2); ctx.stroke()
  ctx.lineWidth = 0.9
  ctx.beginPath(); ctx.arc(0, 0, 49.5, 0, Math.PI * 2); ctx.stroke()

  const chars = Array.from(String(sealName || ''))
  ctx.font = `bold 10px ${SANS}`
  ctx.textAlign = 'center'
  ctx.textBaseline = 'middle'
  const start = -Math.PI * 1.12, end = Math.PI * 0.12
  const step = chars.length > 1 ? (end - start) / (chars.length - 1) : 0
  chars.forEach((c, i) => {
    const a = start + step * i
    ctx.save()
    ctx.translate(Math.cos(a) * 41, Math.sin(a) * 41)
    ctx.rotate(a + Math.PI / 2)
    ctx.fillText(c, 0, 0)
    ctx.restore()
  })

  ctx.beginPath()
  for (let i = 0; i < 10; i++) {
    const r = i % 2 === 0 ? 13 : 5.2, a = -Math.PI / 2 + (i * Math.PI) / 5
    i === 0 ? ctx.moveTo(Math.cos(a) * r, -6 + Math.sin(a) * r) : ctx.lineTo(Math.cos(a) * r, -6 + Math.sin(a) * r)
  }
  ctx.closePath(); ctx.fill()

  ctx.lineWidth = 1.1
  ctx.strokeRect(-34, 10, 68, 14)
  ctx.font = `bold 9.2px ${SANS}`
  ctx.fillText('数据核验专用章', 0, 17.5)
  ctx.font = `600 8.5px ${MONO}`
  ctx.fillText(sealDate || '', 0, 32)
  ctx.restore()
}

export function renderReportCanvas(doc, scale = 2.4) {
  const W = 560, PAD = 26, innerW = W - PAD * 2
  const probe = document.createElement('canvas').getContext('2d')
  probe.font = `11.5px ${SANS}`
  const sumLines = wrapLines(probe, doc.summary, innerW - 22)
  const note1 = wrapLines(probe, '1. 隐私合规声明：依据个人信息保护规范，投诉发起方账号标识均已执行不可逆强脱敏掩码处理（8–10 位星号遮挡）。', innerW - 134)
  const note2 = wrapLines(probe, '2. 档案效力说明：本核查单由授权监控节点只读快照自动签发，仅供账号持有人合规自查参考，涂改流水号后校验摘要即刻失效。', innerW - 134)

  const cards = (doc.records || []).map(r => {
    const rLines = wrapLines(probe, `违规判定：${r.reason || ''}【条款】${r.rule || ''}【处置】${r.action || ''}`, innerW - 20)
    return { r, rLines, h: 30 + 76 + 14 + rLines.length * 17 }
  })

  let H = 178 + 92 + 20 + (sumLines.length * 18 + 34) + 22
  H += cards.length ? cards.reduce((a, c) => a + c.h + 10, 0) : 74
  H += 22 + Math.max(122, 34 + (note1.length + note2.length) * 14.5) + 26

  const canvas = document.createElement('canvas')
  canvas.width = Math.round(W * scale)
  canvas.height = Math.round(H * scale)
  const ctx = canvas.getContext('2d')
  ctx.scale(scale, scale)

  ctx.fillStyle = '#FCFCFA'
  ctx.fillRect(0, 0, W, H)
  ctx.strokeStyle = '#CBD5E1'
  ctx.strokeRect(0.5, 0.5, W - 1, H - 1)

  ctx.save()
  ctx.beginPath(); ctx.rect(1, 1, W - 2, H - 2); ctx.clip()
  ctx.fillStyle = 'rgba(15,23,42,0.036)'
  ctx.font = `600 11px ${SANS}`
  for (let wy = -40; wy < H + 100; wy += 135) {
    for (let wx = -60; wx < W + 140; wx += 235) {
      ctx.save(); ctx.translate(wx, wy); ctx.rotate(-0.42)
      ctx.fillText(doc.center, 0, 0)
      ctx.fillText('INTERNAL AUDIT · 仅供授权核验', 8, 46)
      ctx.restore()
    }
  }
  ctx.restore()

  let y = 22
  ctx.strokeStyle = '#0F172A'; ctx.lineWidth = 1
  ctx.strokeRect(PAD, y, 70, 16)
  ctx.fillStyle = '#0F172A'; ctx.font = `bold 9.5px ${SANS}`; ctx.textBaseline = 'middle'; ctx.textAlign = 'center'
  ctx.fillText('内部受控 · L2', PAD + 35, y + 8.5)
  ctx.textAlign = 'left'; ctx.fillStyle = '#64748B'; ctx.font = `10.5px ${SANS}`
  ctx.fillText(doc.center, PAD + 76, y + 8.5)
  ctx.textAlign = 'right'; ctx.fillStyle = '#334155'; ctx.font = `600 10.5px ${MONO}`
  ctx.fillText(`档案号：${doc.serialNo}`, W - PAD, y + 8.5)

  y += 24
  ctx.strokeStyle = '#0F172A'; ctx.lineWidth = 2
  ctx.beginPath(); ctx.moveTo(PAD, y); ctx.lineTo(W - PAD, y); ctx.stroke()
  ctx.strokeStyle = 'rgba(15,23,42,0.55)'; ctx.lineWidth = 0.8
  ctx.beginPath(); ctx.moveTo(PAD, y + 3.5); ctx.lineTo(W - PAD, y + 3.5); ctx.stroke()

  y += 22
  ctx.textAlign = 'center'; ctx.fillStyle = doc.color || '#07c160'; ctx.font = `bold 10.5px ${SANS}`
  ctx.fillText(`●  ${doc.en}`, W / 2, y)
  y += 24
  ctx.fillStyle = '#020617'; ctx.font = `bold 20px ${SANS}`
  ctx.fillText('账号安全投诉与风控记录核查报告单', W / 2, y)
  y += 19
  ctx.fillStyle = '#64748B'; ctx.font = `10.5px ${SANS}`
  ctx.fillText('依据节点实时日志与客户端投诉回溯通道交叉核验生成（脱敏归档版）', W / 2, y)

  y += 24
  const secHead = (t, note = '') => {
    ctx.fillStyle = '#0F172A'; ctx.fillRect(PAD, y - 6, 3.5, 13)
    ctx.textAlign = 'left'; ctx.font = `bold 12px ${SANS}`; ctx.fillText(t, PAD + 9, y + 0.5)
    if (note) { ctx.textAlign = 'right'; ctx.fillStyle = '#64748B'; ctx.font = `10.5px ${SANS}`; ctx.fillText(note, W - PAD, y + 0.5) }
    y += 13
  }

  secHead('一、核查对象与任务概况', 'UTC+08:00')
  const colW = innerW / 3, rowH = 44
  ctx.fillStyle = '#FFF'; ctx.fillRect(PAD, y, innerW, rowH * 2)
  ctx.strokeStyle = '#CBD5E1'; ctx.lineWidth = 1; ctx.strokeRect(PAD, y, innerW, rowH * 2)
  ctx.strokeStyle = '#E2E8F0'
  ctx.beginPath()
  ctx.moveTo(PAD, y + rowH); ctx.lineTo(PAD + innerW, y + rowH)
  ctx.moveTo(PAD + colW, y); ctx.lineTo(PAD + colW, y + rowH * 2)
  ctx.moveTo(PAD + colW * 2, y); ctx.lineTo(PAD + colW * 2, y + rowH * 2)
  ctx.stroke()

  ;[
    ['所属平台', doc.full, 0, '#0F172A'],
    [doc.accountLabel, doc.account, 1, '#020617'],
    ['风险综合评估', `● ${doc.riskText}`, 0, doc.riskDot],
    ['核查回溯周期', doc.periodText, 1, '#1E293B'],
    ['报告签发时间', doc.issuedAt, 1, '#1E293B'],
    ['命中关联工单', doc.countText, 0, '#020617']
  ].forEach(([l, v, m, c], i) => {
    const cx = PAD + (i % 3) * colW + 9, cy = y + Math.floor(i / 3) * rowH
    ctx.textAlign = 'left'; ctx.fillStyle = '#64748B'; ctx.font = `10px ${SANS}`; ctx.fillText(l, cx, cy + 13)
    ctx.fillStyle = c; ctx.font = `600 10.8px ${m ? MONO : SANS}`
    ctx.fillText(wrapLines(ctx, v, colW - 16)[0] || '', cx, cy + 30)
  })
  y += rowH * 2 + 18

  secHead('二、风控巡检结论摘要')
  const sumH = sumLines.length * 18 + 16
  ctx.fillStyle = '#F8FAFC'; ctx.fillRect(PAD, y, innerW, sumH)
  ctx.strokeStyle = '#CBD5E1'; ctx.strokeRect(PAD, y, innerW, sumH)
  ctx.fillStyle = '#334155'; ctx.font = `11.5px ${SANS}`; ctx.textAlign = 'left'
  sumLines.forEach((ln, i) => ctx.fillText(ln, PAD + 11, y + 16 + i * 18))
  y += sumH + 18

  secHead('三、关联投诉与风控工单明细', '按触发时间倒序')
  if (!cards.length) {
    ctx.fillStyle = '#ECFDF5'; ctx.fillRect(PAD, y, innerW, 62)
    ctx.strokeStyle = '#A7F3D0'; ctx.strokeRect(PAD, y, innerW, 62)
    ctx.textAlign = 'center'; ctx.fillStyle = '#065F46'; ctx.font = `bold 12px ${SANS}`
    ctx.fillText('✓ 当前核查周期内未命中任何有效投诉或违规关联工单', W / 2, y + 23)
    ctx.font = `11px ${SANS}`; ctx.fillText('各边缘巡检节点回传状态一致，账号合规信誉指标正常。', W / 2, y + 43)
    y += 74
  } else {
    cards.forEach(({ r, rLines, h }, idx) => {
      ctx.fillStyle = '#FFF'; ctx.fillRect(PAD, y, innerW, h)
      ctx.strokeStyle = '#CBD5E1'; ctx.strokeRect(PAD, y, innerW, h)
      ctx.fillStyle = '#F1F5F9'; ctx.fillRect(PAD + 0.5, y + 0.5, innerW - 1, 29)
      ctx.strokeStyle = '#E2E8F0'; ctx.beginPath(); ctx.moveTo(PAD, y + 30); ctx.lineTo(PAD + innerW, y + 30); ctx.stroke()

      ctx.fillStyle = doc.color || '#07c160'; ctx.fillRect(PAD + 9, y + 7, 26, 16)
      ctx.fillStyle = '#FFF'; ctx.textAlign = 'center'; ctx.font = `bold 9.5px ${MONO}`
      ctx.fillText(`#${String(idx + 1).padStart(2, '0')}`, PAD + 22, y + 15.5)
      ctx.textAlign = 'left'; ctx.fillStyle = '#0F172A'; ctx.font = `bold 11px ${MONO}`
      ctx.fillText(r.recordNo || '', PAD + 41, y + 15.5)

      const st = r.status || '记录匹配成功'
      ctx.font = `600 9.5px ${SANS}`
      const stW = ctx.measureText(st).width + 12, stX = W - PAD - 9 - stW
      ctx.fillStyle = '#F0FDF4'; ctx.fillRect(stX, y + 7, stW, 16)
      ctx.strokeStyle = '#86EFAC'; ctx.strokeRect(stX, y + 7, stW, 16)
      ctx.fillStyle = '#166534'; ctx.textAlign = 'center'; ctx.fillText(st, stX + stW / 2, y + 15.5)
      ctx.textAlign = 'right'; ctx.fillStyle = '#475569'; ctx.font = `10.5px ${MONO}`; ctx.fillText(r.time || '', stX - 8, y + 15.5)

      const gy = y + 30, hw = innerW / 2, ch = 38
      ctx.strokeStyle = '#E2E8F0'; ctx.beginPath()
      ctx.moveTo(PAD + hw, gy); ctx.lineTo(PAD + hw, gy + ch * 2)
      ctx.moveTo(PAD, gy + ch); ctx.lineTo(PAD + innerW, gy + ch)
      ctx.moveTo(PAD, gy + ch * 2); ctx.lineTo(PAD + innerW, gy + ch * 2)
      ctx.stroke()

      ;[['投诉发起方 (脱敏)', r.reporter, 1], ['投诉工单类型', r.type, 0], ['采集监控节点', r.node, 0], ['上报来源通道', r.channel, 0]].forEach(([sl, sv, sm], si) => {
        const sx = PAD + (si % 2) * hw + 9, sy = gy + Math.floor(si / 2) * ch
        ctx.textAlign = 'left'; ctx.fillStyle = '#64748B'; ctx.font = `9.5px ${SANS}`; ctx.fillText(sl, sx, sy + 12)
        ctx.fillStyle = '#0F172A'; ctx.font = `600 10.8px ${sm ? MONO : SANS}`
        ctx.fillText(wrapLines(ctx, sv, hw - 16)[0] || '', sx, sy + 27)
      })

      const ry = gy + ch * 2
      ctx.fillStyle = '#FAFAF9'; ctx.fillRect(PAD + 0.5, ry + 0.5, innerW - 1, h - 30 - ch * 2 - 1)
      ctx.fillStyle = '#1E293B'; ctx.font = `11.5px ${SANS}`; ctx.textAlign = 'left'
      rLines.forEach((ln, li) => ctx.fillText(ln, PAD + 9, ry + 14 + li * 17))
      y += h + 10
    })
  }

  y += 6
  ctx.strokeStyle = '#CBD5E1'; ctx.beginPath(); ctx.moveTo(PAD, y); ctx.lineTo(W - PAD, y); ctx.stroke()
  y += 14
  const nw = innerW - 128
  ctx.fillStyle = '#F1F5F9'; ctx.fillRect(PAD, y, nw, 23)
  ctx.strokeStyle = '#E2E8F0'; ctx.strokeRect(PAD, y, nw, 23)
  ctx.fillStyle = '#334155'; ctx.textAlign = 'left'; ctx.font = `9.5px ${MONO}`
  ctx.fillText(`SHA-256: ${String(doc.digestHex || '').slice(0, 44)}`, PAD + 8, y + 12)

  let ny = y + 35
  ctx.fillStyle = '#64748B'; ctx.font = `10px ${SANS}`
  note1.forEach(ln => { ctx.fillText(ln, PAD, ny); ny += 14.5 })
  ny += 2
  note2.forEach(ln => { ctx.fillText(ln, PAD, ny); ny += 14.5 })
  drawSeal(ctx, W - PAD - 56, y + 55, doc.seal, doc.sealDate)
  return canvas
}

export function buildPdfFromJpegBytes(jpegBytes, pxW, pxH) {
  const pdfW = 595.28, pdfH = Number(((pxH / pxW) * pdfW).toFixed(2))
  const enc = new TextEncoder(), chunks = [], offsets = [0]
  let len = 0
  const pushB = b => { chunks.push(b); len += b.length }
  const pushS = s => pushB(enc.encode(s))
  const obj = id => { offsets[id] = len; pushS(`${id} 0 obj\n`) }

  pushS('%PDF-1.4\n')
  pushB(new Uint8Array([0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A]))
  obj(1); pushS('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n')
  obj(2); pushS('<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n')
  obj(3); pushS(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pdfW} ${pdfH}] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n`)
  obj(4); pushS(`<< /Type /XObject /Subtype /Image /Width ${pxW} /Height ${pxH} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpegBytes.length} >>\nstream\n`)
  pushB(jpegBytes); pushS('\nendstream\nendobj\n')
  const cs = enc.encode(`q\n${pdfW} 0 0 ${pdfH} 0 0 cm\n/Im0 Do\nQ\n`)
  obj(5); pushS(`<< /Length ${cs.length} >>\nstream\n`); pushB(cs); pushS('endstream\nendobj\n')

  const xref = len
  pushS('xref\n0 6\n0000000000 65535 f \n')
  for (let i = 1; i <= 5; i++) pushS(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`)
  pushS(`trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`)

  const out = new Uint8Array(len)
  let pos = 0
  for (const c of chunks) { out.set(c, pos); pos += c.length }
  return out
}

export function generatePdfAndImageBundle(doc) {
  const canvas = renderReportCanvas(doc, 2.4)
  const jpegB64 = canvas.toDataURL('image/jpeg', 0.93).split(',')[1] || ''
  const bin = atob(jpegB64)
  const jpegBytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) jpegBytes[i] = bin.charCodeAt(i)

  const pdfBytes = buildPdfFromJpegBytes(jpegBytes, canvas.width, canvas.height)
  const pdfBlob = new Blob([pdfBytes], { type: 'application/pdf' })
  const pdfUrl = URL.createObjectURL(pdfBlob)
  const pngUrl = canvas.toDataURL('image/png')
  const baseName = `核查报告单_${doc.account || 'report'}`

  // 自动触发一次标准文件下载
  const a = document.createElement('a')
  a.href = pdfUrl
  a.download = `${baseName}.pdf`
  document.body.appendChild(a)
  a.click()
  a.remove()

  return {
    pdfFileName: `${baseName}.pdf`,
    pngFileName: `${baseName}.png`,
    pdfBlob,
    pdfUrl,
    pngUrl
  }
}
