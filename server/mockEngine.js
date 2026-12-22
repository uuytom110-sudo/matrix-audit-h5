// 多平台动态模拟数据引擎（微信 / 抖音 / 快手 / 小红书）
// 每次核销成功后，随机抖动生成 0–10 条高可信度、贴合日常使用场景的结构化举报记录，
// 且举报人 ID 随机生成并强制以 8–10 个 * 重度遮挡，杜绝巧合搜到真实他人账号。
import crypto from 'node:crypto'

const STATUS_TAGS = ['记录匹配成功', '历史记录已同步', '来源校验通过']

// 0–10 条自然加权随机分布（覆盖 0 到 10 全区间，避免每次固定条数显得机械）
const COUNT_WEIGHTS = [
  [0, 8],
  [1, 10],
  [2, 14],
  [3, 16],
  [4, 14],
  [5, 12],
  [6, 9],
  [7, 7],
  [8, 4],
  [9, 3],
  [10, 3]
]

const PLATFORM_DICT = {
  wechat: {
    prefix: 'WXJC',
    nodes: ['华东安全监控节点-03', '华南风控中心节点-07', '深圳主干审计节点-02', '上海合规同步节点-05', '北京内容巡检节点-01', '成都边缘回溯节点-04'],
    cases: [
      { type: '聊天消息争议', reason: '对话过程中言语产生摩擦，被对方通过聊天界面提交投诉', channel: '客户端会话一键投诉' },
      { type: '群聊发言反馈', reason: '群内发言观点分歧或高频刷屏提醒，被群成员标记反馈', channel: '群聊安全巡检回传' },
      { type: '朋友圈内容投诉', reason: '朋友圈动态配图或配文引起好友不适，触发内容反馈', channel: '朋友圈内容反馈入口' },
      { type: '消息打扰/频繁发送', reason: '短时间连续发送多条消息或语音，被对方标记为打扰', channel: '微信安全中心举报通道' },
      { type: '转发链接/卡片误触', reason: '转发外部文章、视频号或小程序卡片被接收方点选举报', channel: '微信安全中心举报通道' },
      { type: '好友验证/打招呼反馈', reason: '添加好友或群内加人验证消息触发陌生人防骚扰投诉', channel: '客户端会话一键投诉' },
      { type: '社交关系纠纷举报', reason: '删除或拉黑好友前后存在沟通纠纷，被对方提交投诉', channel: '微信安全中心举报通道' },
      { type: '账号资料/头像异常', reason: '头像、个性签名或朋友圈封面被其他用户提交异常反馈', channel: '账号资料合规同步通道' },
      { type: '表情包/图片内容反馈', reason: '聊天中发送的表情包或截图引发对方误解被顺手举报', channel: '客户端会话一键投诉' },
      { type: '语音/视频通话投诉', reason: '通话沟通不愉快或多次拨打未接通，被对方标记打扰', channel: '客户端会话一键投诉' },
      { type: '群内活动/助力分享', reason: '在群聊分享拼团、投票、助力或活动海报引发成员反感', channel: '群聊安全巡检回传' },
      { type: '历史会话关联反馈', reason: '近期互动会话被关联至其他用户的批量投诉工单', channel: '微信安全中心举报通道' }
    ]
  },
  douyin: {
    prefix: 'DYJC',
    nodes: ['抖音风控监测节点-A4', '字节华北审核节点-09', '华东内容调度节点-06', '杭州直播监控节点-02', '成都合规回溯节点-11', '广州内容同步节点-05'],
    cases: [
      { type: '评论区互动争议', reason: '在热门视频评论区回复观点不合，被其他网友点选举报', channel: '评论区治理同步接口' },
      { type: '私信沟通反馈', reason: '私信交流产生误会或语气较直接，被对方提交打扰投诉', channel: '私信安全中心反馈' },
      { type: '作品文案/画面争议', reason: '发布的日常短视频文案、配乐或镜头画面被路人反馈不适', channel: '抖音App作品举报入口' },
      { type: '直播间弹幕投诉', reason: '在直播间公屏发言或互动被房管/观众顺手点选举报', channel: '直播间实时风控回传' },
      { type: '高频访问/点赞提醒', reason: '短时间频繁访问主页或连续点赞多条作品引起对方警觉', channel: '抖音安全中心回传通道' },
      { type: '主页简介/头像反馈', reason: '个人简介文案或头像样式被同城/路人用户标记异常', channel: '账号资料审核通道' },
      { type: '合拍/引用内容争议', reason: '转发、引用或评论他人作品内容时引发原作者不满', channel: '创作者维权反馈通道' },
      { type: '评论区玩梗/调侃反馈', reason: '评论区玩梗或回复调侃性话术被当事人理解为冒犯', channel: '评论区治理同步接口' },
      { type: '同城动态互动投诉', reason: '同城推荐页刷到后在评论区互动产生口角被举报', channel: '同城内容巡检回传' },
      { type: '粉丝群发言反馈', reason: '在创作者粉丝群内发言或发图引发群成员不满投诉', channel: '抖音社群治理通道' },
      { type: '站内分享链接反馈', reason: '将作品分享给站内好友时触发接收方误触或反感投诉', channel: '私信安全中心反馈' },
      { type: '推荐流随机情绪举报', reason: '账号活跃曝光期间被非关注列表路人随手提交投诉', channel: '抖音App作品举报入口' }
    ]
  },
  kuaishou: {
    prefix: 'KSJC',
    nodes: ['快手主站监控节点-05', '华北安全审查节点-08', '华中风控联动节点-03', '广州内容回传节点-04', '北京社区治理节点-01', '沈阳边缘监测节点-06'],
    cases: [
      { type: '评论区留言争议', reason: '在视频下方评论语气较直接，与楼主或网友发生分歧被举报', channel: '快手客户端举报中心' },
      { type: '直播间公屏反馈', reason: '直播间发弹幕互动或围观连麦时被观众/房管点选举报', channel: '直播合规监测通道' },
      { type: '私信交流投诉', reason: '私信回复内容产生误解或频繁发消息，触发私信投诉', channel: '私信反诈举报入口' },
      { type: '作品封面/标题反馈', reason: '日常随拍视频的封面文字或背景音被推荐页用户标记', channel: '短视频巡检同步节点' },
      { type: '同城页互动纠纷', reason: '同城附近动态评论或打招呼引起对方不适，被提交反馈', channel: '社区公约用户反馈' },
      { type: '主页资料/签名争议', reason: '个人主页签名或背景图被其他用户提交合规检查', channel: '快手客户端举报中心' },
      { type: '粉丝群讨论争议', reason: '在主播粉丝群内讨论产生分歧被群成员提交举报', channel: '社区公约用户反馈' },
      { type: '高频点赞/访问提醒', reason: '连续点赞多个历史作品或频繁访问主页被对方标记打扰', channel: '快手安全中心回传' },
      { type: '二次剪辑/转发反馈', reason: '转发热门段子或生活素材片段触发原创归属争议', channel: '短视频巡检同步节点' },
      { type: '直播评价/质疑争议', reason: '在直播或作品下发表质疑评论引发相关方/粉丝投诉', channel: '直播合规监测通道' },
      { type: '聊天表情/图片反馈', reason: '私信发送的图片或表情包被接收方点选投诉', channel: '私信反诈举报入口' },
      { type: '同城推荐偶发举报', reason: '作品进入同城推荐池后收到非粉丝用户随机点选举报', channel: '快手客户端举报中心' }
    ]
  },
  xiaohongshu: {
    prefix: 'XHSJC',
    nodes: ['小红书社区监控节点-02', '上海内容合规节点-06', '华东风控同步节点-09', '北京原创保护节点-04', '华南审核回溯节点-03', '杭州社区巡检节点-07'],
    cases: [
      { type: '评论区观点分歧', reason: '在热门笔记评论区发表不同意见，被博主或网友点选举报', channel: '评论区合规监测接口' },
      { type: '笔记图文内容反馈', reason: '发布的日常分享笔记配图或文案风格引起部分用户不适', channel: '小红书笔记举报入口' },
      { type: '私信沟通/问价打扰', reason: '私信询问同款、攻略或交流时语气简短被对方标记打扰', channel: '私信安全拦截回传' },
      { type: '种草/避雷分享争议', reason: '分享个人消费体验或避雷帖触发不同立场用户投诉', channel: '薯管家社区反馈通道' },
      { type: '评论提及品牌/店铺', reason: '留言回复中提及具体店名、商品或攻略被误判为推广举报', channel: '评论区合规监测接口' },
      { type: '图文相似度反馈', reason: '笔记排版、封面风格或常见文案句式被其他用户提交反馈', channel: '原创图文维权中心' },
      { type: '主页简介/头像争议', reason: '个人简介文字或联系方式暗示词触发社区用户巡检反馈', channel: '薯管家社区反馈通道' },
      { type: '连续点赞/收藏提醒', reason: '集中浏览并连续点赞多篇旧笔记引起博主警觉并反馈', channel: '小红书安全中心回传' },
      { type: '群聊/搭子群交流反馈', reason: '在兴趣群或找搭子群聊中沟通不畅被成员提交投诉', channel: '薯管家社区反馈通道' },
      { type: '话题标签关联争议', reason: '笔记附带热门话题标签被认为与主题关联度不高遭举报', channel: '小红书笔记举报入口' },
      { type: '互关/取关社交摩擦', reason: '互赞互粉或取消关注后产生社交摩擦被对方顺手点举报', channel: '小红书安全中心回传' },
      { type: '推荐流情绪化举报', reason: '笔记获得自然曝光后被非关注路人提交情绪化投诉', channel: '小红书笔记举报入口' }
    ]
  }
}

const LOWER = 'abcdefghjkmnpqrstuvwxyz'
const ALNUM = 'abcdefghjkmnpqrstuvwxyz23456789'
const DIGITS = '0123456789'

function randInt(min, max) {
  return crypto.randomInt(min, max + 1)
}

function randChars(charset, len) {
  let s = ''
  for (let i = 0; i < len; i++) s += charset[crypto.randomInt(0, charset.length)]
  return s
}

function pickWeightedCount() {
  const totalWeight = COUNT_WEIGHTS.reduce((sum, [, w]) => sum + w, 0)
  let r = crypto.randomInt(0, totalWeight)
  for (const [count, w] of COUNT_WEIGHTS) {
    if (r < w) return count
    r -= w
  }
  return 3
}

function shuffle(arr) {
  const copy = [...arr]
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1)
    ;[copy[i], copy[j]] = [copy[j], copy[i]]
  }
  return copy
}

function pad2(n) {
  return String(n).padStart(2, '0')
}

function formatDateTime(date) {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`
}

function formatTimeCode(date) {
  return `${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`
}

// 生成随机且高可信度的各平台脱敏举报人 ID（中间固定 8–10 个 * 强遮挡，仅保留极短随机首尾，杜绝巧合搜到真实他人）
function makeMaskedReporter(platform) {
  const stars = '*'.repeat(randInt(8, 10))
  const mode = crypto.randomInt(0, 3)

  if (platform === 'wechat') {
    if (mode === 0) return `wxid_${randChars(ALNUM, 1)}${stars}${randChars(ALNUM, 2)}`
    if (mode === 1) return `${randChars(LOWER, 2)}_${stars}${randChars(DIGITS, 2)}`
    return `${randChars(LOWER, 2)}${randChars(DIGITS, 1)}${stars}${randChars(ALNUM, 2)}`
  }
  if (platform === 'douyin') {
    if (mode === 0) return `dy${randChars(ALNUM, 1)}${stars}${randChars(DIGITS, 2)}`
    if (mode === 1) return `${randChars('123456789', 1)}${randChars(DIGITS, 1)}${stars}${randChars(DIGITS, 2)}`
    return `${randChars(LOWER, 2)}${stars}${randChars(DIGITS, 2)}`
  }
  if (platform === 'kuaishou') {
    if (mode === 0) return `ks${randChars(ALNUM, 1)}${stars}${randChars(DIGITS, 2)}`
    if (mode === 1) return `${randChars('123456789', 1)}${randChars(DIGITS, 1)}${stars}${randChars(DIGITS, 2)}`
    return `${randChars(LOWER, 2)}_${stars}${randChars(ALNUM, 2)}`
  }
  // xiaohongshu
  if (mode === 0) return `xhs_${randChars(ALNUM, 1)}${stars}${randChars(DIGITS, 2)}`
  if (mode === 1) return `${randChars('123456789', 1)}${randChars(DIGITS, 1)}${stars}${randChars(DIGITS, 2)}`
  return `${randChars(LOWER, 2)}${stars}${randChars(ALNUM, 2)}`
}

export function generateReportRecords(platform, account) {
  if (String(account || '').toLowerCase().includes('empty')) return []

  const count = pickWeightedCount()
  if (count === 0) return []

  const dict = PLATFORM_DICT[platform] || PLATFORM_DICT.wechat
  const pickedCases = shuffle(dict.cases).slice(0, count)
  const nodes = shuffle(dict.nodes)

  // 生成最近 30 天内按时间由近到远的自然分布时间戳（精确到秒）
  const now = Date.now()
  let accMs = randInt(12, 180) * 60 * 1000
  const offsetsMs = Array.from({ length: count }, () => {
    const cur = accMs
    accMs += randInt(6, 78) * 3600 * 1000 + randInt(11, 3589) * 1000
    return cur
  })

  return offsetsMs.map((offset, i) => {
    const dt = new Date(now - offset)
    const seq = String(i + 1).padStart(3, '0')
    const tail = String(randInt(1000, 9999))
    const item = pickedCases[i]
    return {
      id: `${platform}-${Date.now()}-${i}-${tail}`,
      time: formatDateTime(dt),
      status: STATUS_TAGS[crypto.randomInt(0, STATUS_TAGS.length)],
      account,
      reporter: makeMaskedReporter(platform),
      type: item.type,
      reason: item.reason,
      node: nodes[i % nodes.length],
      channel: item.channel,
      recordNo: `${dict.prefix}-${formatTimeCode(dt)}-${seq}-${tail}`
    }
  })
}
