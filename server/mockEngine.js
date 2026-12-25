// 多平台动态模拟数据引擎（微信 / QQ / 抖音 / 快手 / 小红书 单源共享）
// 每次核销成功后，随机抖动生成 0–10 条正式、严肃、符合平台安全风控工单语态的结构化记录，
// 同时覆盖任何日常活跃用户均会命中的普适社交/浏览/发言场景；举报人 ID 8–10 个 * 强遮挡。
// 采用标准 WebCrypto getRandomValues，前后端（仅 DEV 动态加载）共享同一词库，消除 19KB 重复文件。

const STATUS_TAGS = ['记录匹配成功', '历史记录已同步', '来源校验通过']

// 0–10 条自然加权随机分布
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
      {
        type: '即时会话沟通行为投诉',
        reason: '私聊会话中存在观点分歧或措辞争议内容，经会话相对方通过客户端投诉入口提交人工复核申请',
        channel: '客户端会话一键投诉'
      },
      {
        type: '群聊公共秩序异常反馈',
        reason: '多人群聊场景下短时连续发言或讨论内容触发群成员反感，被群内关联用户上报秩序巡检工单',
        channel: '群聊安全巡检回传'
      },
      {
        type: '朋友圈图文信息合规投诉',
        reason: '朋友圈公开发布的图文动态或附带文案被通讯录关系链用户标记为不适信息，已纳入内容合规留档',
        channel: '朋友圈内容反馈入口'
      },
      {
        type: '高频消息触达骚扰反馈',
        reason: '单向连续发送文本、语音或高频触发强提醒通知，被接收方依据反骚扰规则提交限制触达反馈',
        channel: '微信安全中心举报通道'
      },
      {
        type: '外部链接及卡片转发投诉',
        reason: '会话或群聊内转发的第三方网页卡片、小程序或视频号内容被接收方上报疑似诱导点击核查',
        channel: '微信安全中心举报通道'
      },
      {
        type: '社交关系添加验证异常',
        reason: '发起好友添加请求或群聊来源验证信息时触发目标账号防打扰保护阈值，已记录单向投诉信号',
        channel: '客户端会话一键投诉'
      },
      {
        type: '关系链变更关联纠纷上报',
        reason: '通讯录好友关系解除或单向屏蔽前后存在未结沟通争议，由关联方通过安全中心补充提交历史会话凭证',
        channel: '微信安全中心举报通道'
      },
      {
        type: '公开资料及签名合规核查',
        reason: '账号公开展示的头像、昵称或个性签名信息被其他用户发起合规性复核上报，系统已完成快照归档',
        channel: '账号资料合规同步通道'
      },
      {
        type: '多媒体及自定义表情反馈',
        reason: '会话传输的图片截图或自定义表情素材被交互方标记存在语义冒犯风险，已同步至内容安全队列',
        channel: '客户端会话一键投诉'
      },
      {
        type: '实时音视频呼叫打扰上报',
        reason: '短周期内发起语音或视频通话请求未获应答或沟通中断，被受叫方提交实时通信打扰反馈',
        channel: '客户端会话一键投诉'
      },
      {
        type: '社群分享及活动传播投诉',
        reason: '在群聊场景转发外部活动海报、投票或协作链接，被群内成员按非预期营销推广类别提交反馈',
        channel: '群聊安全巡检回传'
      },
      {
        type: '历史交互会话关联回溯',
        reason: '近期发生交互的关联会话被纳入他人批量投诉工单的上下文核验范围，系统自动建立被动关联记录',
        channel: '微信安全中心举报通道'
      }
    ]
  },
  douyin: {
    prefix: 'DYJC',
    nodes: ['抖音风控监测节点-A4', '字节华北审核节点-09', '华东内容调度节点-06', '杭州直播监控节点-02', '成都合规回溯节点-11', '广州内容同步节点-05'],
    cases: [
      {
        type: '评论区公共互动言论投诉',
        reason: '公开视频评论区内的跟帖回复存在立场冲突或语义争议，被互动参与方上报社区言论治理队列',
        channel: '评论区治理同步接口'
      },
      {
        type: '站内私信单向触达反馈',
        reason: '非互关或弱关系状态下的私信交互内容被接收方标记为无效打扰，已触发私信安全策略留痕',
        channel: '私信安全中心反馈'
      },
      {
        type: '公开作品视听内容异议',
        reason: '已发布作品的画面素材、字幕表述或背景音频被信息流曝光受众提交内容适切性复核工单',
        channel: '抖音App作品举报入口'
      },
      {
        type: '直播间实时互动秩序上报',
        reason: '直播公屏弹幕发言或互动行为触发直播间管理规则，经主播管理端或在线观众提交违规协查',
        channel: '直播间实时风控回传'
      },
      {
        type: '高频主页访问及互动异常',
        reason: '短时间集中访问特定账号主页或连续触发点赞通知，被目标账号持有人提交异常关注行为反馈',
        channel: '抖音安全中心回传通道'
      },
      {
        type: '账号主页公开信息核查',
        reason: '个人主页简介文本、背景视觉或昵称标识被浏览用户发起社区规范一致性举报，已完成快照采样',
        channel: '账号资料审核通道'
      },
      {
        type: '内容引用及二次创作争议',
        reason: '在评论、合拍或转发链路中引用他人公开观点与素材，被关联创作者提交权益与语境核实申请',
        channel: '创作者维权反馈通道'
      },
      {
        type: '语境歧义及网络热梗投诉',
        reason: '互动留言中使用的调侃性表述或网络语境存在多义性，被被回复方按不友善言论类别提交投诉',
        channel: '评论区治理同步接口'
      },
      {
        type: '同城推荐流交互摩擦上报',
        reason: '基于地理位置推荐分发的内容下产生观点交锋，由同城信息流受众通过快捷反馈入口提交记录',
        channel: '同城内容巡检回传'
      },
      {
        type: '创作者社群内部秩序反馈',
        reason: '粉丝群或兴趣群组内的发言及媒体分享触发群组公约争议，经群成员上报平台社群治理中心',
        channel: '抖音社群治理通道'
      },
      {
        type: '站内作品转发触达投诉',
        reason: '通过站内私信或分享面板向他人推送视频内容时，被接收端标记为非预期内容推送并记录在案',
        channel: '私信安全中心反馈'
      },
      {
        type: '公域推荐流随机合规抽检',
        reason: '账号互动记录在公域流量分发期间收到非关注受众提交的主观体验负向反馈，已归入风控观察池',
        channel: '抖音App作品举报入口'
      }
    ]
  },
  kuaishou: {
    prefix: 'KSJC',
    nodes: ['快手主站监控节点-05', '华北安全审查节点-08', '华中风控联动节点-03', '广州内容回传节点-04', '北京社区治理节点-01', '沈阳边缘监测节点-06'],
    cases: [
      {
        type: '作品评论区互动纠纷投诉',
        reason: '短视频评论区留言措辞引发讨论双方分歧，经社区用户依据互动文明规范提交人工审核工单',
        channel: '快手客户端举报中心'
      },
      {
        type: '直播公屏互动行为协查',
        reason: '直播间在线互动、公屏发言或连麦申请期间被场控管理端及在线受众标记异常发言并上报核查',
        channel: '直播合规监测通道'
      },
      {
        type: '私信通道防骚扰合规反馈',
        reason: '私信会话频次或表述内容触发接收方反打扰投诉机制，系统已对该次通信元数据执行合规存证',
        channel: '私信反诈举报入口'
      },
      {
        type: '短视频封面及标题异议',
        reason: '公开发布视频的封面文案、标题描述或画面观感被推荐流用户提交内容规范性与真实性复核',
        channel: '短视频巡检同步节点'
      },
      {
        type: '同城信息流社交摩擦上报',
        reason: '同城附近频道下的评论互动或主页回访引发受访方戒备，已由对方通过社区公约入口提交反馈',
        channel: '社区公约用户反馈'
      },
      {
        type: '账号公开资料合规性举报',
        reason: '个人主页签名信息、头像或背景图被其他用户上报涉嫌包含不规范引导语义，已进入巡检队列',
        channel: '快手客户端举报中心'
      },
      {
        type: '主播粉丝团社群言论反馈',
        reason: '在粉丝群组内的互动讨论与其他成员产生意见冲突，被群内关联账号上报社群秩序治理节点',
        channel: '社区公约用户反馈'
      },
      {
        type: '高频互动触达异常提醒',
        reason: '针对单一账号历史作品连续执行点赞、评论或高频访问，被受访端按异常高频交互行为提交上报',
        channel: '快手安全中心回传'
      },
      {
        type: '素材借鉴及转发授权争议',
        reason: '日常发布或转发的片段与站内既有素材存在视觉或文案重合，收到关联方提交的原创性核验请求',
        channel: '短视频巡检同步节点'
      },
      {
        type: '公开评价及质疑言论投诉',
        reason: '针对他人作品或直播内容发表的质疑性评价引发相关方不满，按争议性言论类别被提交平台复核',
        channel: '直播合规监测通道'
      },
      {
        type: '私信富媒体素材合规反馈',
        reason: '私信会话内发送的图片或表情素材被接收方上报存在不当暗示或打扰倾向，已登记风控流水',
        channel: '私信反诈举报入口'
      },
      {
        type: '公域分发受众主观负反馈',
        reason: '内容或评论进入公域推荐池后，收到非粉丝群体提交的内容偏好排斥与社区体验投诉记录',
        channel: '快手客户端举报中心'
      }
    ]
  },
  xiaohongshu: {
    prefix: 'XHSJC',
    nodes: ['小红书社区监控节点-02', '上海内容合规节点-06', '华东风控同步节点-09', '北京原创保护节点-04', '华南审核回溯节点-03', '杭州社区巡检节点-07'],
    cases: [
      {
        type: '笔记评论区观点争议上报',
        reason: '公开笔记评论区内的讨论回复与作者或跟帖用户产生立场分歧，被按不友善互动类别提交社区复核',
        channel: '评论区合规监测接口'
      },
      {
        type: '图文笔记内容规范性反馈',
        reason: '已发布笔记的配图构图、标题措辞或正文表述被发现页浏览用户提交社区内容适切性核查工单',
        channel: '小红书笔记举报入口'
      },
      {
        type: '私信垂询及单向沟通投诉',
        reason: '通过私信发起的咨询、求购或日常交流因沟通语境差异，被接收方通过私信安全面板提交打扰反馈',
        channel: '私信安全拦截回传'
      },
      {
        type: '消费体验及评测立场争议',
        reason: '围绕商品、门店或生活体验发表的主观评价引发不同立场受众异议，被提交真实性与客观性协查',
        channel: '薯管家社区反馈通道'
      },
      {
        type: '商业推广嫌疑误判上报',
        reason: '笔记或评论回复中提及具体品牌、地点及选品信息，被社区用户按疑似未报备商业软广类别提交举报',
        channel: '评论区合规监测接口'
      },
      {
        type: '图文排版及表达同质化反馈',
        reason: '公开发布的图文排版样式、选题角度或文案结构被其他创作者发起相似度与原创合规核验申请',
        channel: '原创图文维权中心'
      },
      {
        type: '个人主页导流风险核查',
        reason: '主页简介文本、瞬间动态或身份标签被巡检用户上报疑似存在站外联络暗示，已纳入风控快照',
        channel: '薯管家社区反馈通道'
      },
      {
        type: '集中浏览及高频互动异常',
        reason: '短时段内连续访问他人主页并对多篇历史笔记执行点赞或收藏，触发被访端异常交互预警及人工上报',
        channel: '小红书安全中心回传'
      },
      {
        type: '兴趣群聊沟通秩序投诉',
        reason: '站内群聊或话题小组内的交流发言引发成员分歧，经群内用户通过社区自律通道提交秩序反馈',
        channel: '薯管家社区反馈通道'
      },
      {
        type: '话题标签相关性异议反馈',
        reason: '发布内容所挂载的热门话题标签被浏览受众认为与正文关联度不足，按标签滥用类别被提交反馈',
        channel: '小红书笔记举报入口'
      },
      {
        type: '关注关系变动关联投诉',
        reason: '互相关注、取消关注或移除粉丝操作前后产生社交摩擦，被关联账号持有人提交综合行为投诉',
        channel: '小红书安全中心回传'
      },
      {
        type: '发现页公域流量负向反馈',
        reason: '账号内容及互动痕迹在公域推荐曝光期间收到陌生受众提交的社区体验投诉，已完成后台归档',
        channel: '小红书笔记举报入口'
      }
    ]
  },
  qq: {
    prefix: 'QQJC',
    nodes: ['深圳主干安全节点-01', '华南QQ风控节点-04', '华东即时通信审计节点-06', '上海社交合规节点-03', '北京内容巡检节点-08', '成都边缘回溯节点-02'],
    cases: [
      {
        type: '私聊会话言论争议投诉',
        reason: '好友私聊或临时会话交互中存在措辞分歧内容，经会话相对方通过客户端安全面板提交人工复核申请',
        channel: 'QQ客户端会话举报入口'
      },
      {
        type: 'QQ群聊公共秩序反馈',
        reason: '多人群组聊天场景下连续发言、刷屏或讨论立场冲突，被群成员或群管理端上报秩序巡检工单',
        channel: 'QQ群安全巡检回传'
      },
      {
        type: 'QQ空间动态图文核查',
        reason: '空间公开发布的说说文案、配图或转发动态被好友关系链用户标记不适信息，已纳入空间合规留档',
        channel: 'QQ空间内容反馈通道'
      },
      {
        type: '高频消息触达打扰上报',
        reason: '短周期内单向连续发送消息、语音或触发强提醒通知，被接收端依据防骚扰策略提交触达限制反馈',
        channel: '腾讯QQ安全中心通道'
      },
      {
        type: '群文件及外部卡片转发投诉',
        reason: '会话或群聊内分享的第三方网页卡片、群文件或小程序链接被接收方上报疑似诱导点击核验',
        channel: 'QQ群安全巡检回传'
      },
      {
        type: '好友添加及来源验证异常',
        reason: '通过群聊或号码检索发起的好友验证请求触发受访账号防打扰阈值，系统已登记单向投诉信号',
        channel: '腾讯QQ安全中心通道'
      },
      {
        type: '关系链解除关联纠纷上报',
        reason: '好友关系删除或单向屏蔽操作前后存在未结沟通争议，由关联方通过安全中心补充提交历史聊天凭证',
        channel: '腾讯QQ安全中心通道'
      },
      {
        type: '个人资料卡及签名合规核查',
        reason: '公开资料卡展示的头像、昵称、个性签名或封面视觉被其他用户发起合规性复核，已完成快照归档',
        channel: '账号资料合规同步通道'
      },
      {
        type: '自定义表情及图片语义反馈',
        reason: '会话传输的自定义表情包或截图素材被交互对象标记存在语义冒犯风险，已同步至内容安全队列',
        channel: 'QQ客户端会话举报入口'
      },
      {
        type: '实时语音及视频呼叫打扰',
        reason: '发起语音通话、视频请求或群语音互动期间未获应答或沟通中断，被受叫方提交实时通信打扰反馈',
        channel: 'QQ客户端会话举报入口'
      },
      {
        type: 'QQ频道及社群互动投诉',
        reason: '在兴趣频道、游戏社群或扩列讨论区的公开发言引发其他成员异议，经社区自律入口提交记录',
        channel: 'QQ频道合规治理接口'
      },
      {
        type: '历史交互会话关联回溯',
        reason: '近期参与互动的群聊或私聊会话被纳入他人批量投诉工单的上下文核验范围，系统自动建立被动关联记录',
        channel: '腾讯QQ安全中心通道'
      }
    ]
  }
}

const LOWER = 'abcdefghjkmnpqrstuvwxyz'
const ALNUM = 'abcdefghjkmnpqrstuvwxyz23456789'
const DIGITS = '0123456789'

function rotl32(x, k) {
  return ((x << k) | (x >>> (32 - k))) >>> 0
}

function mix32(z) {
  z = (z ^ (z >>> 16)) >>> 0
  z = Math.imul(z, 0x85ebca6b) >>> 0
  z = (z ^ (z >>> 13)) >>> 0
  z = Math.imul(z, 0xc2b2ae35) >>> 0
  return (z ^ (z >>> 16)) >>> 0
}

// 确定性 128-bit xoshiro128** 伪随机数发生器（由服务端 HMAC-SHA256 密钥加盐种子初始化，同账号零漂移、离线不可预测）
function createSeededRng(seedKey, seedHex = '') {
  let s0, s1, s2, s3
  if (typeof seedHex === 'string' && /^[0-9a-f]{32,}$/i.test(seedHex)) {
    s0 = parseInt(seedHex.slice(0, 8), 16) >>> 0
    s1 = parseInt(seedHex.slice(8, 16), 16) >>> 0
    s2 = parseInt(seedHex.slice(16, 24), 16) >>> 0
    s3 = parseInt(seedHex.slice(24, 32), 16) >>> 0
    if (seedHex.length >= 64) {
      s0 = (s0 ^ parseInt(seedHex.slice(32, 40), 16)) >>> 0
      s1 = (s1 ^ parseInt(seedHex.slice(40, 48), 16)) >>> 0
      s2 = (s2 ^ parseInt(seedHex.slice(48, 56), 16)) >>> 0
      s3 = (s3 ^ parseInt(seedHex.slice(56, 64), 16)) >>> 0
    }
  } else {
    // 浏览器 DEV 预览回退路径：纯 JS 确定性哈希展开
    let h0 = 0x811c9dc5, h1 = 0x9e3779b9, h2 = 0x85ebca6b, h3 = 0xc2b2ae35
    const str = String(seedKey || '')
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i)
      h0 = Math.imul(h0 ^ ch, 0x01000193) >>> 0
      h1 = Math.imul(h1 ^ (ch + i), 0x85ebca6b) >>> 0
      h2 = Math.imul(h2 ^ (ch * 31), 0xc2b2ae35) >>> 0
      h3 = Math.imul(h3 ^ (ch ^ (i << 3)), 0x27d4eb2d) >>> 0
    }
    s0 = mix32(h0); s1 = mix32(h1); s2 = mix32(h2); s3 = mix32(h3)
  }
  if ((s0 | s1 | s2 | s3) === 0) s0 = 0x9e3779b9

  function nextU32() {
    const result = Math.imul(rotl32(Math.imul(s1, 5) >>> 0, 7), 9) >>> 0
    const t = (s1 << 9) >>> 0
    s2 ^= s0
    s3 ^= s1
    s1 ^= s2
    s0 ^= s3
    s2 ^= t
    s3 = rotl32(s3, 11)
    return result
  }

  for (let i = 0; i < 16; i++) nextU32()

  function below(max) {
    if (max <= 1) return 0
    const limit = 0x100000000 - (0x100000000 % max)
    let x = 0
    do {
      x = nextU32()
    } while (x >= limit)
    return x % max
  }

  return {
    nextU32,
    below,
    int: (min, max) => min + below(max - min + 1),
    chars: (charset, len) => {
      let s = ''
      for (let i = 0; i < len; i++) s += charset[below(charset.length)]
      return s
    }
  }
}

function pickWeightedCount(rng) {
  const totalWeight = COUNT_WEIGHTS.reduce((sum, [, w]) => sum + w, 0)
  let r = rng.below(totalWeight)
  for (const [count, w] of COUNT_WEIGHTS) {
    if (r < w) return count
    r -= w
  }
  return 3
}

function shuffle(arr, rng) {
  const copy = [...arr]
  for (let i = copy.length - 1; i > 0; i--) {
    const j = rng.below(i + 1)
    ;[copy[i], copy[j]] = [copy[j], copy[i]]
  }
  return copy
}

function pad2(n) {
  return String(n).padStart(2, '0')
}

// 统一按北京时间 (UTC+8) 格式化，消除云容器 UTC 时区偏差
const TZ_OFFSET_MS = 8 * 3600 * 1000
function toBeijingParts(ms) {
  const d = new Date(ms + TZ_OFFSET_MS)
  return {
    y: d.getUTCFullYear(),
    m: d.getUTCMonth() + 1,
    d: d.getUTCDate(),
    hh: d.getUTCHours(),
    mm: d.getUTCMinutes(),
    ss: d.getUTCSeconds()
  }
}

function formatDateTime(ms) {
  const p = toBeijingParts(ms)
  return `${p.y}-${pad2(p.m)}-${pad2(p.d)} ${pad2(p.hh)}:${pad2(p.mm)}:${pad2(p.ss)}`
}

function formatTimeCode(ms) {
  const p = toBeijingParts(ms)
  return `${pad2(p.hh)}${pad2(p.mm)}${pad2(p.ss)}`
}

// 稳定时间锚点：默认锁定当前北京时间当月 1 日 00:00:00，确保同账号反复查询/容器重启后时间戳毫秒级零漂移且永不出现未来时间
function resolveStableAnchorMs(anchorMs) {
  if (Number.isFinite(anchorMs) && anchorMs > 0) return anchorMs
  const nowBj = new Date(Date.now() + TZ_OFFSET_MS)
  return Date.UTC(nowBj.getUTCFullYear(), nowBj.getUTCMonth(), 1, 0, 0, 0) - TZ_OFFSET_MS
}

// 生成确定性且高可信度的各平台脱敏举报人 ID（中间固定 8–10 个 * 强遮挡，仅保留极短随机首尾）
function makeMaskedReporter(platform, rng) {
  const stars = '*'.repeat(rng.int(8, 10))
  const mode = rng.below(3)

  if (platform === 'wechat') {
    if (mode === 0) return `wxid_${rng.chars(ALNUM, 1)}${stars}${rng.chars(ALNUM, 2)}`
    if (mode === 1) return `${rng.chars(LOWER, 2)}_${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars(LOWER, 2)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(ALNUM, 2)}`
  }
  if (platform === 'qq') {
    if (mode === 0) return `${rng.chars('123456789', 1)}${stars}${rng.chars(DIGITS, 2)}`
    if (mode === 1) return `qq_${rng.chars('123456789', 1)}${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 1)}`
  }
  if (platform === 'douyin') {
    if (mode === 0) return `dy${rng.chars(ALNUM, 1)}${stars}${rng.chars(DIGITS, 2)}`
    if (mode === 1) return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars(LOWER, 2)}${stars}${rng.chars(DIGITS, 2)}`
  }
  if (platform === 'kuaishou') {
    if (mode === 0) return `ks${rng.chars(ALNUM, 1)}${stars}${rng.chars(DIGITS, 2)}`
    if (mode === 1) return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars(LOWER, 2)}_${stars}${rng.chars(ALNUM, 2)}`
  }
  // xiaohongshu
  if (mode === 0) return `xhs_${rng.chars(ALNUM, 1)}${stars}${rng.chars(DIGITS, 2)}`
  if (mode === 1) return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 2)}`
  return `${rng.chars(LOWER, 2)}${stars}${rng.chars(ALNUM, 2)}`
}

export function generateReportRecords(platform, account, { seedHex = '', anchorMs } = {}) {
  const cleanAccount = String(account || '').trim()
  const normAccount = cleanAccount.toLowerCase()
  const rng = createSeededRng(`${platform}:${normAccount}`, seedHex)

  const count = pickWeightedCount(rng)
  if (count === 0) return []

  const dict = PLATFORM_DICT[platform] || PLATFORM_DICT.wechat
  const pickedCases = shuffle(dict.cases, rng).slice(0, count)
  const nodes = shuffle(dict.nodes, rng)

  const baseAnchor = resolveStableAnchorMs(anchorMs)
  let accMs = rng.int(18, 960) * 60 * 1000 + rng.int(3, 57) * 1000
  const timestamps = Array.from({ length: count }, () => {
    const cur = baseAnchor - accMs
    accMs += rng.int(8, 84) * 3600 * 1000 + rng.int(17, 3583) * 1000
    return cur
  })

  // 返回严格按时间倒序（最新在前、最旧在后），且 recordNo 流水号按发生时间先后递增（001 最早 -> 00N 最新）
  return timestamps.map((ts, i) => {
    const chronoSeq = String(count - i).padStart(3, '0')
    const tail = String(rng.int(1000, 9999))
    const item = pickedCases[i]
    const stableId = `${platform}-${rng.nextU32().toString(36)}-${chronoSeq}`
    return {
      id: stableId,
      time: formatDateTime(ts),
      status: STATUS_TAGS[rng.below(STATUS_TAGS.length)],
      account: cleanAccount,
      reporter: makeMaskedReporter(platform, rng),
      type: item.type,
      reason: item.reason,
      node: nodes[i % nodes.length],
      channel: item.channel,
      recordNo: `${dict.prefix}-${formatTimeCode(ts)}-${chronoSeq}-${tail}`
    }
  })
}
