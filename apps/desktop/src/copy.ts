/**
 * Every rendered string of the application, in one place.
 *
 * The product ships one language only, so this is not an i18n framework: it is
 * a single reviewable table. Components import from here instead of inlining
 * literals, which keeps the wording consistent across the sign-in form, the
 * binding panel, the chat surface and the outcome badges.
 *
 * Main surfaces stay terse: a control says what it does, a status says what
 * happened, and a warning says only what the user must know before proceeding.
 * Longer explanations live next to the thing they explain, not in a separate
 * panel.
 *
 * Identifiers, comments and log messages stay in their source language; only
 * what the user reads lives here.
 */

export const appCopy = {
  restoring: '正在恢复会话…',
} as const

export const settingsCopy = {
  title: '设置',
  back: '返回',
  categoriesLabel: '设置分类',
  general: '通用',
  appearance: '外观',
  connection: 'Modern RTX Server',
  endpoint: '服务器地址',
  placeholder: 'https://modern-rtx.example.com',
  apply: '应用',
  signedInEndpoint: '退出登录后可切换服务器。',
  account: '账号',
  development: '开发模拟',
} as const

export const devMockCopy = {
  indicator: 'DEV MOCK',
  groupMessage: '消息与连接',
  groupDirectory: '目录',
  groupFaults: '故障模拟',
  banner: '开发模拟环境：仅固定合成账号与目录，不连接任何 RTX 服务器。',
  title: '以合成账号登录',
  accountLabel: '合成账号',
  signIn: '进入模拟环境',
  signingIn: '正在登录…',
  peerLabel: '模拟对端',
  textLabel: '模拟文本',
  injectText: '注入文本',
  injectImage: '注入图片',
  injectFile: '注入文件',
  connected: '模拟已连接',
  disconnected: '模拟已断开',
  connect: '模拟连线',
  disconnect: '模拟断线',
  injected: '已注入',
  injectFailed: '注入失败',
  connectionFailed: '连接状态切换失败',
  directoryLabel: '目录场景',
  directoryMembers: '成员数',
  directoryDepartments: '部门数',
  directoryApply: '应用并同步',
  directoryApplied: '目录场景已应用',
  directoryFailed: '目录场景应用失败',
  faultLabel: '模拟故障',
  faultApply: '应用故障',
  faultApplied: '故障已排队：下一次经模拟对端发送时生效',
  faultFailed: '故障设置失败',
  faults: {
    none: '无',
    refused_receipt: '拒绝回执',
    reply_timeout: '回复超时',
    forced_close: '强制断开',
  },
  attachmentFaultLabel: '附件故障',
  attachmentFaultApply: '应用附件故障',
  attachmentFaultApplied: '附件故障已排队：下一次上传或下载到达模拟文件服务时生效',
  attachmentFaultFailed: '附件故障设置失败',
  attachmentFaults: {
    none: '无',
    upload_refused: '上传被拒绝',
    upload_drop: '上传连接中断',
    download_refused: '下载被拒绝',
    download_truncate: '下载中断',
    download_size_mismatch: '下载大小不符',
    download_delay: '下载延迟',
  },
  receiptScope:
    '本环境中的「服务器已接受」只表示本机模拟对端收到了帧；「已收到」只表示解析了本机合成的入站帧。二者都不代表真实 RTX 送达。',
  directoryScenarios: {
    seeded: '正常',
    empty: '空目录',
    refused: '拒绝',
    truncated: '中断',
    delayed: '延迟',
  },
  scope: '仅限合成账号互发；不连接真实 RTX 服务器，目录由本机模拟对端提供。',
} as const

export const loginCopy = {
  title: '使用 RTX 账号登录',
  accountLabel: 'RTX 账号',
  accountPlaceholder: '账号名',
  passwordLabel: 'RTX 口令',
  signingIn: '正在登录…',
  submit: '登录',
  errorTitle: '登录失败',
} as const

export const chatCopy = {
  connected: '已连接',
  connecting: '正在连接…',
  offline: '离线',
  error: '出错',
  idle: '空闲',
  reconnecting: '正在重新连接…',
  connectionError: '连接出错',
  signOut: '退出登录',
  accessRevoked: '账号已在别处退出登录。',
  selectContact: '选择一个联系人',
  sidebarViewsLabel: '侧栏视图',
  sidebarTabChats: '聊天',
  sidebarTabContacts: '联系人',
  contactsViewsLabel: '联系人来源',
  contactsViewDirectory: '组织通讯录',
  contactsViewSaved: '其他联系人',
  recentChats: '最近聊天',
  rtxContacts: '最近联系人',
  myContacts: '我的联系人',
  directoryTitle: 'RTX 组织通讯录',
  directorySearchPlaceholder: '搜索账号或姓名',
  directorySearchLabel: '搜索组织通讯录',
  directoryRefresh: '刷新',
  directoryRefreshPending: '正在同步，请稍候',
  directoryLoadMore: '加载更多',
  directoryEmpty: '通讯录暂无条目。',
  directoryNoResults: '没有匹配的账号或姓名。',
  directoryStatusSyncing: '正在同步',
  directoryStatusFailed: '同步失败',
  directoryHintSyncing: '完成后自动更新',
  directoryHintFailed: '可稍后刷新重试',
  directoryReadOnly: '只读的 RTX 组织通讯录',
  directoryLoadError: '无法读取通讯录，请重试。',
  directoryCount: (count: number): string => `（${count}）`,
  conversationsEmpty: '还没有聊天。',
  contactsEmpty: '还没有联系人。',
  noHistory: '还没有历史消息。',
  legacyGatewayBadge: '旧服务器',
  rtxDisconnected: 'RTX 未连接，暂时无法收发消息',
  rtxRelogin: '重新登录',
  problemTitle: '出现问题',
  catchUpTitle: '无法刷新消息',
  retry: '重试',
  addContact: '添加联系人',
  addContactTitle: '添加联系人',
  contactNameLabel: 'RTX 账号',
  contactNamePlaceholder: '账号名',
  contactRemarkLabel: '备注（可选）',
  contactRemarkPlaceholder: '给自己看的名字',
  contactSubmit: '添加',
  cancel: '取消',
  rowActions: '更多操作',
  rowActionsFor: (name: string): string => `${name} 的更多操作`,
  editRemark: '编辑备注',
  deleteContact: '删除联系人',
  deleteConversation: '删除对话',
  expandRtxContacts: '展开最近联系人',
  collapseRtxContacts: '收起最近联系人',
  rtxContactsCount: (count: number): string => `（${count}）`,
  confirmDeleteContact: '将删除该联系人，聊天记录保留。',
  confirmDeleteConversation: '将删除与该联系人的聊天记录，对方不受影响。',
  confirmDelete: '删除',
  saveRemark: '保存',
} as const

export const composerCopy = {
  placeholder: '输入消息',
  send: '发送',
  image: '图片',
  imageSelected: '已选择图片',
  removeImage: '移除图片',
  removeFile: '移除文件',
  imageTooLarge: '图片不能超过 8 MB。',
  imageUnsupported: '仅支持 PNG、JPEG、GIF 或 WebP 图片。',
  imageReadFailed: '无法读取所选图片。',
  imageAlreadySelected: '已附带一张图片，发送或移除后再粘贴。',
  sendTargetChanged: '会话已切换，内容没有发送。请回到原会话后再试。',
  pastedImage: '剪贴板图片',
  rtxDisconnected: 'RTX 未连接，暂时无法发送消息。',
  file: '文件',
  fileSelected: '已选择文件',
  fileTooLarge: '文件不能超过 16 MB。',
  fileEmpty: '不能发送空文件。',
  fileNameTooLong: '文件名不能超过 127 个字符（按 UTF-16 计），请改名后再试。',
  fileReadFailed: '无法读取所选文件。',
  fileAlreadySelected: '一次只能发送一个附件，发送或移除后再选。',
} as const

export const messageListCopy = {
  failed: '发送失败',
  pending: '发送中…',
  retry: '重试',
  imageLoading: '图片加载中…',
  imageAlt: '图片消息',
  imageOpen: '查看大图',
  lightboxTitle: '图片预览',
  lightboxClose: '关闭预览',
  pendingImage: '图片',
  pendingFile: '文件',
  downloadFile: (name: string): string => `下载 ${name}`,
  downloadingFile: (name: string): string => `正在下载 ${name}`,
  downloadFailed: '下载失败',
  fileSize: (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  },
} as const

export const themeCopy = {
  label: '主题',
  light: '浅色',
  dark: '深色',
  system: '跟随系统',
} as const

export const outcomeCopy = {
  routeNative: '本服务内',
  routeLegacy: '旧服务器',
  gatewayUnavailable: '网关不可用',
  unreachable: '服务器不可达',
  connectionLost: '连接已断开',
  notEncodable: '无法发送',
  accepted: '服务器已接受',
  refused: '发送被拒绝',
  preludeRefused: '连接前校验被拒绝',
  imageUploadFailed: '图片上传失败',
  fileUploadFailed: '文件上传失败',
  pending: '结果未知',
  unrecognisedReply: '回应无法识别',
  replyTimeout: '等待回应超时',
  received: '已收到',
  deliveryNotImplemented: '未发送（旧记录）',
  simulated: '模拟回执',
  acceptedHint: '只表示旧服务器接受了这条消息，不代表对方收到或读过。',
  pendingHint: '服务器已保存这条消息，但网关结果未能落盘；它可能已经发出，不会自动重发。',
} as const

export const errorCopy = {
  unknown: '未知错误',
  sessionExpired: '会话已过期，请重新登录。',
  accessRevoked: '账号已在别处退出登录，请重新登录。',
  logoutFailed: '服务器没有确认退出登录，本机仍保持登录。',
  logoutRaced: '已在别处重新登录；本机会话已失效。',
  notConnected: '尚未连接',
  rtxDisconnected: 'RTX 未连接，消息未发送。',
  contactReadOnly: '这个联系人来自 RTX 往来，不能在这里修改或删除。',
  contactExists: '这个账号已经在 RTX 联系人里了。',
  capabilityUnavailable: (label: string): string => `${label} 不可用`,
  serverRequestFailed: (code: string, status: number): string =>
    `服务器无法完成请求（${code}，${status}）。`,
  serverRequestFailedPlain: '服务器无法完成请求。',
  signInInvalid: '服务器认为登录信息无效，请检查账号和口令。',
  signInRejected: 'RTX 服务器拒绝了这个 RTX 账号或口令。',
  signInConflict: '该 RTX 账号已在另一个 web 账号登录。',
  signInUnreachable: '本服务无法连接 RTX 服务器。',
  passwordAscii: '口令只能包含 ASCII 字符。',
  passwordTooLong: (max: number): string => `口令最多 ${max} 个字符。`,
  passwordRequired: '请输入 RTX 口令。',
  accountRequired: '请输入 RTX 账号。',
} as const
