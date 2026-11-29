/** 工作台的记录、分页结果与操作回执。 */

export type EntryRow = {
  id: number
  status: string
  pending: boolean
  abnormal: boolean
  [field: string]: string | number | boolean
}

export type ModuleMeta = {
  key: string
  name: string
  entity: string
  desc: string
  fields: string[]
  statuses: string[]
  actions: string[]
  actionTargets: Record<string, string>
  hold?: { action: string; source: string; match_field: string; source_status: string; message: string } | null
  metrics: string[]
  // 由领域服务回填的派生字段（空窗单、趋势依据、待补资料项等）。
  derived?: string[]
  // 动作前需要填写的业务参数。
  actionInputs?: { field: string; label: string; type?: 'text' | 'checkbox' }[]
}

export type PageResult = {
  items: EntryRow[]
  total: number
  page: number
  size: number
}

export type ActionResult = {
  ok: boolean
  message: string
  entry?: EntryRow
}

export type TrendGapView = {
  ok: boolean
  entry_id: number
  status: string
  sheet?: { id?: number; status?: string; [field: string]: unknown } | null
  sheet_status?: string
  can_issue: boolean
  issuance_path: string
  message: string
  changes?: string[]
  next_actions: { action: string; method: string; path: string; description: string }[]
}

export type OverviewResult = {
  cards: { label: string; value: number }[]
  modules: { name: string; created: number; pending: number; abnormal: number }[]
}
