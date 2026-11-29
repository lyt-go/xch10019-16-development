<template>
  <section class="page" :data-module="meta.key">
    <header class="page-head">
      <div>
        <h2>{{ meta.name }}</h2>
        <p class="page-desc">{{ meta.desc }}</p>
      </div>
      <div class="page-actions">
        <button class="btn primary" data-testid="open-create" type="button" @click="openCreate">
          登记{{ meta.entity }}
        </button>
        <button class="btn" data-testid="export" type="button" @click="exportRows">
          导出{{ meta.name }}清单
        </button>
      </div>
    </header>

    <div class="stat-row">
      <article v-for="item in stats" :key="item.label" class="stat-card">
        <span class="stat-label">{{ item.label }}</span>
        <strong class="stat-value">{{ item.value }}</strong>
      </article>
    </div>

    <p class="status-legend">
      <span v-for="item in statusSummary" :key="item.status" class="legend-item">
        {{ item.status }}：{{ item.count }}
      </span>
    </p>

    <form class="filter-bar" @submit.prevent="reload">
      <label v-for="field in filterFields" :key="field" class="filter-item">
        <span>{{ field }}</span>
        <input v-model="filters[field]" :data-testid="`filter-${field}`" :placeholder="`按${field}检索`" />
      </label>
      <button class="btn" data-testid="query" type="submit">查询</button>
      <button class="btn ghost" data-testid="reset" type="button" @click="resetFilters">重置条件</button>
    </form>

    <form v-if="meta.actionInputs?.length" class="action-params" data-testid="action-params" @submit.prevent>
      <strong>动作参数</strong>
      <label v-for="input in meta.actionInputs" :key="input.field" class="filter-item">
        <span>{{ input.label }}</span>
        <input
          v-if="input.type === 'checkbox'"
          v-model="actionValues[input.field]"
          type="checkbox"
          :data-testid="`action-value-${input.field}`"
        />
        <input v-else v-model="actionValues[input.field]" :data-testid="`action-value-${input.field}`" />
      </label>
      <span class="hint">动作会把这些值一并提交给后端；留空表示沿用已有空窗单。</span>
    </form>

    <div class="table-scroll"><table class="data-table">
      <thead>
        <tr>
          <th v-for="column in meta.fields" :key="column">{{ column }}</th>
          <th v-for="column in meta.derived ?? []" :key="`derived-${column}`">{{ column }}</th>
          <th>当前状态</th>
          <th>可执行动作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in rows" :key="String(row.id)" :data-testid="`row-${row.id}`" :data-status="String(row.status)">
          <td v-for="column in meta.fields" :key="column">{{ display(row[column]) }}</td>
          <td v-for="column in meta.derived ?? []" :key="`derived-${column}`">{{ display(row[column]) }}</td>
          <td>{{ row.status }}</td>
          <td class="row-actions">
            <button
              v-for="action in meta.actions"
              :key="action"
              class="link"
              type="button"
              :data-testid="`action-${row.id}-${action}`"
              @click="runAction(action, row)"
            >
              {{ action }}
            </button>
            <button
              v-if="meta.key === 'threat_assessment'"
              class="link"
              type="button"
              :data-testid="`trend-gap-${row.id}`"
              @click="openTrendGap(row)"
            >
              趋势空窗单
            </button>
          </td>
        </tr>
        <tr v-if="!rows.length">
          <td :colspan="meta.fields.length + (meta.derived?.length ?? 0) + 2" class="empty-state">
            暂无{{ meta.name }}数据，可先登记{{ meta.entity }}
          </td>
        </tr>
      </tbody>
    </table></div>

    <div v-if="trendGap" class="trend-panel" data-testid="trend-gap-panel">
      <header class="trend-panel-head">
        <h3>趋势资料空窗单 · 评估报告 {{ trendGap.entry_id }}</h3>
        <button class="btn ghost" type="button" @click="trendGap = null">收起</button>
      </header>
      <p class="trend-message" data-testid="trend-gap-message">{{ trendGap.message }}</p>
      <p class="status-legend">
        <span>空窗单：{{ trendGap.sheet?.id ?? '—' }}</span>
        <span>状态：{{ trendGap.sheet_status ?? '—' }}</span>
        <span>签发路径：{{ trendGap.issuance_path }}</span>
        <span>可继续签发：{{ trendGap.can_issue ? '是' : '否' }}</span>
      </p>
      <p v-if="trendGap.changes?.length" class="error-text" data-testid="trend-gap-changes">
        补报后变化：{{ trendGap.changes.join('；') }}
      </p>
      <ul class="next-actions">
        <li v-for="item in trendGap.next_actions" :key="item.action" :data-testid="`next-action-${item.action}`">
          <strong>{{ item.action }}</strong>
          <span>{{ item.description }}（{{ item.method }} {{ item.path }}）</span>
        </li>
      </ul>
    </div>

    <div v-if="showCreate" class="modal-backdrop" data-testid="create-modal">
      <form class="modal" @submit.prevent="submitCreate">
        <h3>登记{{ meta.entity }}</h3>
        <label v-for="field in meta.fields" :key="field" class="create-field">
          <span>{{ field }}</span>
          <input v-model="createValues[field]" :data-testid="`create-${field}`" :required="meta.fields.slice(0, 3).includes(field)" />
        </label>
        <div class="page-actions">
          <button class="btn" type="button" @click="showCreate = false">取消</button>
          <button class="btn primary" data-testid="submit-create" type="submit" :disabled="creating">
            {{ creating ? '提交中…' : '确认登记' }}
          </button>
        </div>
      </form>
    </div>

    <footer class="page-foot">
      <span>共 {{ total }} 条{{ meta.name }}记录</span>
      <span v-if="errorMessage" class="error-text">{{ errorMessage }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import {
  createEntry,
  downloadEntries,
  listEntries,
  loadAssessmentTrendGap,
  moduleMeta,
  runAction as applyAction,
} from '@/api/backend-service'
import type { EntryRow, TrendGapView } from '@/data/types'

const props = defineProps<{ moduleKey: string }>()
const meta = moduleMeta(props.moduleKey)
const rows = ref<EntryRow[]>([])
const total = ref(0)
const errorMessage = ref('')
const filters = ref<Record<string, string>>({})
const filterFields = meta.fields.slice(0, 3)
const showCreate = ref(false)
const creating = ref(false)
const createValues = ref<Record<string, string>>({})
const actionValues = ref<Record<string, string | boolean>>({})
const trendGap = ref<TrendGapView | null>(null)
const stats = computed(() => [
  { label: meta.metrics[0], value: total.value },
  { label: meta.metrics[1], value: rows.value.filter((row) => row.status === meta.statuses[1]).length },
  {
    label: meta.metrics[2],
    value: rows.value.filter((row) => row.status === (meta.statuses.includes('已确认') ? '已确认' : meta.statuses[meta.statuses.length - 1])).length,
  },
])
const statusSummary = computed(() =>
  meta.statuses.map((status) => ({
    status,
    count: rows.value.filter((row) => String(row.status) === status).length,
  })),
)

function resetFilters() {
  filters.value = {}
  void reload()
}

async function exportRows() {
  errorMessage.value = ''
  try {
    await downloadEntries(meta.key, filters.value)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '导出失败'
  }
}

function openCreate() {
  createValues.value = Object.fromEntries(meta.fields.map((field) => [field, '']))
  errorMessage.value = ''
  showCreate.value = true
}

async function submitCreate() {
  creating.value = true
  errorMessage.value = ''
  try {
    const result = await createEntry(meta.key, createValues.value)
    if (!result.ok) throw new Error(result.message)
    showCreate.value = false
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '登记失败'
  } finally {
    creating.value = false
  }
}

function display(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === 'object' && item ? `${item.周期 ?? ''}${item.结果 ?? ''}` : String(item)))
      .join('、')
  }
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

function actionPayload(): Record<string, unknown> {
  const payload: Record<string, unknown> = {}
  for (const [field, value] of Object.entries(actionValues.value)) {
    if (typeof value === 'boolean') {
      if (value) payload[field] = true
    } else if (value.trim()) {
      payload[field] = value.trim()
    }
  }
  return payload
}

async function runAction(action: string, row: EntryRow) {
  errorMessage.value = ''
  try {
    const result = await applyAction(meta.key, Number(row.id), action, actionPayload())
    if (!result.ok) throw new Error(result.message)
    await reload()
    if (meta.key === 'threat_assessment') {
      trendGap.value = await loadAssessmentTrendGap(Number(row.id))
    }
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '操作失败'
  }
}

async function openTrendGap(row: EntryRow) {
  errorMessage.value = ''
  try {
    trendGap.value = await loadAssessmentTrendGap(Number(row.id))
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '趋势资料空窗单读取失败'
  }
}

let requestNumber = 0
async function reload() {
  const current = ++requestNumber
  errorMessage.value = ''
  try {
    const payload = await listEntries(meta.key, filters.value)
    if (current !== requestNumber) return
    rows.value = payload.items
    total.value = payload.total
  } catch (error) {
    if (current === requestNumber) errorMessage.value = error instanceof Error ? error.message : '业务列表读取失败'
  }
}

onMounted(reload)
</script>
