# 野生动物追踪与研究系统

生态学家、野外考察队员和数据分析师共同追踪野生动物活动轨迹，记录行为观测数据，分析种群迁徙规律后按研究周期汇总报告。

界面使用 Vue 3 + Vite + TypeScript，服务使用 FastAPI（Python）。
两边各自独立启动，前端 dev server 已关掉自动打开页面，启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/data/modules.ts              18个业务模块配置
│   ├── src/api/              统一请求封装
│   └── vite.config.ts        dev server 配置（open: false）
├── backend/                  FastAPI（Python） 后端
│   ├── app/routers/resource.py  通用查询/导出/登记/动作接口
│   ├── app/services/<key>.py    每个模块独立领域逻辑
│   ├── app/services/base.py     共享服务骨架
│   └── app/store.py          内存数据仓库与示例数据
├── .gitignore
└── docker-compose.yml
```

## 启动

### 后端

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./run.sh
```

健康检查：`curl http://127.0.0.1:8000/api/health`

### 前端

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，
需要自己访问。`/api` 由 vite 代理到后端 `http://127.0.0.1:8000`。

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 物种登记 | `species_register` | 物种档案 | 物种名称、保护等级、分布区域 |
| 追踪设备 | `tracking_device` | 设备档案 | 设备编号、设备类型、佩戴对象 |
| 位置记录 | `location_record` | 位置数据 | 设备编号、经纬度、海拔高度 |
| 行为观测 | `behavior_observe` | 观测记录 | 观测对象、行为类型、起止时间 |
| 栖息地调查 | `habitat_survey` | 调查数据 | 调查区域、植被类型、水源距离 |
| 种群普查 | `population_census` | 普查记录 | 普查区域、目标物种、调查方法 |
| 趋势资料空窗单 | `population_census` 派生 | 空窗单 | 目标物种、普查区域、调查方法、周期结果 |
| 迁徙路线 | `migration_track` | 迁徙路径 | 追踪个体、起点区域、途经区域 |
| 救护记录 | `rescue_record` | 救护档案 | 救护对象、发现地点、伤病情況 |
| 遗传样本 | `genetic_sample` | 样本档案 | 样本编号、来源个体、样本类型 |
| 巡护记录 | `patrol_record` | 巡护日志 | 巡护路线、巡护人员、发现情况 |
| 影像档案 | `photo_archive` | 影像记录 | 拍摄对象、拍摄地点、影像类型 |
| 研究成果 | `research_output` | 研究产出 | 成果标题、研究主题、作者团队 |
| 威胁评估 | `threat_assessment` | 评估报告 | 评估对象、威胁类别、威胁程度 |
| 装备管理 | `equipment_mgmt` | 装备档案 | 装备名称、装备类型、购入日期 |
| 公众宣教 | `public_education` | 宣教资料 | 资料名称、宣教主题、目标受众 |
| 合作项目 | `cooperation_project` | 项目档案 | 项目名称、合作机构、项目周期 |
| 数据分析 | `data_analysis` | 分析记录 | 分析主题、数据来源、分析方法 |
| 年度总结 | `annual_summary` | 总结报告 | 报告年份、覆盖物种、主要发现 |

## 约定

- 全部模块共享`frontend/src/views/WorkbenchView.vue|tsx`和一套资源路由。
- 各模块的校验和状态流转位于对应的服务文件中。
- 列表接口统一返回 `{ items, total, page, size }`，动作接口统一返回 `{ ok, message }`。
- 状态流转只允许在 `app/services` 里改，路由层不做业务判断。

## 趋势资料空窗单

威胁评估签发前需要先判断某物种的普查趋势有没有资料空窗。空窗单由种群普查记录派生，
数据存放在 `trend_gap_sheet`，业务逻辑在 `app/services/trend.py`：

- 每个周期只能落成四种结果之一：`已覆盖`（有可用计数）、`零目击`（明确 0 只）、
  `无记录`（周期内没有同归属记录，或计数留空）、`日期非法`（日期缺失/无法解析）。
  空白与 0 只严格区分；日期非法的记录不计为已覆盖。
- 只比较同一「目标物种 + 普查区域 + 调查方法」下的记录；判为需重查的记录作废。
  普查日期必须落在查证区间内，区间外的记录不参与覆盖判断。
- 历史评估的手填字段（含威胁程度）不会被覆盖，也不会自动补出空窗单。

接口：

```text
POST /api/population_census/trend-gaps       生成空窗单
GET  /api/population_census/trend-gaps/{id}  读取空窗单与最新重算
GET  /api/threat_assessment/{id}/trend-gap   读取报告关联空窗单与后续入口
POST /api/threat_assessment/{id}/actions     动作可带 values：资料不足、空窗单id
```

签发时后端会按空窗单原口径重算。若签发期间补报了确认普查并改变了周期结果，
签发会被拒绝并返回「需重做趋势判定」，后续入口见 `next_actions`；
`GET /api/threat_assessment/{id}/trend-gap` 的 `can_issue` 会变为 `false`。
巡护交接按请求里实际采用的 `查证开始`/`查证结束` 生成 `待补资料项`，
只有区间内资料齐全时才返回 `下降已由计数证实`。周期内没有记录的 `无记录`、
记录存在但计数留空的 `无记录`、日期缺失或无法解析的 `日期非法` 是三种不同结果；
`目击数量 = 0` 才记为 `零目击`，空白永远不当 0 只处理。
