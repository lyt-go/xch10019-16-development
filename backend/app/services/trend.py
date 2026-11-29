"""趋势资料空窗判定：从种群普查记录生成空窗单，供威胁签发和巡护交接复用。

判定口径：
- 只采用同一「目标物种 + 普查区域 + 调查方法」归属下的普查记录；
- 默认只把「已确认」的普查视为可用资料；
- 普查周期内没有任何可用记录 -> 无记录；
- 有可用记录且目击数量明确为 0 -> 零目击（零是数据，不是缺数据）；
- 普查日期缺失或无法解析、且无法据此判断所在周期 -> 日期非法；
- 日期非法或落在查证区间之外的记录，一律不得计为「已覆盖」。
"""
from __future__ import annotations

import calendar
import re
from datetime import date, datetime
from typing import Any, Iterable

from app.store import store

MODULE = "trend_gap_sheet"

RESULT_COVERED = "已覆盖"
RESULT_ZERO = "零目击"
RESULT_NO_RECORD = "无记录"
RESULT_INVALID_DATE = "日期非法"
GAP_RESULTS = (RESULT_NO_RECORD, RESULT_INVALID_DATE)
VALID_RESULTS = (RESULT_COVERED, RESULT_ZERO)

PERIOD_RE = re.compile(r"^(\d{4})-(\d{1,2})$")
DATE_PREFIX_RE = re.compile(r"^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})")
MONTH_PREFIX_RE = re.compile(r"^(\d{4})[-/.](\d{1,2})")


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _same(left: Any, right: Any) -> bool:
    return _text(left).casefold() == _text(right).casefold()


def normalize_period(value: Any) -> str | None:
    """把 2026-11 / 2026-11-30 / 2026-11-01 统一成 2026-11。"""
    text = _text(value)
    match = PERIOD_RE.match(text)
    if match:
        year, month = int(match.group(1)), int(match.group(2))
        if 1 <= month <= 12:
            return f"{year:04d}-{month:02d}"
        return None
    match = DATE_PREFIX_RE.match(text)
    if match:
        year, month = int(match.group(1)), int(match.group(2))
        if 1 <= month <= 12:
            return f"{year:04d}-{month:02d}"
    return None


def parse_date(value: Any) -> date | None:
    """解析普查日期；缺失、格式错误或日历上不存在的日期都返回 None。"""
    text = _text(value)
    if not text:
        return None
    normalized = text.replace("年", "-").replace("月", "-").replace("日", "")
    match = DATE_PREFIX_RE.match(normalized)
    if not match:
        return None
    year, month, day = (int(part) for part in match.groups())
    try:
        return date(year, month, day)
    except ValueError:
        return None


def _month_key(value: date) -> str:
    return f"{value.year:04d}-{value.month:02d}"


def _period_bounds(period: str) -> tuple[date, date]:
    year, month = (int(part) for part in period.split("-"))
    return date(year, month, 1), date(year, month, calendar.monthrange(year, month)[1])


def month_span(start: str, end: str) -> list[str]:
    first = normalize_period(start)
    last = normalize_period(end)
    if not first or not last:
        return []
    first_year, first_month = (int(part) for part in first.split("-"))
    last_year, last_month = (int(part) for part in last.split("-"))
    periods: list[str] = []
    year, month = first_year, first_month
    while (year, month) <= (last_year, last_month):
        periods.append(f"{year:04d}-{month:02d}")
        month += 1
        if month > 12:
            year, month = year + 1, 1
    return periods


def period_start(period: str) -> date | None:
    normalized = normalize_period(period)
    if not normalized:
        return None
    return _period_bounds(normalized)[0]


def period_end(period: str) -> date | None:
    normalized = normalize_period(period)
    if not normalized:
        return None
    return _period_bounds(normalized)[1]


def split_periods(value: Any) -> list[str]:
    """把 ["2026-11"]、["2026-11-30"]、'2026-11,2026-12' 统一成周期列表。"""
    if value is None:
        return []
    if isinstance(value, str):
        parts: list[Any] = [part for part in re.split(r"[,，;；\s]+", value) if part]
    elif isinstance(value, Iterable) and not isinstance(value, (bytes, dict)):
        parts = list(value)
    else:
        parts = [value]
    normalized = [normalize_period(item) for item in parts]
    return sorted({item for item in normalized if item})



def parse_count(value: Any) -> int | float | None:
    """目击数量：空值表示计数缺失，不能当成 0。"""
    text = _text(value)
    if not text:
        return None
    cleaned = text.replace("只", "").replace("头", "").replace(",", "").strip()
    if not re.fullmatch(r"-?\d+(?:\.\d+)?", cleaned):
        return None
    number = float(cleaned)
    return int(number) if number.is_integer() else number


def _scope_from(values: dict[str, Any], entry: dict[str, Any] | None = None) -> dict[str, str]:
    entry = entry or {}

    def pick(*keys: str) -> str:
        for key in keys:
            for source in (values, entry):
                text = _text(source.get(key))
                if text:
                    return text
        return ""

    species = pick("目标物种", "target_species", "species")
    if not species:
        species = pick("评估对象")
    return {
        "目标物种": species,
        "普查区域": pick("普查区域", "survey_area", "area", "影响范围"),
        "调查方法": pick("调查方法", "method", "survey_method"),
    }


def _interval_from(values: dict[str, Any], entry: dict[str, Any], periods: list[str]) -> tuple[date | None, date | None]:
    start = parse_date(values.get("查证开始") or values.get("start") or values.get("period_start")
                       or entry.get("查证开始"))
    end = parse_date(values.get("查证结束") or values.get("end") or values.get("period_end")
                     or entry.get("查证结束"))
    if periods:
        first_start, _ = _period_bounds(periods[0])
        _, last_end = _period_bounds(periods[-1])
        start = start or first_start
        end = end or last_end
    return start, end


def _periods_from(values: dict[str, Any], entry: dict[str, Any]) -> list[str]:
    raw = values.get("periods") or values.get("周期") or entry.get("周期")
    periods = split_periods(raw)
    if periods:
        return periods
    start = values.get("period_start") or values.get("start") or values.get("查证开始") or entry.get("查证开始")
    end = values.get("period_end") or values.get("end") or values.get("查证结束") or entry.get("查证结束")
    return month_span(start, end) if start and end else []


def _supplies_count(row: dict[str, Any], confirmed_only: bool) -> bool:
    """能否作为计数依据：待普查尚未执行、需重查已作废，都不能算已覆盖。"""
    status = _text(row.get("status"))
    if status in ("待普查", "需重查", ""):
        return False
    if confirmed_only and status != "已确认":
        return False
    return True


def analyze(
    *,
    scope: dict[str, str],
    periods: list[str],
    start: date | None,
    end: date | None,
    confirmed_only: bool = False,
    allow_blank_scope: bool = False,
) -> dict[str, Any]:
    """按归属和有效区间分析每个周期的普查资料状态。"""
    rows = list(store.rows("population_census"))
    valid_rows: list[dict[str, Any]] = []
    invalid_rows: list[dict[str, Any]] = []
    ignored: list[dict[str, Any]] = []

    for row in rows:
        if scope.get("目标物种") and not _same(row.get("目标物种"), scope["目标物种"]):
            ignored.append({"普查id": row.get("id"), "原因": "目标物种不符"})
            continue
        if scope.get("普查区域") and not _same(row.get("普查区域"), scope["普查区域"]):
            ignored.append({"普查id": row.get("id"), "原因": "普查区域不符"})
            continue
        if scope.get("调查方法") and not _same(row.get("调查方法"), scope["调查方法"]):
            ignored.append({"普查id": row.get("id"), "原因": "调查方法不符"})
            continue

        raw_date = row.get("普查日期")
        record = {
            "普查id": row.get("id"),
            "日期": _text(raw_date),
            "数量": parse_count(row.get("目击数量")),
            "原始数量": row.get("目击数量"),
            "普查人": row.get("普查人"),
            "状态": row.get("status"),
            "备注": row.get("备注说明"),
        }
        parsed = parse_date(raw_date)
        # 日期问题优先暴露：无论记录是否已确认，都不能把非法日期当成覆盖。
        if parsed is None:
            month_match = MONTH_PREFIX_RE.match(_text(raw_date).replace("年", "-").replace("月", "-"))
            month_key = None
            if month_match and 1 <= int(month_match.group(2)) <= 12:
                month_key = f"{int(month_match.group(1)):04d}-{int(month_match.group(2)):02d}"
            record["归属周期"] = month_key
            record["非法原因"] = "普查日期缺失" if not _text(raw_date) else f"普查日期“{_text(raw_date)}”无法解析"
            invalid_rows.append(record)
            continue
        if not _supplies_count(row, confirmed_only):
            status = _text(row.get("status"))
            if status == "待普查":
                reason = "状态为待普查，尚不能作为覆盖依据"
            elif status == "需重查":
                reason = "状态为需重查，计数作废"
            else:
                reason = f"状态为{status or '未知'}，尚未确认"
            ignored.append({"普查id": row.get("id"), "原因": reason})
            continue
        if start and parsed < start:
            ignored.append({"普查id": row.get("id"), "原因": f"日期 {parsed.isoformat()} 早于查证区间"})
            continue
        if end and parsed > end:
            ignored.append({"普查id": row.get("id"), "原因": f"日期 {parsed.isoformat()} 晚于查证区间"})
            continue
        record["日期对象"] = parsed
        record["归属周期"] = _month_key(parsed)
        valid_rows.append(record)

    items: list[dict[str, Any]] = []
    for index, period in enumerate(periods):
        in_period = [record for record in valid_rows if record["归属周期"] == period]
        counted = [record for record in in_period if record["数量"] is not None]
        blank_counted = [record for record in in_period if record["数量"] is None]
        # 日期非法但月份可归属到本周期；无法判断月份的非法记录只挂到首个周期，避免重复。
        unusable = [
            record for record in invalid_rows
            if record.get("归属周期") == period
            or (record.get("归属周期") is None and index == 0)
        ]

        if counted:
            latest = max(counted, key=lambda record: (record["日期对象"], int(record["普查id"] or 0)))
            result = RESULT_ZERO if latest["数量"] == 0 else RESULT_COVERED
            items.append({
                "周期": period,
                "结果": result,
                "数量": latest["数量"],
                "普查id": latest["普查id"],
                "日期": latest["日期"],
                "调查方法": scope.get("调查方法"),
                "说明": "明确的零目击，不能与无记录混同" if result == RESULT_ZERO else "有可用普查计数",
                "记录": [{key: value for key, value in record.items() if key != "日期对象"} for record in in_period],
            })
            continue

        if unusable:
            items.append({
                "周期": period,
                "结果": RESULT_INVALID_DATE,
                "数量": None,
                "普查id": unusable[0]["普查id"],
                "日期": unusable[0]["日期"],
                "调查方法": scope.get("调查方法"),
                "说明": unusable[0]["非法原因"] + "，不能计为已覆盖",
                "记录": unusable,
            })
            continue

        if blank_counted:
            items.append({
                "周期": period,
                "结果": RESULT_NO_RECORD,
                "数量": None,
                "普查id": blank_counted[0]["普查id"],
                "日期": blank_counted[0]["日期"],
                "调查方法": scope.get("调查方法"),
                "说明": "有普查记录但目击数量缺失，不能视为零目击",
                "记录": [{key: value for key, value in record.items() if key != "日期对象"} for record in in_period],
            })
            continue

        items.append({
            "周期": period,
            "结果": RESULT_NO_RECORD,
            "数量": None,
            "普查id": None,
            "日期": None,
            "调查方法": scope.get("调查方法"),
            "说明": "周期内没有同归属、同方法的普查记录",
            "记录": [],
        })

    summary = {
        "周期数": len(periods),
        "已覆盖": sum(1 for item in items if item["结果"] == RESULT_COVERED),
        "零目击": sum(1 for item in items if item["结果"] == RESULT_ZERO),
        "无记录": sum(1 for item in items if item["结果"] == RESULT_NO_RECORD),
        "日期非法": sum(1 for item in items if item["结果"] == RESULT_INVALID_DATE),
    }
    data_sufficient = bool(periods) and all(item["结果"] in VALID_RESULTS for item in items)
    pending = [item for item in items if item["结果"] in GAP_RESULTS]
    trend = _trend(items, data_sufficient)
    return {
        "items": items,
        "summary": summary,
        "data_sufficient": data_sufficient,
        "trend": trend,
        "pending_items": pending,
        "ignored": ignored,
        "invalid_records": invalid_rows,
        "valid_record_ids": sorted(int(record["普查id"]) for record in valid_rows if record["普查id"] is not None),
    }


def _direction(first: int | float | None, last: int | float | None) -> str:
    if first is None or last is None:
        return "无法判定"
    if last < first:
        return "下降"
    if last > first:
        return "上升"
    return "持平"


def _change(items: list[dict[str, Any]], quantity: int | float | None) -> dict[str, Any]:
    """趋势依据：只取相邻已测周期，与最近一个可比较计数相比。"""
    if quantity is None:
        return {"对比周期": None, "对比数量": None, "变化": None, "方向": "无法判定"}
    for item in reversed(items[:-1]):
        if item["数量"] is not None:
            return {
                "对比周期": item["周期"],
                "对比数量": item["数量"],
                "变化": quantity - item["数量"],
                "方向": _direction(item["数量"], quantity),
            }
    return {"对比周期": None, "对比数量": None, "变化": None, "方向": "无法判定"}


def _local_decline(items: list[dict[str, Any]]) -> tuple[str, bool | None]:
    """整体趋势：首末两次可比较计数之间的变化；周期内的孤立下降不算趋势。"""
    series = [item for item in items if item["数量"] is not None]
    if not series:
        return "无法判定", None
    if len(series) == 1:
        return "仅有单周期计数，趋势待定", None
    direction = _direction(series[0]["数量"], series[-1]["数量"])
    return direction, direction == "下降"


def _trend(items: list[dict[str, Any]], data_sufficient: bool) -> dict[str, Any]:
    series = [
        {
            "周期": item["周期"],
            "结果": item["结果"],
            "数量": item["数量"],
            "普查id": item["普查id"],
            "日期": item["日期"],
        }
        for item in items
    ]
    direction, decline_confirmed = _local_decline(items)
    # 周期内资料齐全且首末都有计数，才谈得上「下降是否被计数证实」。
    determinable = data_sufficient and len(items) >= 2
    for item in series:
        item.update(_change([entry for entry in items if entry["周期"] <= item["周期"]], item["数量"]))
    return {
        "series": series,
        "direction": direction,
        "decline_confirmed_by_counts": decline_confirmed if determinable else None,
        "determinable": determinable,
        "basis": "按相同调查方法的普查计数逐周期比较，空白周期不参与差值",
    }


def _snapshot(analysis: dict[str, Any]) -> dict[str, Any]:
    return {
        "results": {item["周期"]: item["结果"] for item in analysis["items"]},
        "counts": {item["周期"]: item["数量"] for item in analysis["items"]},
        "census_ids": analysis["valid_record_ids"],
    }


def build_sheet(
    *,
    values: dict[str, Any],
    entry: dict[str, Any] | None = None,
    assessment_id: int | None = None,
) -> tuple[dict[str, Any] | None, str]:
    entry = entry or {}
    scope = _scope_from(values, entry)
    periods = _periods_from(values, entry)
    start, end = _interval_from(values, entry, periods)
    if not scope["目标物种"]:
        return None, "缺少目标物种，无法按普查归属判定空窗"
    if not periods:
        return None, "缺少普查周期，请给出 periods 或查证开始/结束日期"
    if not scope["调查方法"]:
        return None, "缺少调查方法，无法按相同方法比较趋势"
    confirmed_only = bool(values.get("confirmed_only") or values.get("仅已确认"))
    analysis = analyze(scope=scope, periods=periods, start=start, end=end,
                       confirmed_only=confirmed_only)
    now = datetime.now().isoformat(timespec="seconds")
    risk_level = _risk_level(analysis)
    sheet = {
        "id": 0,
        "assessment_id": assessment_id,
        "评估编号": _text(entry.get("评估编号")) or None,
        "目标物种": scope["目标物种"],
        "普查区域": scope["普查区域"] or "全部区域",
        "调查方法": scope["调查方法"],
        "查证开始": start.isoformat() if start else None,
        "查证结束": end.isoformat() if end else None,
        "周期": periods,
        "items": analysis["items"],
        "summary": analysis["summary"],
        "data_sufficient": analysis["data_sufficient"],
        "trend": analysis["trend"],
        "待补资料项": pending_items(analysis["items"]),
        "建议威胁程度": risk_level,
        "ignored": analysis["ignored"],
        "invalid_records": analysis["invalid_records"],
        "status": "有效",
        "confirmed_only": confirmed_only,
        "snapshot": _snapshot(analysis),
        "created_at": now,
        "updated_at": now,
        "used_for_issuance": False,
        "invalidated_reason": None,
    }
    return sheet, ""


def _risk_level(analysis: dict[str, Any]) -> str:
    """趋势资料只影响严重程度的建议值，历史手填值不会被覆盖。"""
    trend = analysis["trend"]
    if not trend["determinable"]:
        return "资料不足，暂不判定"
    if trend["direction"] == "下降":
        return "高（计数证实下降）"
    if trend["direction"] == "上升":
        return "低（计数未见下降）"
    return "低（计数持平）"


def save_sheet(sheet: dict[str, Any]) -> dict[str, Any]:
    with store.edit(MODULE):
        rows = store.rows(MODULE)
        sheet["id"] = max((int(row.get("id", 0)) for row in rows), default=0) + 1
        sheet["待补资料项"] = pending_items(sheet["items"], sheet["id"])
        rows.append(sheet)
    return sheet


def update_sheet(sheet: dict[str, Any]) -> None:
    with store.edit(MODULE):
        rows = store.rows(MODULE)
        for index, row in enumerate(rows):
            if int(row.get("id", 0)) == int(sheet.get("id", 0)):
                rows[index] = sheet
                break


def sheets_for_assessment(assessment_id: int) -> list[dict[str, Any]]:
    return [
        row for row in store.rows(MODULE)
        if row.get("assessment_id") is not None and int(row["assessment_id"]) == int(assessment_id)
    ]


def latest_sheet(assessment_id: int) -> dict[str, Any] | None:
    sheets = sheets_for_assessment(assessment_id)
    return max(sheets, key=lambda row: int(row.get("id", 0)), default=None)


def get_sheet(sheet_id: Any) -> dict[str, Any] | None:
    try:
        wanted = int(sheet_id)
    except (TypeError, ValueError):
        return None
    return next(
        (row for row in store.rows(MODULE) if int(row.get("id", 0)) == wanted),
        None,
    )


def reanalyze_sheet(sheet: dict[str, Any]) -> dict[str, Any]:
    """按空窗单原口径重新扫描，返回最新分析；不修改空窗单本身。"""
    periods = list(sheet.get("周期") or [])
    start = parse_date(sheet.get("查证开始"))
    end = parse_date(sheet.get("查证结束"))
    scope = {
        "目标物种": _text(sheet.get("目标物种")),
        "普查区域": "" if _text(sheet.get("普查区域")) == "全部区域" else _text(sheet.get("普查区域")),
        "调查方法": _text(sheet.get("调查方法")),
    }
    return analyze(scope=scope, periods=periods, start=start, end=end,
                   confirmed_only=bool(sheet.get("confirmed_only")))


def evaluate_sheet(sheet: dict[str, Any]) -> dict[str, Any]:
    """检查空窗单是否被签发之后补报的确认普查推翻。

    周期内新增确认普查会改变周期结果或计数时，空窗单标记为已失效，
    评估人必须先重做趋势判定，不能继续沿用原「资料不足」依据。
    """
    latest = reanalyze_sheet(sheet)
    current = _snapshot(latest)
    previous = sheet.get("snapshot") or {}
    changes: list[str] = []
    previous_results = previous.get("results") or {}
    previous_counts = previous.get("counts") or {}
    for item in latest["items"]:
        period = item["周期"]
        old_result = previous_results.get(period)
        old_count = previous_counts.get(period)
        if old_result != item["结果"] or old_count != item["数量"]:
            changes.append(
                f"{period}：{old_result or '未记录'} → {item['结果']}"
                + (f"（{item['数量']} 只，普查#{item['普查id']}）" if item.get("普查id") else "")
                + f"（空窗单原口径：{_result_rule(sheet, period)}）"
            )
    changed = bool(changes)
    if changed:
        sheet["status"] = "已失效"
        sheet["invalidated_reason"] = "；".join(changes)
        sheet["latest_snapshot"] = current
        sheet["invalidated_at"] = datetime.now().isoformat(timespec="seconds")
    else:
        sheet["latest_snapshot"] = current
        if sheet.get("status") not in ("已失效", "已使用"):
            sheet["status"] = "有效"
    return {
        "sheet": sheet,
        "changed": changed,
        "changes": changes,
        "analysis": latest,
        "previous": previous,
        "current": current,
    }


def _result_rule(sheet: dict[str, Any], period: str) -> str:
    item = next((row for row in sheet.get("items") or [] if row.get("周期") == period), None)
    if not item:
        return "新周期"
    return item.get("说明") or item.get("结果") or "未记录"


def pending_items(items: list[dict[str, Any]], sheet_id: int | None = None) -> list[dict[str, Any]]:
    result = []
    for item in items:
        if item["结果"] not in GAP_RESULTS:
            continue
        if item["结果"] == RESULT_INVALID_DATE:
            suggestion = "补报该周期的确认普查，或更正原普查日期后重新确认"
            reason = item.get("说明") or "普查日期非法"
        else:
            suggestion = "补报该周期的确认普查；不得把空白直接当成 0 只"
            reason = item.get("说明") or "周期内无同归属普查记录"
        result.append({
            "周期": item["周期"],
            "结果": item["结果"],
            "待补原因": reason,
            "建议动作": suggestion,
            "关联空窗单": sheet_id,
            "优先级": "高" if item["结果"] == RESULT_INVALID_DATE else "中",
        })
    return result
