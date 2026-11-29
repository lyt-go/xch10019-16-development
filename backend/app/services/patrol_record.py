"""巡护记录领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。"""
from __future__ import annotations

from typing import Any

from app.services import trend
from app.services.base import BaseModuleService

INTERVAL_KEYS = ("查证开始", "查证结束", "period_start", "period_end", "start", "end")


class PatrolRecordService(BaseModuleService):
    MODULE = "patrol_record"
    ENTITY = "巡护日志"
    OPERATION_TERM = "提交日志"
    ACTION_HOLD = None
    LIST_FIELDS = ["巡护路线", "巡护人员", "发现情况", "威胁类型", "处置措施", "巡护日期", "环境条件", "备注说明"]
    REQUIRED_FIELDS = ["巡护路线", "巡护人员", "发现情况"]
    STATUS_ORDER = ["待填写", "已填写", "已审阅", "需跟进"]
    ACTION_RULES = {"提交日志": "已填写", "审阅通过": "已审阅", "标记跟进": "需跟进"}
    NEGATIVE_ACTIONS = []

    def _run_action(
        self,
        entry_id: int,
        action: str,
        values: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        entry, message = super()._run_action(entry_id, action, values)
        if entry is None:
            return entry, message
        handover = self.build_handover(values or {}, entry)
        entry["待补资料项"] = handover["待补资料项"]
        entry["趋势交接"] = handover
        entry["趋势依据"] = handover["趋势依据"]
        entry["趋势判定"] = handover["趋势判定"]
        return entry, message

    def build_handover(
        self,
        values: dict[str, Any],
        entry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """按实际采用的查证区间生成待补资料项；资料足够时才给出计数证实结论。"""
        entry = entry or {}
        scope, scope_source = self._scope(values, entry)
        periods = self._periods(values, entry)
        start = trend.parse_date(_first(values, entry, ("查证开始", "period_start", "start")))
        end = trend.parse_date(_first(values, entry, ("查证结束", "period_end", "end")))
        if periods:
            start = start or trend.period_start(periods[0])
            end = end or trend.period_end(periods[-1])
            if not _first(values, entry, INTERVAL_KEYS):
                start = trend.period_start(periods[0])
                end = trend.period_end(periods[-1])
        if not start and not end:
            # 没有实际采用的查证区间时，不臆造待补项。
            return {
                "采用区间": None,
                "归属": scope,
                "归属来源": scope_source,
                "待补资料项": [],
                "分析": None,
                "趋势资料空窗单": entry.get("趋势资料空窗单"),
                "趋势依据": "未采用查证区间",
                "趋势判定": "无法判定",
                "下降已由计数证实": None,
                "下降结论": "未采用查证区间，不作趋势结论",
                "提示": "请在交接时给出实际采用的查证开始/结束日期或普查周期",
            }

        analysis = trend.analyze(
            scope=scope,
            periods=periods,
            start=start,
            end=end,
            allow_blank_scope=True,
        )
        items = trend.pending_items(analysis["items"], entry.get("趋势资料空窗单"))
        trend_info = analysis["trend"]
        determinable = trend_info["determinable"]
        return {
            "采用区间": {
                "查证开始": start.isoformat() if start else None,
                "查证结束": end.isoformat() if end else None,
                "周期": periods,
            },
            "归属": scope,
            "归属来源": scope_source,
            "待补资料项": items,
            "分析": analysis,
            "趋势资料空窗单": entry.get("趋势资料空窗单"),
            "趋势依据": "资料充分" if analysis["data_sufficient"] else "资料不足",
            "趋势判定": trend_info["direction"] if determinable else "无法判定",
            "下降已由计数证实": trend_info["decline_confirmed_by_counts"] if determinable else None,
            "下降结论": (
                ("下降已由计数证实" if trend_info["decline_confirmed_by_counts"] else "计数未证实下降")
                if determinable
                else "资料不足，下降未被计数证实"
            ),
            "提示": (
                ""
                if analysis["data_sufficient"]
                else "先补齐待补资料项，再判断下降是否成立"
            ),
        }

    def _scope(self, values: dict[str, Any], entry: dict[str, Any]) -> tuple[dict[str, str], str]:
        sheet_id = values.get("空窗单id") or values.get("sheet_id") or entry.get("趋势资料空窗单")
        sheet = trend.get_sheet(sheet_id) if sheet_id is not None else None
        species = _first(values, entry, ("目标物种", "species"))
        area = _first(values, entry, ("普查区域", "调查区域", "area"))
        method = _first(values, entry, ("调查方法", "method"))
        source = "交接参数"
        if sheet:
            sheet_area = "" if sheet.get("普查区域") == "全部区域" else sheet.get("普查区域", "")
            species = species or sheet.get("目标物种", "")
            area = area or sheet_area
            method = method or sheet.get("调查方法", "")
            source = f"趋势资料空窗单#{sheet['id']}"
        elif not method:
            source = "交接参数（未限定调查方法）"
        return {
            "目标物种": species,
            "普查区域": area,
            "调查方法": method,
        }, source

    def _periods(self, values: dict[str, Any], entry: dict[str, Any]) -> list[str]:
        raw = values.get("周期") or values.get("periods") or entry.get("周期")
        periods = trend.split_periods(raw)
        if periods:
            return periods
        # 交接时实际采用的查证区间优先于空窗单里的历史周期。
        start = _first(values, entry, ("查证开始", "period_start", "start"))
        end = _first(values, entry, ("查证结束", "period_end", "end"))
        if start and end:
            return trend.month_span(start, end)
        sheet_id = values.get("空窗单id") or values.get("sheet_id") or entry.get("趋势资料空窗单")
        sheet = trend.get_sheet(sheet_id) if sheet_id is not None else None
        if sheet and sheet.get("周期"):
            return list(sheet["周期"])
        return []


def _first(values: dict[str, Any], entry: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = values.get(key)
        if trend._text(value):
            return value
        value = entry.get(key)
        if trend._text(value):
            return value
    return None
