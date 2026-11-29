"""种群普查领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。"""
from __future__ import annotations

from typing import Any

from app.services import trend
from app.services.base import BaseModuleService


class PopulationCensusService(BaseModuleService):
    MODULE = "population_census"
    ENTITY = "普查记录"
    OPERATION_TERM = "执行普查"
    ACTION_HOLD = None
    LIST_FIELDS = ["普查区域", "目标物种", "调查方法", "目击数量", "置信区间", "普查人", "普查日期", "备注说明"]
    REQUIRED_FIELDS = ["普查区域", "目标物种", "调查方法"]
    STATUS_ORDER = ["待普查", "已普查", "已确认", "需重查"]
    ACTION_RULES = {"执行普查": "已普查", "确认结果": "已确认", "申请重查": "需重查"}
    NEGATIVE_ACTIONS = []

    def trend_gap_sheet(self, sheet_id: int) -> dict[str, Any] | None:
        sheet = trend.get_sheet(sheet_id)
        if sheet is None:
            return None
        return {**sheet, "reanalysis": trend.reanalyze_sheet(sheet)}

    def trend_gaps(self, values: dict[str, Any]) -> dict[str, Any]:
        """生成趋势资料空窗单，供评估人在威胁签发前逐周期处理。"""
        assessment_id = values.get("assessment_id") or values.get("评估id")
        try:
            assessment_id = int(assessment_id) if assessment_id is not None else None
        except (TypeError, ValueError):
            return {"ok": False, "message": f"评估报告 {assessment_id} 编号无效"}
        sheet, message = trend.build_sheet(values=values, assessment_id=assessment_id)
        if sheet is None:
            return {"ok": False, "message": message}
        sheet = trend.save_sheet(sheet)
        return {
            "ok": True,
            "message": (
                f"趋势资料空窗单 #{sheet['id']} 已生成："
                + "、".join(f"{item['周期']}={item['结果']}" for item in sheet["items"])
            ),
            "sheet": sheet,
        }
