"""威胁评估领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from app.services import trend
from app.services.base import BaseModuleService
from app.store import store

GAP_SHEET_HINT = "可从种群普查生成趋势资料空窗单（POST /api/population_census/trend-gaps）"


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    OPERATION_TERM = "开始评估"
    ACTION_HOLD = None
    LIST_FIELDS = ["评估对象", "威胁类别", "威胁程度", "影响范围", "缓解建议", "评估人", "评估日期", "备注说明"]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "已签发", "需更新"]
    ACTION_RULES = {"开始评估": "评估中", "签发报告": "已签发", "申请更新": "需更新"}
    NEGATIVE_ACTIONS = []

    # 签发/申请更新会跨模块写趋势资料空窗单，写事务不能嵌套，
    # 因此这两个动作在基类事务之外先算好再落库。
    def run_action(
        self,
        entry_id: int,
        action: str,
        values: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        values = values or {}
        if action == "签发报告":
            return self._issue(entry_id, values)
        if action == "申请更新":
            return self._request_update(entry_id, values)
        return super().run_action(entry_id, action, values)

    def _issue(self, entry_id: int, values: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"

        sheet_id = values.get("空窗单id") or values.get("sheet_id")
        require_sheet = bool(values.get("资料不足")) or sheet_id is not None
        sheet = trend.get_sheet(sheet_id) if sheet_id is not None else trend.latest_sheet(entry_id)

        if sheet is None:
            if require_sheet:
                return None, f"缺少趋势资料空窗单，无法按资料不足签发；{GAP_SHEET_HINT}"
            # 历史评估没有趋势依据时仍可回查并签发，但不凭空补一份空窗单。
            fields: dict[str, Any] = {
                "status": "已签发",
                "pending": False,
                "abnormal": False,
                "趋势依据": "未关联空窗单",
                "趋势资料空窗单": None,
                "资料不足": False,
                "待补资料项": [],
            }
            self._write_entry(entry_id, fields)
            return self.get_entry(entry_id), f"{self.ENTITY}已签发（未关联趋势资料空窗单）"

        if sheet.get("assessment_id") not in (None, entry_id):
            return None, (
                f"趋势资料空窗单 #{sheet['id']} 属于评估报告 {sheet.get('assessment_id')}，"
                f"不能关联到评估报告 {entry_id}"
            )
        if sheet.get("assessment_id") is None:
            # 生成时未指定评估报告的空窗单，签发时确认归属。
            sheet["assessment_id"] = entry_id

        checked = trend.evaluate_sheet(sheet)
        if checked["changed"] or sheet.get("status") == "已失效":
            if checked["changed"]:
                trend.update_sheet(sheet)
                reason = "；".join(checked["changes"])
            else:
                reason = sheet.get("invalidated_reason") or "空窗单已失效"
            return None, (
                f"趋势资料空窗单「{sheet['id']}」已被补报的确认普查改变（{reason}）。"
                "原「资料不足」路径不能继续沿用，必须先重做趋势判定；"
                "若新结果仍缺资料，请生成新的空窗单后再申请签发"
            )

        if values.get("资料不足") and sheet["data_sufficient"]:
            return None, "空窗单已覆盖全部周期，资料足以判定趋势，不能再按资料不足签发"

        fields = {
            "status": "已签发",
            "pending": False,
            "abnormal": False,
            "趋势资料空窗单": sheet["id"],
            "趋势资料空窗单链接": f"/api/threat_assessment/{entry_id}/trend-gap",
            "趋势判定": sheet["trend"]["direction"],
            "趋势依据": "资料不足" if not sheet["data_sufficient"] else "资料充分",
            "资料不足": not sheet["data_sufficient"],
            "待补资料项": trend.pending_items(sheet["items"], sheet["id"]),
            "签发时间": datetime.now().isoformat(timespec="seconds"),
        }
        self._write_entry(entry_id, fields)

        sheet["status"] = "已使用"
        sheet["used_for_issuance"] = True
        sheet["used_at"] = datetime.now().isoformat(timespec="seconds")
        trend.update_sheet(sheet)
        mode = "资料不足" if not sheet["data_sufficient"] else "资料充分"
        return self.get_entry(entry_id), (
            f"{self.ENTITY}已签发报告（{mode}，趋势资料空窗单 #{sheet['id']} 已关联）"
        )

    def _request_update(self, entry_id: int, values: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        sheet = None
        if values.get("周期") or values.get("periods") or values.get("period_start") or values.get("查证开始"):
            built, message = trend.build_sheet(
                values=values,
                entry=entry,
                assessment_id=entry_id,
            )
            if built is None:
                return None, message
            sheet = trend.save_sheet(built)
        with store.edit(self.MODULE):
            live = store.find(self.MODULE, entry_id)
            if live is None:
                return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
            live["status"] = "需更新"
            live["pending"] = True
            live["abnormal"] = False
            live["资料不足"] = True
            live["趋势依据"] = "资料不足"
            live["趋势资料空窗单"] = sheet["id"] if sheet else live.get("趋势资料空窗单")
            if sheet:
                live["待补资料项"] = trend.pending_items(sheet["items"], sheet["id"])
            entry = live
        message = f"{self.ENTITY}已申请更新"
        if sheet:
            message += f"（趋势资料空窗单 #{sheet['id']}）"
        return entry, message

    def trend_gap_view(self, entry_id: int) -> dict[str, Any] | None:
        """报告关联的趋势资料空窗单，以及重做趋势判定后的后续入口。"""
        entry = self.get_entry(entry_id)
        if entry is None:
            return None
        sheet_id = entry.get("趋势资料空窗单")
        sheet = trend.get_sheet(sheet_id) if sheet_id is not None else trend.latest_sheet(entry_id)
        if sheet is None:
            return {
                "ok": True,
                "entry_id": entry_id,
                "status": entry.get("status"),
                "sheet": None,
                "can_issue": entry.get("status") != "已签发",
                "issuance_path": "未关联空窗单",
                "message": "该报告没有趋势资料空窗单；历史评估仍可按原记录回查，不会自动补单",
                "next_actions": [
                    {
                        "action": "生成趋势资料空窗单",
                        "method": "POST",
                        "path": "/api/population_census/trend-gaps",
                        "description": "需要趋势依据时按物种、区域、方法和周期新建空窗单",
                    }
                ],
            }

        checked = trend.evaluate_sheet(sheet)
        if checked["changed"]:
            trend.update_sheet(sheet)
        changed = checked["changed"] or sheet.get("status") == "已失效"
        latest = checked["analysis"]
        actions: list[dict[str, Any]] = []
        if changed:
            actions.append({
                "action": "重做趋势判定",
                "method": "POST",
                "path": "/api/population_census/trend-gaps",
                "description": "按补报后的普查重新生成空窗单",
            })
            if latest["data_sufficient"]:
                actions.append({
                    "action": "按资料充分重新申请签发",
                    "method": "POST",
                    "path": f"/api/threat_assessment/{entry_id}/actions",
                    "description": "新空窗单已覆盖全部周期时，不能再走资料不足路径",
                })
            else:
                actions.append({
                    "action": "按新的资料不足空窗单重新申请签发",
                    "method": "POST",
                    "path": f"/api/threat_assessment/{entry_id}/actions",
                    "description": "仍缺资料的周期会生成新的待补资料项",
                })
        else:
            actions.append({
                "action": "继续签发",
                "method": "POST",
                "path": f"/api/threat_assessment/{entry_id}/actions",
                "description": "空窗单未被补报普查改变，可沿用原趋势依据",
            })
        return {
            "ok": True,
            "entry_id": entry_id,
            "status": entry.get("status"),
            "sheet": sheet,
            "sheet_status": sheet.get("status"),
            "changes": checked["changes"],
            "can_issue": not changed,
            "issuance_path": "资料不足" if not latest["data_sufficient"] else "资料充分",
            "current_analysis": latest,
            "message": (
                "补报的确认普查已改变空窗单，需重做趋势判定后才能签发"
                if changed else "空窗单仍有效，可沿用当前趋势依据"
            ),
            "next_actions": actions,
        }

    def _write_entry(self, entry_id: int, fields: dict[str, Any]) -> None:
        with store.edit(self.MODULE):
            live = store.find(self.MODULE, entry_id)
            if live is not None:
                live.update(fields)
