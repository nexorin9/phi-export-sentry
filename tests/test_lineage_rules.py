"""
血缘缺失告警规则测试

测试 LineageGapRule 类的功能：
- HIGH severity 威胁 + 非安全路径 → 触发告警
- HIGH severity 威胁 + 安全路径 → 不触发告警
- MEDIUM/LOW severity 威胁 → 不触发告警
- 有血缘记录 → 不触发告警
"""

import pytest
from datetime import datetime

from phi_export_sentry.alert_engine.lineage_rules import LineageGapRule
from phi_export_sentry.alert_engine.rule_engine import AlertRecord


class MockThreatReport:
    """模拟威胁报告"""
    def __init__(
        self,
        source_name: str = "test_file.csv",
        source: str = "file",
        overall_severity: str = "HIGH",
        is_phi_risk: bool = True,
        user: str = "test_user",
        timestamp: str = None,
        export_path: str = "",
    ):
        self.source_name = source_name
        self.source = source
        self.overall_severity = overall_severity
        self.is_phi_risk = is_phi_risk
        self.user = user
        self.timestamp = timestamp or datetime.now().isoformat()
        self.export_path = export_path or source_name
        self.dest_path = export_path or source_name


class MockExportRecord:
    """模拟导出记录（血缘追踪）"""
    def __init__(
        self,
        source: str = "test_system",
        export_path: str = "/data/exports/test.csv",
        user: str = "test_user",
        timestamp: str = None
    ):
        self.source = source
        self.source_name = source
        self.export_path = export_path
        self.dest_path = export_path
        self.user = user
        self.timestamp = timestamp or datetime.now().isoformat()


class TestLineageGapRule:
    """LineageGapRule 测试"""

    def test_high_severity_outside_safe_path_triggers_alert(self):
        """HIGH severity + 非安全路径 → 触发告警"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*", "/reports/archive/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/patient_data.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 1
        assert alerts[0].severity == "HIGH"
        assert alerts[0].rule_type == "lineage_missing"
        assert alerts[0].rule_name == "test_lineage_gap"
        assert "血缘缺失" in alerts[0].title

    def test_high_severity_in_safe_path_no_alert(self):
        """HIGH severity + 安全路径 → 不触发告警"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*", "/reports/archive/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/backup/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_medium_severity_no_alert(self):
        """MEDIUM severity → 不触发告警（只处理 HIGH）"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="MEDIUM"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_low_severity_no_alert(self):
        """LOW severity → 不触发告警"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="LOW"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_non_phi_risk_no_alert(self):
        """非 PHI 风险 → 不触发告警"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/export.csv",
                is_phi_risk=False,
                overall_severity="HIGH"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_with_lineage_record_no_alert(self):
        """有血缘记录的导出 → 不触发告警"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        export_records = [
            MockExportRecord(
                source="test_system",
                export_path="/data/uploads/export.csv"
            )
        ]
        alerts = rule.evaluate(reports, export_records)

        # 有血缘记录，即使不在安全路径也不触发
        assert len(alerts) == 0

    def test_without_lineage_record_triggers_alert(self):
        """无血缘记录 → 触发告警"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        # 没有 export_records
        alerts = rule.evaluate(reports, export_records=None)

        assert len(alerts) == 1
        assert alerts[0].severity == "HIGH"

    def test_recommended_action(self):
        """推荐操作应该是"立即核查该导出操作的合规性" """
        rule = LineageGapRule(name="test_lineage_gap")
        action = rule.get_recommended_action()

        assert "立即核查" in action
        assert "合规性" in action

    def test_multiple_reports(self):
        """多个 HIGH 报告都应检测"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="system1",
                export_path="/data/uploads/file1.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            ),
            MockThreatReport(
                source="system2",
                export_path="/data/uploads/file2.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            ),
            # 这个在安全路径，不触发
            MockThreatReport(
                source="system3",
                export_path="/data/backup/safe.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            ),
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 2  # 只触发 2 个

    def test_safe_path_with_glob_pattern(self):
        """测试 glob 通配符安全路径"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/**", "/reports/"]
        )

        # 匹配 /data/backup/ 下的任意子目录
        reports_safe = [
            MockThreatReport(
                source="test",
                export_path="/data/backup/his/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts_safe = rule.evaluate(reports_safe)
        assert len(alerts_safe) == 0

        # 匹配 /reports/ 前缀
        reports_safe2 = [
            MockThreatReport(
                source="test",
                export_path="/reports/data.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts_safe2 = rule.evaluate(reports_safe2)
        assert len(alerts_safe2) == 0

        # 不匹配
        reports_unsafe = [
            MockThreatReport(
                source="test",
                export_path="/data/uploads/data.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts_unsafe = rule.evaluate(reports_unsafe)
        assert len(alerts_unsafe) == 1

    def test_add_safe_path(self):
        """测试动态添加安全路径"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )

        # 初始应该触发
        reports = [
            MockThreatReport(
                source="test",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        assert len(rule.evaluate(reports)) == 1

        # 添加安全路径后不应触发
        rule.add_safe_path("/data/uploads/*")
        assert len(rule.evaluate(reports)) == 0

    def test_remove_safe_path(self):
        """测试动态移除安全路径"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*", "/data/uploads/*"]
        )

        # 初始不触发
        reports = [
            MockThreatReport(
                source="test",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        assert len(rule.evaluate(reports)) == 0

        # 移除安全路径后应触发
        rule.remove_safe_path("/data/uploads/*")
        assert len(rule.evaluate(reports)) == 1

    def test_empty_export_path_no_lineage(self):
        """空导出路径 + 无血缘记录时触发告警（因为 fallback 到 source_name）"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=["/data/backup/*"]
        )
        # 注意：export_path 为空时，代码会 fallback 到 source_name
        # source_name 默认是 "test_file.csv"，不在安全路径中
        # 所以会触发告警，这是正确的行为
        reports = [
            MockThreatReport(
                source="test",
                source_name="test_file.csv",  # 非安全路径
                export_path="",  # 空路径
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts = rule.evaluate(reports)
        # 空路径 fallback 到 source_name，不在安全路径，触发告警
        assert len(alerts) == 1

    def test_empty_safe_paths(self):
        """空安全路径列表，所有非血缘路径都触发"""
        rule = LineageGapRule(
            name="test_lineage_gap",
            safe_paths=[]  # 无安全路径
        )
        reports = [
            MockThreatReport(
                source="test",
                export_path="/data/anywhere/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 1

    def test_alert_record_structure(self):
        """验证告警记录结构完整"""
        rule = LineageGapRule(name="test_lineage_gap")
        reports = [
            MockThreatReport(
                source="test_system",
                source_name="test_file.csv",
                export_path="/data/uploads/export.csv",
                is_phi_risk=True,
                overall_severity="HIGH",
                user="test_user"
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 1
        alert = alerts[0]

        assert alert.rule_name == "test_lineage_gap"
        assert alert.rule_type == "lineage_missing"
        assert alert.severity == "HIGH"
        assert alert.source == "test_system"
        assert alert.user == "test_user"
        assert alert.export_path == "/data/uploads/export.csv"
        assert "立即核查" in alert.recommended_action
        assert "phi" in alert.tags
        assert "lineage_gap" in alert.tags


if __name__ == "__main__":
    pytest.main([__file__, "-v"])