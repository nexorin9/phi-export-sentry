"""
告警规则引擎测试
"""

import pytest
from datetime import datetime, timedelta
from unittest.mock import MagicMock

from phi_export_sentry.alert_engine.rule_engine import (
    AlertRecord,
    AlertRule,
    SeverityRule,
    FrequencyRule,
    LineageMissingRule,
    AlertEngine,
)


class MockThreatReport:
    """模拟威胁报告"""
    def __init__(
        self,
        source_name: str = "test_file.csv",
        overall_severity: str = "HIGH",
        threat_count: int = 1,
        high_count: int = 1,
        medium_count: int = 0,
        low_count: int = 0,
        is_phi_risk: bool = True,
        user: str = "test_user",
        timestamp: str = None,
        export_path: str = "",
        threats: list = None,
        source: str = "file"
    ):
        self.source_name = source_name
        self.source = source
        self.overall_severity = overall_severity
        self.threat_count = threat_count
        self.high_count = high_count
        self.medium_count = medium_count
        self.low_count = low_count
        self.is_phi_risk = is_phi_risk
        self.user = user
        self.timestamp = timestamp or datetime.now().isoformat()
        self.export_path = export_path or source_name
        self.dest_path = export_path or source_name
        self.threats = threats or []


class MockThreat:
    """模拟威胁"""
    def __init__(self, severity: str = "HIGH", text: str = "test_phi"):
        self.severity = severity
        self.text = text
        self.pattern_name = "test_pattern"
        self.label = "测试"


class MockExportRecord:
    """模拟导出记录"""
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


class TestSeverityRule:
    """SeverityRule 测试"""

    def test_high_severity_triggers_alert(self):
        """HIGH 级别应该触发告警"""
        rule = SeverityRule(name="test_severity", severity_threshold="HIGH")
        reports = [MockThreatReport(overall_severity="HIGH")]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 1
        assert alerts[0].severity == "HIGH"
        assert alerts[0].rule_type == "severity"

    def test_low_severity_below_threshold(self):
        """LOW 级别不应触发 HIGH 阈值的告警"""
        rule = SeverityRule(name="test_severity", severity_threshold="HIGH")
        reports = [MockThreatReport(overall_severity="LOW")]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_medium_severity_with_high_threshold(self):
        """MEDIUM 级别不应触发 HIGH 阈值的告警"""
        rule = SeverityRule(name="test_severity", severity_threshold="HIGH")
        reports = [MockThreatReport(overall_severity="MEDIUM")]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_none_severity_ignored(self):
        """NONE 级别应该被忽略"""
        rule = SeverityRule(name="test_severity", severity_threshold="HIGH")
        reports = [MockThreatReport(overall_severity="NONE")]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_multiple_reports_all_trigger(self):
        """多个 HIGH 报告都应该触发告警"""
        rule = SeverityRule(name="test_severity", severity_threshold="HIGH")
        reports = [
            MockThreatReport(source_name="file1.csv", overall_severity="HIGH"),
            MockThreatReport(source_name="file2.csv", overall_severity="HIGH"),
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 2


class TestFrequencyRule:
    """FrequencyRule 测试"""

    def test_below_threshold_no_alert(self):
        """次数低于阈值不应触发告警"""
        rule = FrequencyRule(
            name="test_frequency",
            time_window_minutes=30,
            threshold=3
        )
        reports = [
            MockThreatReport(user="test_user", timestamp=datetime.now().isoformat()),
            MockThreatReport(user="test_user", timestamp=datetime.now().isoformat()),
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0

    def test_at_threshold_triggers_alert(self):
        """达到阈值应触发告警"""
        rule = FrequencyRule(
            name="test_frequency",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        reports = [
            MockThreatReport(user="test_user", timestamp=now.isoformat()),
            MockThreatReport(user="test_user", timestamp=(now + timedelta(minutes=5)).isoformat()),
            MockThreatReport(user="test_user", timestamp=(now + timedelta(minutes=10)).isoformat()),
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) >= 1
        assert alerts[0].rule_type == "frequency"

    def test_different_users_not_counted_together(self):
        """不同用户不应被一起统计"""
        rule = FrequencyRule(
            name="test_frequency",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        reports = [
            MockThreatReport(user="user1", timestamp=now.isoformat()),
            MockThreatReport(user="user2", timestamp=(now + timedelta(minutes=5)).isoformat()),
            MockThreatReport(user="user3", timestamp=(now + timedelta(minutes=10)).isoformat()),
        ]
        alerts = rule.evaluate(reports)

        # 每个用户只有1次，不应触发告警
        assert len(alerts) == 0


class TestLineageMissingRule:
    """LineageMissingRule 测试"""

    def test_phi_in_safe_path_no_alert(self):
        """安全路径中的 PHI 不应触发告警"""
        rule = LineageMissingRule(
            name="test_lineage",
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

    def test_phi_outside_safe_path_triggers_alert(self):
        """安全路径外的 PHI 应触发告警"""
        rule = LineageMissingRule(
            name="test_lineage",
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
        alerts = rule.evaluate(reports)

        assert len(alerts) == 1
        assert alerts[0].rule_type == "lineage_missing"
        assert alerts[0].severity == "HIGH"

    def test_non_phi_no_alert(self):
        """非 PHI 风险不应触发告警"""
        rule = LineageMissingRule(
            name="test_lineage",
            safe_paths=["/data/backup/*"]
        )
        reports = [
            MockThreatReport(
                source="test_system",
                export_path="/data/uploads/export.csv",
                is_phi_risk=False
            )
        ]
        alerts = rule.evaluate(reports)

        assert len(alerts) == 0


class TestAlertEngine:
    """AlertEngine 测试"""

    def test_default_rules_created(self):
        """应该创建默认规则"""
        engine = AlertEngine()
        assert len(engine.rules) >= 3  # 至少3个默认规则

    def test_evaluate_combines_all_rules(self):
        """evaluate 应该合并所有规则的告警"""
        engine = AlertEngine()
        reports = [
            MockThreatReport(overall_severity="HIGH")
        ]
        alerts = engine.evaluate(reports)

        # 应该有 severity rule 的告警
        severity_alerts = [a for a in alerts if a.rule_type == "severity"]
        assert len(severity_alerts) >= 1

    def test_suppress_rule(self):
        """应该能够抑制规则"""
        engine = AlertEngine()
        reports = [
            MockThreatReport(overall_severity="HIGH")
        ]

        # 抑制 severity 规则
        engine.suppress("severity_threshold", minutes=60)

        suppressed = engine.get_suppressed_rules()
        assert "severity_threshold" in suppressed

    def test_evaluate_with_aggregation(self):
        """evaluate_with_aggregation 应该返回告警和统计"""
        engine = AlertEngine()
        reports = [
            MockThreatReport(overall_severity="HIGH"),
            MockThreatReport(overall_severity="HIGH"),
        ]
        result = engine.evaluate_with_aggregation(reports)

        assert "alerts" in result
        assert "summary" in result
        assert result["summary"]["total_alerts"] >= 2
        assert result["summary"]["by_severity"]["HIGH"] >= 2


class TestAlertRecord:
    """AlertRecord 测试"""

    def test_to_dict(self):
        """to_dict 应该返回正确的字典"""
        alert = AlertRecord(
            rule_name="test_rule",
            rule_type="severity",
            severity="HIGH",
            title="Test Alert",
            message="Test message",
            source="test_source",
            user="test_user",
            timestamp="2024-01-01T00:00:00",
            export_path="/data/test.csv",
            recommended_action="Test action",
            tags=["test"],
            metadata={"key": "value"}
        )

        d = alert.to_dict()
        assert d["rule_name"] == "test_rule"
        assert d["rule_type"] == "severity"
        assert d["severity"] == "HIGH"
        assert d["title"] == "Test Alert"
        assert d["user"] == "test_user"
        assert d["metadata"]["key"] == "value"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
