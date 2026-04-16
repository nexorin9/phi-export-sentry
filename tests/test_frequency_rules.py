"""
频率异常告警规则测试

测试 FrequencyAnomalyRule 对已生成告警列表进行二次频率分析的能力。
"""

import pytest
from datetime import datetime, timedelta

from phi_export_sentry.alert_engine.frequency_rules import FrequencyAnomalyRule
from phi_export_sentry.alert_engine.rule_engine import AlertRecord


def make_alert(
    user: str = "test_user",
    timestamp: str = None,
    source: str = "test_source",
    severity: str = "HIGH",
    rule_name: str = "test_rule"
) -> AlertRecord:
    """创建测试用 AlertRecord"""
    return AlertRecord(
        rule_name=rule_name,
        rule_type="severity",
        severity=severity,
        title=f"Test Alert for {user}",
        message=f"Test message from {user}",
        source=source,
        user=user,
        timestamp=timestamp or datetime.now().isoformat(),
        export_path="/data/test.csv",
        recommended_action="Verify this operation",
    )


class TestFrequencyAnomalyRule:
    """FrequencyAnomalyRule 测试"""

    def test_below_threshold_no_alert(self):
        """次数低于阈值不应触发频率异常告警"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="test_user", timestamp=now.isoformat()),
        ]

        frequency_alerts = rule.evaluate(alerts)

        assert len(frequency_alerts) == 0

    def test_at_threshold_triggers_alert(self):
        """达到阈值应触发频率异常告警"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="test_user", timestamp=now.isoformat()),
        ]

        frequency_alerts = rule.evaluate(alerts)

        assert len(frequency_alerts) >= 1
        assert frequency_alerts[0].rule_type == "frequency"
        assert frequency_alerts[0].rule_name == "test_frequency_anomaly"
        assert frequency_alerts[0].severity in ("HIGH", "CRITICAL", "MEDIUM")

    def test_different_users_not_counted_together(self):
        """不同用户不应被一起统计"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="user1", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="user2", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="user3", timestamp=now.isoformat()),
        ]

        frequency_alerts = rule.evaluate(alerts)

        # 每个用户只有1次，不应触发告警
        assert len(frequency_alerts) == 0

    def test_high_count_triggers_critical(self):
        """5次以上应触发 CRITICAL 级别"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=20)).isoformat()),
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=15)).isoformat()),
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="test_user", timestamp=now.isoformat()),
        ]

        frequency_alerts = rule.evaluate(alerts)

        assert len(frequency_alerts) >= 1
        # 5次 >= 5，应为 CRITICAL
        assert frequency_alerts[0].severity == "CRITICAL"

    def test_three_count_triggers_high(self):
        """3次应触发 HIGH 级别"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="test_user", timestamp=now.isoformat()),
        ]

        frequency_alerts = rule.evaluate(alerts)

        assert len(frequency_alerts) >= 1
        # 3次 >= 3，应为 HIGH
        assert frequency_alerts[0].severity == "HIGH"

    def test_outside_time_window_not_counted(self):
        """时间窗口外的告警不应被统计"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=10,  # 10分钟窗口
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=30)).isoformat()),  # 30分钟前
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=19)).isoformat()),  # 19分钟前（距30min是11min，超过窗口）
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=7)).isoformat()),  # 7分钟前（距19min是12min，超过窗口）
            make_alert(user="test_user", timestamp=now.isoformat()),  # 现在（距7min是7min，在窗口内）
        ]

        frequency_alerts = rule.evaluate(alerts)

        # 没有3个及以上的告警在10分钟窗口内，不应触发
        # (30-19=11min超窗口，19-7=12min超窗口，7-0=7min在窗口，但只有后2个在窗口内)
        assert len(frequency_alerts) == 0

    def test_empty_alerts_list(self):
        """空告警列表不应触发"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )

        frequency_alerts = rule.evaluate([])

        assert len(frequency_alerts) == 0

    def test_user_with_no_user_field(self):
        """user 字段为空不应导致崩溃"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            AlertRecord(
                rule_name="test",
                rule_type="severity",
                severity="HIGH",
                title="Test",
                message="Test",
                source="test",
                user="",  # 空用户
                timestamp=now.isoformat(),
            ),
        ]

        frequency_alerts = rule.evaluate(alerts)

        # 不应崩溃，返回空列表
        assert len(frequency_alerts) == 0

    def test_severity_in_metadata(self):
        """告警元数据应包含频率统计信息"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()
        alerts = [
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="test_user", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="test_user", timestamp=now.isoformat()),
        ]

        frequency_alerts = rule.evaluate(alerts)

        assert len(frequency_alerts) >= 1
        assert "count" in frequency_alerts[0].metadata
        assert "time_window_minutes" in frequency_alerts[0].metadata
        assert "threshold" in frequency_alerts[0].metadata

    def test_multiple_users_detected_separately(self):
        """多个用户的频率异常应分别检测"""
        rule = FrequencyAnomalyRule(
            name="test_frequency_anomaly",
            time_window_minutes=30,
            threshold=3
        )
        now = datetime.now()

        # user1 有3次
        user1_alerts = [
            make_alert(user="user1", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="user1", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="user1", timestamp=now.isoformat()),
        ]

        # user2 有3次
        user2_alerts = [
            make_alert(user="user2", timestamp=(now - timedelta(minutes=10)).isoformat()),
            make_alert(user="user2", timestamp=(now - timedelta(minutes=5)).isoformat()),
            make_alert(user="user2", timestamp=now.isoformat()),
        ]

        all_alerts = user1_alerts + user2_alerts
        frequency_alerts = rule.evaluate(all_alerts)

        # 应该有2个频率异常告警
        assert len(frequency_alerts) >= 2
        users_triggered = {a.user for a in frequency_alerts}
        assert "user1" in users_triggered
        assert "user2" in users_triggered


if __name__ == "__main__":
    pytest.main([__file__, "-v"])