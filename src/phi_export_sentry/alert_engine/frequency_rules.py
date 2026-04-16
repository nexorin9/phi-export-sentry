"""
频率异常告警规则

当同一操作者在 N 分钟内触发 M 次 PHI 告警时（如批量导出），
触发频率异常告警，防止内部数据批量泄露。
"""

from typing import List, Any, Optional
from datetime import datetime, timedelta

from .rule_engine import AlertRule, AlertRecord


class FrequencyAnomalyRule(AlertRule):
    """频率异常告警规则

    规则逻辑：
    - 按操作者分组，统计 time_window 内告警数
    - 超过阈值则触发频率异常告警
    - 用于检测同一操作者的批量异常操作

    与 FrequencyRule（rule_engine.py）的区别：
    - FrequencyRule 基于 threat_reports 进行频率检测
    - FrequencyAnomalyRule 基于已生成的 AlertRecord 进行二次频率分析
    """

    def __init__(
        self,
        name: str = "frequency_anomaly",
        time_window_minutes: int = 30,
        threshold: int = 3,
        description: str = "同一操作者在时间窗口内告警超过阈值时触发"
    ):
        super().__init__(name, severity_threshold="MEDIUM", description=description)
        self.time_window_minutes = time_window_minutes
        self.threshold = threshold

    def evaluate(
        self,
        alerts: List[Any],
        export_records: List[Any] = None
    ) -> List[AlertRecord]:
        """评估告警列表，检测频率异常

        Args:
            alerts: AlertRecord 列表（或其他告警对象）
            export_records: 导出记录列表（此规则不使用）

        Returns:
            List[AlertRecord]: 频率异常告警列表
        """
        frequency_alerts: List[AlertRecord] = []

        # 按用户分组
        user_alerts: dict = {}
        for alert in alerts:
            if isinstance(alert, AlertRecord):
                user = alert.user
                timestamp_str = alert.timestamp
            else:
                user = getattr(alert, 'user', '') or 'unknown'
                timestamp_str = getattr(alert, 'timestamp', '')

            if not user:
                continue

            if user not in user_alerts:
                user_alerts[user] = []

            # 尝试解析时间戳
            alert_time = None
            if timestamp_str:
                try:
                    alert_time = datetime.fromisoformat(timestamp_str)
                except (ValueError, TypeError):
                    pass

            user_alerts[user].append({
                'alert': alert,
                'time': alert_time,
                'timestamp_str': timestamp_str,
            })

        # 检查每个用户的告警频率
        for user, alert_list in user_alerts.items():
            if len(alert_list) < self.threshold:
                continue

            # 按时间排序
            alert_list_sorted = sorted(
                alert_list,
                key=lambda x: x['time'] if x['time'] else datetime.min
            )

            # 滑动窗口检查频率
            i = 0
            while i < len(alert_list_sorted):
                window_start = alert_list_sorted[i]

                if window_start['time'] is None:
                    i += 1
                    continue

                # 找到时间窗口内的所有告警
                window_alerts = [window_start]
                for j in range(i + 1, len(alert_list_sorted)):
                    next_alert = alert_list_sorted[j]
                    if next_alert['time'] is None:
                        continue

                    time_diff = (next_alert['time'] - window_start['time']).total_seconds()
                    if time_diff <= self.time_window_minutes * 60:
                        window_alerts.append(next_alert)
                    else:
                        break

                count = len(window_alerts)

                if count >= self.threshold:
                    # 确定严重级别
                    severity = self._get_severity_by_repeat_count(count)
                    sources = [a['alert'].source if isinstance(a['alert'], AlertRecord) else getattr(a['alert'], 'source', '') for a in window_alerts]
                    source_list = list(dict.fromkeys(s for s in sources if s))  # 去重保持顺序

                    frequency_alert = AlertRecord(
                        rule_name=self.name,
                        rule_type='frequency',
                        severity=severity,
                        title=f"频繁告警频率异常 [{severity}]",
                        message=(
                            f"操作者 {user} 在 {self.time_window_minutes} 分钟内产生了 {count} 次告警，"
                            f"超过阈值 {self.threshold}。存在异常操作行为，请重点关注。"
                        ),
                        source=', '.join(source_list) if source_list else user,
                        user=user,
                        timestamp=window_start['timestamp_str'],
                        recommended_action=self._get_recommended_action(count),
                        tags=['frequency_anomaly', 'batch_operation', severity.lower()],
                        metadata={
                            'count': count,
                            'time_window_minutes': self.time_window_minutes,
                            'threshold': self.threshold,
                            'alert_count_in_window': count,
                        }
                    )
                    frequency_alerts.append(frequency_alert)

                    # 跳过已处理的窗口
                    i += 1
                else:
                    i += 1

        return frequency_alerts

    def _get_severity_by_repeat_count(self, count: int) -> str:
        """根据重复次数确定严重级别

        Args:
            count: 告警次数

        Returns:
            str: 严重级别
        """
        if count >= 5:
            return 'CRITICAL'
        elif count >= 3:
            return 'HIGH'
        return 'MEDIUM'

    def _get_recommended_action(self, count: int) -> str:
        """返回频率异常告警的建议操作

        Args:
            count: 告警次数

        Returns:
            str: 建议操作描述
        """
        if count >= 5:
            return "批量操作风险极高，建议立即核查该操作者的所有记录并确认数据安全"
        elif count >= 3:
            return "频繁操作建议核实是否为正常业务需求"
        return "建议关注该操作的后续行为"