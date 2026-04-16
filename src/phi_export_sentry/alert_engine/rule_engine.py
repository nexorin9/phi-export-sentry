"""
告警规则引擎

支持 severity 阈值规则、频率阈值规则、血缘缺失规则，
输出统一格式的 AlertRecord。
"""

import yaml
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any, Set
from pathlib import Path


@dataclass
class AlertRecord:
    """告警记录"""
    rule_name: str
    rule_type: str  # 'severity' / 'frequency' / 'lineage_missing'
    severity: str  # HIGH / MEDIUM / LOW / CRITICAL
    title: str
    message: str
    source: str  # 触发告警的来源标识
    user: str = ""  # 操作者
    timestamp: str = ""
    export_path: str = ""
    recommended_action: str = ""
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'rule_name': self.rule_name,
            'rule_type': self.rule_type,
            'severity': self.severity,
            'title': self.title,
            'message': self.message,
            'source': self.source,
            'user': self.user,
            'timestamp': self.timestamp,
            'export_path': self.export_path,
            'recommended_action': self.recommended_action,
            'tags': self.tags,
            'metadata': self.metadata,
        }


class AlertRule(ABC):
    """告警规则基类"""

    def __init__(self, name: str, severity_threshold: str, description: str = ""):
        self.name = name
        self.severity_threshold = severity_threshold
        self.description = description
        # severity 优先级
        self.severity_priority = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0}

    @abstractmethod
    def evaluate(self, threat_reports: List[Any], export_records: List[Any] = None) -> List[AlertRecord]:
        """评估威胁报告和导出记录，返回告警列表"""
        pass

    def exceeds_threshold(self, severity: str) -> bool:
        """判断严重级别是否超过阈值"""
        return self.severity_priority.get(severity, 0) >= self.severity_priority.get(self.severity_threshold, 0)

    def _get_severity(self, threat: Any) -> str:
        """从威胁对象获取严重级别"""
        return getattr(threat, 'severity', None) or getattr(threat, 'overall_severity', 'LOW')


class SeverityRule(AlertRule):
    """Severity 规则：单条 threat 超过阈值即触发"""

    def __init__(
        self,
        name: str = "severity_threshold",
        severity_threshold: str = "HIGH",
        description: str = "单条威胁超过严重级别阈值时触发"
    ):
        super().__init__(name, severity_threshold, description)

    def evaluate(self, threat_reports: List[Any], export_records: List[Any] = None) -> List[AlertRecord]:
        alerts: List[AlertRecord] = []

        for report in threat_reports:
            severity = getattr(report, 'overall_severity', 'NONE')
            if severity == 'NONE':
                continue

            if self.exceeds_threshold(severity):
                # 获取第一个高严重级别的威胁作为代表
                high_threat = None
                for threat in getattr(report, 'threats', []):
                    if self.exceeds_threshold(getattr(threat, 'severity', 'LOW')):
                        high_threat = threat
                        break

                threat_text = ""
                if high_threat:
                    threat_text = getattr(high_threat, 'text', '')[:100]

                alert = AlertRecord(
                    rule_name=self.name,
                    rule_type='severity',
                    severity=severity,
                    title=f"PHI 泄露风险告警 [{severity}]",
                    message=(
                        f"检测到严重级别为 {severity} 的 PHI 泄露风险。"
                        f"来源: {getattr(report, 'source_name', 'unknown')}, "
                        f"威胁数量: {getattr(report, 'threat_count', 0)}, "
                        f"匹配文本: {threat_text}"
                    ),
                    source=getattr(report, 'source_name', ''),
                    user=getattr(report, 'user', ''),
                    timestamp=getattr(report, 'timestamp', ''),
                    export_path=getattr(report, 'export_path', getattr(report, 'source_name', '')),
                    recommended_action=self._get_recommended_action(severity),
                    tags=['phi', 'severity', severity.lower()],
                    metadata={
                        'threat_count': getattr(report, 'threat_count', 0),
                        'high_count': getattr(report, 'high_count', 0),
                        'medium_count': getattr(report, 'medium_count', 0),
                    }
                )
                alerts.append(alert)

        return alerts

    def _get_recommended_action(self, severity: str) -> str:
        if severity == 'CRITICAL' or severity == 'HIGH':
            return "立即核查该导出操作的合规性，确认为已授权的数据导出行为"
        elif severity == 'MEDIUM':
            return "建议核实该导出操作是否经过安全审核"
        else:
            return "建议关注该导出的后续操作"


class FrequencyRule(AlertRule):
    """Frequency 规则：时间窗口内同类操作超过次数触发"""

    def __init__(
        self,
        name: str = "frequency_anomaly",
        time_window_minutes: int = 30,
        threshold: int = 3,
        severity_threshold: str = "MEDIUM",
        description: str = "同一操作者在时间窗口内操作超过阈值时触发"
    ):
        super().__init__(name, severity_threshold, description)
        self.time_window_minutes = time_window_minutes
        self.threshold = threshold

    def evaluate(self, threat_reports: List[Any], export_records: List[Any] = None) -> List[AlertRecord]:
        alerts: List[AlertRecord] = []

        # 按用户分组统计告警
        user_alerts: Dict[str, List[Any]] = {}
        for report in threat_reports:
            user = getattr(report, 'user', '') or getattr(report, 'source_name', 'unknown')
            if not user:
                continue

            # 获取时间戳
            timestamp_str = getattr(report, 'timestamp', '')
            if not timestamp_str:
                continue

            if user not in user_alerts:
                user_alerts[user] = []
            user_alerts[user].append(report)

        # 检查每个用户的告警频率
        for user, reports in user_alerts.items():
            if len(reports) < self.threshold:
                continue

            # 按时间排序
            try:
                reports_sorted = sorted(
                    reports,
                    key=lambda r: datetime.fromisoformat(getattr(r, 'timestamp', '1970-01-01'))
                )
            except (ValueError, TypeError):
                # 时间解析失败，按原始顺序
                reports_sorted = reports

            # 滑动窗口检查频率
            i = 0
            while i < len(reports_sorted):
                window_start = reports_sorted[i]
                window_end_idx = i

                try:
                    start_time = datetime.fromisoformat(getattr(window_start, 'timestamp', '1970-01-01'))
                except (ValueError, TypeError):
                    i += 1
                    continue

                # 找到时间窗口内的所有报告
                count = 1
                for j in range(i + 1, len(reports_sorted)):
                    try:
                        report_time = datetime.fromisoformat(getattr(reports_sorted[j], 'timestamp', '1970-01-01'))
                        if (report_time - start_time).total_seconds() <= self.time_window_minutes * 60:
                            count += 1
                            window_end_idx = j
                        else:
                            break
                    except (ValueError, TypeError):
                        continue

                if count >= self.threshold:
                    # 确定严重级别
                    severity = self._get_severity_by_count(count)

                    alert = AlertRecord(
                        rule_name=self.name,
                        rule_type='frequency',
                        severity=severity,
                        title=f"频繁导出操作告警 [{severity}]",
                        message=(
                            f"操作者 {user} 在 {self.time_window_minutes} 分钟内产生了 {count} 次 PHI 相关导出操作，"
                            f"超过阈值 {self.threshold}。存在批量数据泄露风险。"
                        ),
                        source=', '.join([getattr(r, 'source_name', '') for r in reports_sorted[i:window_end_idx+1]]),
                        user=user,
                        timestamp=getattr(window_start, 'timestamp', ''),
                        recommended_action=self._get_recommended_action(count),
                        tags=['phi', 'frequency', 'batch_export'],
                        metadata={
                            'count': count,
                            'time_window_minutes': self.time_window_minutes,
                            'threshold': self.threshold,
                        }
                    )
                    alerts.append(alert)
                    # 跳过已处理的窗口
                    i = window_end_idx + 1
                else:
                    i += 1

        return alerts

    def _get_severity_by_count(self, count: int) -> str:
        """根据重复次数确定严重级别"""
        if count >= 5:
            return 'CRITICAL'
        elif count >= 3:
            return 'HIGH'
        return 'MEDIUM'

    def _get_recommended_action(self, count: int) -> str:
        if count >= 5:
            return "批量导出风险极高，立即核查该操作者的所有导出记录并确认数据安全"
        elif count >= 3:
            return "频繁导出建议核实是否为正常业务需求"
        return "建议关注该导出的后续操作"


class LineageMissingRule(AlertRule):
    """Lineage Missing 规则：导出的文件不在安全路径且无血缘记录时触发"""

    def __init__(
        self,
        name: str = "lineage_missing",
        safe_paths: Optional[List[str]] = None,
        severity_threshold: str = "HIGH",
        description: str = "导出的 PHI 文件不在安全路径且无血缘记录时触发"
    ):
        super().__init__(name, severity_threshold, description)
        self.safe_paths: List[str] = safe_paths or []

    def evaluate(self, threat_reports: List[Any], export_records: List[Any] = None) -> List[AlertRecord]:
        alerts: List[AlertRecord] = []

        # 建立导出记录的血缘索引
        lineage_index: Dict[str, Set[str]] = {}  # source -> set of paths
        if export_records:
            for record in export_records:
                source = getattr(record, 'source', '') or getattr(record, 'source_name', '')
                path = getattr(record, 'export_path', '') or getattr(record, 'dest_path', '')
                if source and path:
                    if source not in lineage_index:
                        lineage_index[source] = set()
                    lineage_index[source].add(path)

        for report in threat_reports:
            # 跳过非 PHI 风险
            if not getattr(report, 'is_phi_risk', False):
                continue

            severity = getattr(report, 'overall_severity', 'MEDIUM')
            if not self.exceeds_threshold(severity):
                continue

            # 获取路径信息
            export_path = (
                getattr(report, 'export_path', '') or
                getattr(report, 'dest_path', '') or
                getattr(report, 'source_name', '')
            )

            # 检查是否为安全路径
            if self._is_safe_path(export_path):
                continue

            # 检查是否有血缘记录
            source = getattr(report, 'source', '') or getattr(report, 'source_name', '')
            has_lineage = source in lineage_index or export_path in lineage_index.get(source, set())

            if not has_lineage:
                alert = AlertRecord(
                    rule_name=self.name,
                    rule_type='lineage_missing',
                    severity='HIGH',
                    title="PHI 导出缺少血缘追踪记录",
                    message=(
                        f"检测到 PHI 导出操作但未在安全路径中记录。"
                        f"来源: {source}, "
                        f"目标路径: {export_path}, "
                        f"PHI 级别: {severity}。"
                        f"该导出操作缺少合规审核记录。"
                    ),
                    source=source,
                    user=getattr(report, 'user', ''),
                    timestamp=getattr(report, 'timestamp', ''),
                    export_path=export_path,
                    recommended_action="立即核查该导出操作的合规性，确认为已授权的数据导出行为",
                    tags=['phi', 'lineage', 'untracked'],
                    metadata={
                        'phi_severity': severity,
                        'has_lineage': has_lineage,
                    }
                )
                alerts.append(alert)

        return alerts

    def _is_safe_path(self, path: str) -> bool:
        """判断路径是否为安全路径"""
        if not path or not self.safe_paths:
            return False

        path_str = str(Path(path))
        for safe_pattern in self.safe_paths:
            safe_str = str(Path(safe_pattern))
            # 精确匹配
            if path_str == safe_str:
                return True
            # Glob 通配符匹配
            if Path(safe_pattern).match(path_str):
                return True
            # 前缀匹配
            safe_stripped = safe_str.rstrip('/*\\')
            if safe_stripped:
                if path_str.startswith(safe_stripped + '/') or path_str.startswith(safe_stripped + '\\'):
                    return True
        return False


class AlertEngine:
    """告警引擎

    整合多种告警规则，对威胁报告进行评估，输出统一格式的告警列表。
    """

    def __init__(self, config_path: Optional[str] = None):
        """初始化告警引擎

        Args:
            config_path: 告警规则配置文件路径（YAML）
        """
        self.rules: List[AlertRule] = []
        self.suppression_list: Dict[str, datetime] = {}  # rule_name -> suppressed_until

        if config_path is None:
            base_dir = Path(__file__).parent.parent.parent.parent
            config_path = base_dir / "config" / "alert_rules.yaml"

        self.config_path = str(config_path)
        self._load_rules()

    def _load_rules(self):
        """从配置文件加载规则"""
        config_file = Path(self.config_path)
        if not config_file.exists():
            # 使用默认配置
            self._create_default_rules()
            return

        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)

            if not config:
                self._create_default_rules()
                return

            # 加载 SeverityRule
            severity_config = config.get('severity_rule', {})
            if severity_config.get('enabled', True):
                self.rules.append(SeverityRule(
                    name=severity_config.get('name', 'severity_threshold'),
                    severity_threshold=severity_config.get('severity_threshold', 'HIGH'),
                    description=severity_config.get('description', ''),
                ))

            # 加载 FrequencyRule
            frequency_config = config.get('frequency_rule', {})
            if frequency_config.get('enabled', True):
                self.rules.append(FrequencyRule(
                    name=frequency_config.get('name', 'frequency_anomaly'),
                    time_window_minutes=frequency_config.get('time_window_minutes', 30),
                    threshold=frequency_config.get('threshold', 3),
                    severity_threshold=frequency_config.get('severity_threshold', 'MEDIUM'),
                    description=frequency_config.get('description', ''),
                ))

            # 加载 LineageMissingRule
            lineage_config = config.get('lineage_missing_rule', {})
            if lineage_config.get('enabled', True):
                safe_paths = lineage_config.get('safe_paths', [])
                self.rules.append(LineageMissingRule(
                    name=lineage_config.get('name', 'lineage_missing'),
                    safe_paths=safe_paths,
                    severity_threshold=lineage_config.get('severity_threshold', 'HIGH'),
                    description=lineage_config.get('description', ''),
                ))

        except (yaml.YAMLError, IOError) as e:
            # 配置加载失败，使用默认规则
            self._create_default_rules()

    def _create_default_rules(self):
        """创建默认规则"""
        self.rules = [
            SeverityRule(name='severity_threshold', severity_threshold='HIGH'),
            FrequencyRule(name='frequency_anomaly', time_window_minutes=30, threshold=3),
            LineageMissingRule(name='lineage_missing', safe_paths=[]),
        ]

    def add_rule(self, rule: AlertRule):
        """添加告警规则"""
        self.rules.append(rule)

    def remove_rule(self, rule_name: str):
        """移除指定名称的规则"""
        self.rules = [r for r in self.rules if r.name != rule_name]

    def evaluate(
        self,
        threat_reports: List[Any],
        export_records: List[Any] = None
    ) -> List[AlertRecord]:
        """评估威胁报告，返回告警列表

        Args:
            threat_reports: UnifiedThreatReport 列表
            export_records: 导出记录列表（用于血缘追踪）

        Returns:
            List[AlertRecord]: 告警列表
        """
        all_alerts: List[AlertRecord] = []

        for rule in self.rules:
            try:
                alerts = rule.evaluate(threat_reports, export_records)
                # 应用告警抑制
                for alert in alerts:
                    if not self.should_suppress(alert, self.suppression_list.get(rule.name)):
                        all_alerts.append(alert)
            except Exception:
                # 单个规则评估失败不影响整体
                continue

        # 按严重级别排序（处理 None timestamp）
        severity_priority = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        all_alerts.sort(
            key=lambda a: (
                -severity_priority.get(a.severity, 0),
                a.timestamp or '',
            )
        )

        return all_alerts

    def should_suppress(self, alert: AlertRecord, suppressed_until: Optional[datetime] = None) -> bool:
        """判断告警是否应该被抑制

        Args:
            alert: 告警记录
            suppressed_until: 抑制截止时间

        Returns:
            bool: 是否应该抑制
        """
        if suppressed_until is None:
            return False

        return datetime.now() < suppressed_until

    def suppress(self, rule_name: str, minutes: int = 60):
        """抑制指定规则的告警

        Args:
            rule_name: 规则名称
            minutes: 抑制时长（分钟）
        """
        from datetime import timedelta
        self.suppression_list[rule_name] = datetime.now() + timedelta(minutes=minutes)

    def get_suppressed_rules(self) -> Dict[str, datetime]:
        """获取当前被抑制的规则及其截止时间"""
        # 清理已过期的抑制
        now = datetime.now()
        self.suppression_list = {
            k: v for k, v in self.suppression_list.items() if v > now
        }
        return self.suppression_list

    def evaluate_with_aggregation(
        self,
        threat_reports: List[Any],
        export_records: List[Any] = None
    ) -> Dict[str, Any]:
        """评估并聚合结果

        Args:
            threat_reports: UnifiedThreatReport 列表
            export_records: 导出记录列表

        Returns:
            Dict: 包含 alerts 和 summary
        """
        alerts = self.evaluate(threat_reports, export_records)

        # 聚合统计
        summary = {
            'total_alerts': len(alerts),
            'by_severity': {
                'CRITICAL': sum(1 for a in alerts if a.severity == 'CRITICAL'),
                'HIGH': sum(1 for a in alerts if a.severity == 'HIGH'),
                'MEDIUM': sum(1 for a in alerts if a.severity == 'MEDIUM'),
                'LOW': sum(1 for a in alerts if a.severity == 'LOW'),
            },
            'by_rule_type': {
                'severity': sum(1 for a in alerts if a.rule_type == 'severity'),
                'frequency': sum(1 for a in alerts if a.rule_type == 'frequency'),
                'lineage_missing': sum(1 for a in alerts if a.rule_type == 'lineage_missing'),
            },
            'by_user': {},
            'suppressed_rules': list(self.get_suppressed_rules().keys()),
        }

        # 按用户统计
        for alert in alerts:
            user = alert.user or 'unknown'
            if user not in summary['by_user']:
                summary['by_user'][user] = 0
            summary['by_user'][user] += 1

        return {
            'alerts': [a.to_dict() for a in alerts],
            'summary': summary,
        }
