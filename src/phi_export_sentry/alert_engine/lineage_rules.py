"""
血缘缺失告警规则

当文件导出操作无对应安全路径记录，且导出文件名经 PHI 检测为高风险时，
触发 HIGH 级别告警。
"""

from typing import List, Any, Optional
from pathlib import Path

from .rule_engine import AlertRule, AlertRecord


class LineageGapRule(AlertRule):
    """血缘缺失告警规则

    规则逻辑：
    - threat.severity == HIGH AND export_record 不在 safe_paths → 触发 HIGH 告警
    - 用于检测 PHI 数据流向了安全路径之外的未知路径
    """

    def __init__(
        self,
        name: str = "lineage_gap",
        safe_paths: Optional[List[str]] = None,
        severity_threshold: str = "HIGH",
        description: str = "导出的 PHI 文件不在安全路径且无血缘记录时触发"
    ):
        super().__init__(name, severity_threshold, description)
        self.safe_paths: List[str] = safe_paths or []

    def evaluate(
        self,
        threat_reports: List[Any],
        export_records: List[Any] = None
    ) -> List[AlertRecord]:
        """评估威胁报告，检测血缘缺失的 PHI 导出

        Args:
            threat_reports: UnifiedThreatReport 列表
            export_records: 导出记录列表（用于血缘追踪）

        Returns:
            List[AlertRecord]: 血缘缺失告警列表
        """
        alerts: List[AlertRecord] = []

        # 建立血缘索引：export_path -> ExportNode
        lineage_index: dict = {}
        if export_records:
            for record in export_records:
                export_path = getattr(record, 'export_path', '') or getattr(record, 'dest_path', '')
                if export_path:
                    lineage_index[export_path] = record

        for report in threat_reports:
            # 跳过非 PHI 风险
            if not getattr(report, 'is_phi_risk', False):
                continue

            severity = getattr(report, 'overall_severity', 'MEDIUM')

            # 只处理 HIGH severity 的威胁
            if severity != 'HIGH':
                continue

            # 获取目标路径
            export_path = (
                getattr(report, 'export_path', '') or
                getattr(report, 'dest_path', '') or
                getattr(report, 'source_name', '')
            )

            if not export_path:
                continue

            # 检查是否为安全路径
            if self._is_safe_path(export_path):
                continue

            # 检查是否有血缘记录
            has_lineage = export_path in lineage_index

            # 如果没有血缘记录或不在安全路径，触发告警
            if not has_lineage:
                recommended_action = self.get_recommended_action()
                alert = AlertRecord(
                    rule_name=self.name,
                    rule_type='lineage_missing',
                    severity='HIGH',
                    title="PHI 导出缺少血缘追踪记录 [血缘缺失告警]",
                    message=(
                        f"检测到 HIGH 级别 PHI 导出操作，但该操作未在安全路径中记录。"
                        f"来源: {getattr(report, 'source', getattr(report, 'source_name', 'unknown'))}, "
                        f"目标路径: {export_path}, "
                        f"PHI 级别: {severity}。"
                        f"该导出操作缺少合规审核记录，可能存在数据泄露风险。"
                    ),
                    source=getattr(report, 'source', getattr(report, 'source_name', '')),
                    user=getattr(report, 'user', ''),
                    timestamp=getattr(report, 'timestamp', ''),
                    export_path=export_path,
                    recommended_action=recommended_action,
                    tags=['phi', 'lineage_gap', 'high_risk', 'untracked'],
                    metadata={
                        'phi_severity': severity,
                        'has_lineage': has_lineage,
                        'is_safe_path': False,
                    }
                )
                alerts.append(alert)

        return alerts

    def get_recommended_action(self, alert: AlertRecord = None) -> str:
        """返回血缘缺失告警的建议操作

        Args:
            alert: 告警记录（可选）

        Returns:
            str: 建议操作描述
        """
        return "立即核查该导出操作的合规性，确认为已授权的数据导出行为"

    def _is_safe_path(self, path: str) -> bool:
        """判断路径是否为安全路径

        支持 Glob 风格通配符：
        - "*" 匹配任意字符
        - "**" 匹配目录层级

        Args:
            path: 待检查的路径

        Returns:
            bool: 是否为安全路径
        """
        if not path or not self.safe_paths:
            return False

        # 统一使用正斜杠，避免 Windows 路径问题
        path_str = str(Path(path)).replace('\\', '/')
        for safe_pattern in self.safe_paths:
            safe_str = str(Path(safe_pattern)).replace('\\', '/')
            # 精确匹配
            if path_str == safe_str:
                return True
            # Glob 通配符匹配
            if Path(safe_pattern.replace('/', '\\')).match(path.replace('/', '\\')):
                return True
            # 前缀匹配（避免误匹配）
            safe_stripped = safe_str.rstrip('/*')
            if safe_stripped:
                if path_str == safe_stripped:
                    return True
                if path_str.startswith(safe_stripped + '/'):
                    return True
        return False

    def add_safe_path(self, path: str):
        """添加安全路径

        Args:
            path: 安全路径
        """
        if path not in self.safe_paths:
            self.safe_paths.append(path)

    def remove_safe_path(self, path: str):
        """移除安全路径

        Args:
            path: 安全路径
        """
        if path in self.safe_paths:
            self.safe_paths.remove(path)