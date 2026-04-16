"""
数据血缘追踪引擎

根据导出日志中的【源系统 → 导出操作 → 目标路径】链条，
判断 PHI 是否通过已知安全路径（已脱敏）还是未知路径流出。
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from pathlib import Path


@dataclass
class ExportNode:
    """导出节点：记录一次完整的数据导出操作"""
    export_id: str                    # 唯一标识
    system: str                       # 源系统，如 "HIS", "EMR", "LIS"
    operation: str                    # 操作类型，如 "SELECT", "EXPORT", "COPY"
    export_path: str                  # 导出文件路径
    dest_path: str                    # 目标路径（可为空字符串表示无外部导出）
    timestamp: str                    # 时间戳，ISO 格式
    user: str                         # 操作者
    table_names: List[str] = field(default_factory=list)   # 涉及的表名
    field_names: List[str] = field(default_factory=list)   # 涉及的字段名
    file_size: Optional[int] = None   # 文件大小（字节）
    phi_detected: bool = False        # 该导出是否检测到 PHI
    phi_severity: str = "NONE"        # PHI 严重级别：HIGH / MEDIUM / LOW / NONE
    safe_path: bool = False           # 是否为已知安全路径

    def to_dict(self) -> Dict[str, Any]:
        return {
            'export_id': self.export_id,
            'system': self.system,
            'operation': self.operation,
            'export_path': self.export_path,
            'dest_path': self.dest_path,
            'timestamp': self.timestamp,
            'user': self.user,
            'table_names': self.table_names,
            'field_names': self.field_names,
            'file_size': self.file_size,
            'phi_detected': self.phi_detected,
            'phi_severity': self.phi_severity,
            'safe_path': self.safe_path,
        }


@dataclass
class UntrackedExportWarning:
    """未追踪导出警告：PHI 数据流向了安全路径之外的未知路径"""
    export_node: ExportNode
    warning_message: str
    severity: str = "HIGH"
    recommended_action: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            'export_id': self.export_node.export_id,
            'system': self.export_node.system,
            'operation': self.export_node.operation,
            'export_path': self.export_node.export_path,
            'dest_path': self.export_node.dest_path,
            'timestamp': self.export_node.timestamp,
            'user': self.export_node.user,
            'phi_detected': self.export_node.phi_detected,
            'phi_severity': self.export_node.phi_severity,
            'warning_message': self.warning_message,
            'severity': self.severity,
            'recommended_action': self.recommended_action,
        }


class LineageGraph:
    """血缘图：用 dict 建立 system → [export_records] 的映射"""

    def __init__(self):
        # system_name → List[ExportNode]
        self._graph: Dict[str, List[ExportNode]] = {}
        # export_id → ExportNode（全局索引）
        self._by_id: Dict[str, ExportNode] = {}

    def add_node(self, node: ExportNode):
        """添加导出节点到血缘图"""
        if node.system not in self._graph:
            self._graph[node.system] = []
        self._graph[node.system].append(node)
        self._by_id[node.export_id] = node

    def get_by_system(self, system: str) -> List[ExportNode]:
        """获取指定系统的所有导出记录"""
        return self._graph.get(system, [])

    def get_by_id(self, export_id: str) -> Optional[ExportNode]:
        """根据 ID 获取导出节点"""
        return self._by_id.get(export_id)

    def get_all_nodes(self) -> List[ExportNode]:
        """获取所有导出节点"""
        return list(self._by_id.values())

    def get_systems(self) -> List[str]:
        """获取所有源系统名称"""
        return list(self._graph.keys())

    def get_user_exports(self, user: str) -> List[ExportNode]:
        """获取指定用户的所有导出记录"""
        return [n for n in self._by_id.values() if n.user == user]

    def get_recent_exports(self, since_timestamp: str) -> List[ExportNode]:
        """获取指定时间之后的导出记录"""
        return [n for n in self._by_id.values() if n.timestamp >= since_timestamp]

    def summary(self) -> Dict[str, Any]:
        """返回血缘图统计摘要"""
        total = len(self._by_id)
        by_system = {sys: len(nodes) for sys, nodes in self._graph.items()}
        phi_exports = [n for n in self._by_id.values() if n.phi_detected]
        unsafe_exports = [n for n in self._by_id.values() if not n.safe_path and n.phi_detected]
        return {
            'total_exports': total,
            'by_system': by_system,
            'phi_exports': len(phi_exports),
            'unsafe_phi_exports': len(unsafe_exports),
        }


class LineageTracker:
    """数据血缘追踪器

    根据导出日志中的链条，判断 PHI 是否通过已知安全路径流出。
    """

    def __init__(self, safe_paths: Optional[List[str]] = None):
        """初始化追踪器

        Args:
            safe_paths: 已知的脱敏安全路径列表，支持 Glob 风格通配符
                       例如：["/data/backup/*", "/reports/archive/*"]
        """
        self.safe_paths: List[str] = safe_paths or []
        self.lineage_graph = LineageGraph()

    def add_export_record(self, record: ExportNode):
        """添加导出记录到血缘图

        Args:
            record: 导出节点
        """
        self.lineage_graph.add_node(record)

    def add_export_records(self, records: List[ExportNode]):
        """批量添加导出记录"""
        for record in records:
            self.add_export_record(record)

    def is_safe_path(self, path: str) -> bool:
        """判断目标路径是否为已知安全路径

        支持 Glob 风格通配符：
        - "*" 匹配任意字符
        - "**" 匹配目录层级

        Args:
            path: 待检查的路径

        Returns:
            bool: 是否为安全路径
        """
        if not self.safe_paths:
            return False

        path_str = str(Path(path))
        for safe_pattern in self.safe_paths:
            safe_str = str(Path(safe_pattern))
            # 精确匹配
            if path_str == safe_str:
                return True
            # Glob 通配符匹配：path 是否匹配 safe_pattern 代表的路径模式
            if Path(safe_pattern).match(path_str):
                return True
            # 前缀匹配（避免误匹配）：检查 path 是否在 safe_path 目录下
            # 例如 /data/backup/ 匹配 /data/backup/his/export.csv
            # 但 /data/backup  不能匹配 /data/backupfile.csv
            safe_stripped = safe_str.rstrip('/*\\')
            if safe_stripped:
                if path_str == safe_stripped:
                    return True
                if path_str.startswith(safe_stripped + '/') or path_str.startswith(safe_stripped + '\\'):
                    return True
            # 手动处理 ** 通配符：/data/backup/** 匹配 /data/backup/ 下的任意子目录
            if '**' in safe_pattern:
                prefix = safe_pattern.split('**')[0].rstrip('/\\')
                if prefix:
                    if path_str == prefix:
                        return True
                    if path_str.startswith(prefix + '/') or path_str.startswith(prefix + '\\'):
                        return True

        # 不在任何安全路径下
        return False

    def trace_export_chain(self, export_id: str) -> List[ExportNode]:
        """追踪指定导出操作的完整链条

        对于简单的单次导出操作，直接返回该节点。
        对于有上下游关系的导出操作，返回完整的传导链。

        Args:
            export_id: 导出记录 ID

        Returns:
            List[ExportNode]: 导出链（从源到目标的节点序列）
        """
        node = self.lineage_graph.get_by_id(export_id)
        if not node:
            return []

        # 当前实现为单节点，后续可扩展为链式追溯
        return [node]

    def detect_untracked_export(
        self,
        threat_reports: List[Any],
        safe_paths: Optional[List[str]] = None
    ) -> List[UntrackedExportWarning]:
        """检测未在安全路径中的 PHI 导出操作

        规则：
        - PHI 导出的目标路径不在 safe_paths 中 → HIGH 告警
        - PHI 导出的目标路径不在 safe_paths 中但 severity = MEDIUM → MEDIUM 告警
        - 已标记为 safe_path 的 PHI 导出 → 不告警

        Args:
            threat_reports: 威胁报告列表（UnifiedThreatReport）
            safe_paths: 额外传入的安全路径（覆盖实例初始化时的配置）

        Returns:
            List[UntrackedExportWarning]: 未追踪导出的告警列表
        """
        if safe_paths is not None:
            effective_safe_paths = safe_paths
        else:
            effective_safe_paths = self.safe_paths

        warnings: List[UntrackedExportWarning] = []

        for report in threat_reports:
            # 跳过无 PHI 风险的报告
            if not getattr(report, 'is_phi_risk', False):
                continue

            # 跳过已标记为安全路径的导出
            if getattr(report, 'safe_path', False):
                continue

            # 获取目标路径
            dest_path = getattr(report, 'dest_path', '') or getattr(report, 'export_path', '')

            # 判断是否为安全路径
            if self.is_safe_path(dest_path):
                continue

            # 构建 ExportNode（从报告中提取）
            export_node = self._report_to_export_node(report)
            severity = getattr(report, 'overall_severity', 'HIGH')

            # 生成告警消息
            warning_msg = (
                f"PHI 导出操作未在安全路径中记录。"
                f"系统: {export_node.system}, "
                f"操作者: {export_node.user}, "
                f"目标路径: {dest_path}, "
                f"PHI 级别: {severity}"
            )

            action = self._get_recommended_action(severity)

            warning = UntrackedExportWarning(
                export_node=export_node,
                warning_message=warning_msg,
                severity='HIGH' if severity == 'HIGH' else 'MEDIUM',
                recommended_action=action,
            )
            warnings.append(warning)

        return warnings

    def _report_to_export_node(self, report: Any) -> ExportNode:
        """将 UnifiedThreatReport 转换为 ExportNode"""
        return ExportNode(
            export_id=getattr(report, 'source_name', str(id(report))),
            system=getattr(report, 'source', 'unknown'),
            operation='UNKNOWN',
            export_path=getattr(report, 'source_name', ''),
            dest_path=getattr(report, 'dest_path', ''),
            timestamp=getattr(report, 'timestamp', ''),
            user=getattr(report, 'user', 'unknown'),
            phi_detected=getattr(report, 'is_phi_risk', False),
            phi_severity=getattr(report, 'overall_severity', 'NONE'),
        )

    def _get_recommended_action(self, severity: str) -> str:
        """根据严重级别返回建议操作"""
        if severity == 'HIGH':
            return "立即核查该导出操作的合规性，确认为已授权的数据导出行为"
        elif severity == 'MEDIUM':
            return "建议核实该导出操作是否经过安全审核"
        else:
            return "建议将该路径添加到安全路径配置或确认为合规导出"

    def mark_safe_path(self, export_id: str):
        """将指定导出记录标记为安全路径（已审核/已脱敏）"""
        node = self.lineage_graph.get_by_id(export_id)
        if node:
            node.safe_path = True

    def mark_phi_detected(self, export_id: str, severity: str = 'HIGH'):
        """标记指定导出记录检测到 PHI"""
        node = self.lineage_graph.get_by_id(export_id)
        if node:
            node.phi_detected = True
            node.phi_severity = severity

    def get_phi_exports(self) -> List[ExportNode]:
        """获取所有检测到 PHI 的导出记录"""
        return [n for n in self.lineage_graph.get_all_nodes() if n.phi_detected]

    def get_unsafe_phi_exports(self) -> List[ExportNode]:
        """获取所有检测到 PHI 且目标路径不安全的导出记录"""
        return [
            n for n in self.lineage_graph.get_all_nodes()
            if n.phi_detected and not n.safe_path
        ]

    def get_exports_by_user(self, user: str) -> List[ExportNode]:
        """获取指定用户的所有导出记录"""
        return self.lineage_graph.get_user_exports(user)

    def get_exports_by_system(self, system: str) -> List[ExportNode]:
        """获取指定系统的所有导出记录"""
        return self.lineage_graph.get_by_system(system)

    def to_dict(self) -> Dict[str, Any]:
        """返回追踪器状态的字典表示"""
        return {
            'safe_paths': self.safe_paths,
            'graph_summary': self.lineage_graph.summary(),
            'total_exports': len(self.lineage_graph.get_all_nodes()),
            'phi_exports': len(self.get_phi_exports()),
            'unsafe_phi_exports': len(self.get_unsafe_phi_exports()),
        }
