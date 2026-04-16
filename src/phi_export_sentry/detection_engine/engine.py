"""
检测引擎整合器 DetectionEngine
整合 regex_detector、filename_analyzer、keyword_detector，
输出统一威胁报告
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any, Tuple
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed
import multiprocessing

from .regex_detector import RegexDetector, MatchResult
from .filename_analyzer import FilenameAnalyzer, ContextResult
from .keyword_detector import KeywordDetector, KeywordMatch


@dataclass
class ThreatMatch:
    """统一威胁匹配结果"""
    source: str  # 'regex' / 'filename' / 'keyword'
    pattern_name: str
    label: str
    start: int
    end: int
    text: str
    severity: str
    confidence: float
    context_before: str = ""
    context_after: str = ""


def _scan_file_worker(filepath: str, config_path: str) -> UnifiedThreatReport:
    """并行扫描的工作函数（在子进程中执行）

    Args:
        filepath: 要扫描的文件路径
        config_path: 配置文件路径

    Returns:
        UnifiedThreatReport: 扫描结果
    """
    # 在子进程中创建新的 DetectionEngine 实例
    engine = DetectionEngine(config_path=config_path)
    return engine.scan_file(filepath)


@dataclass
class UnifiedThreatReport:
    """统一威胁报告"""
    source: str  # 'text' / 'file' / 'export_log'
    source_name: str  # 文件路径或日志标识
    timestamp: Optional[str] = None
    threats: List[ThreatMatch] = field(default_factory=list)
    filename_analysis: Optional[ContextResult] = None
    overall_severity: str = "LOW"  # HIGH / MEDIUM / LOW / NONE
    threat_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    is_phi_risk: bool = False
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'source': self.source,
            'source_name': self.source_name,
            'timestamp': self.timestamp,
            'threats': [
                {
                    'source': t.source,
                    'pattern_name': t.pattern_name,
                    'label': t.label,
                    'start': t.start,
                    'end': t.end,
                    'text': t.text,
                    'severity': t.severity,
                    'confidence': t.confidence,
                    'context_before': t.context_before,
                    'context_after': t.context_after,
                }
                for t in self.threats
            ],
            'filename_analysis': {
                'is_phi': self.filename_analysis.is_phi if self.filename_analysis else None,
                'confidence': self.filename_analysis.confidence if self.filename_analysis else None,
                'detected_patterns': self.filename_analysis.detected_patterns if self.filename_analysis else [],
                'risk_indicators': self.filename_analysis.risk_indicators if self.filename_analysis else [],
            } if self.filename_analysis else None,
            'overall_severity': self.overall_severity,
            'threat_count': self.threat_count,
            'high_count': self.high_count,
            'medium_count': self.medium_count,
            'low_count': self.low_count,
            'is_phi_risk': self.is_phi_risk,
            'recommendations': self.recommendations,
        }


@dataclass
class AggregatedThreatReport:
    """聚合威胁报告"""
    reports: List[UnifiedThreatReport]
    total_threats: int = 0
    total_high: int = 0
    total_medium: int = 0
    total_low: int = 0
    total_files: int = 0
    phi_risk_files: List[str] = field(default_factory=list)
    severity_summary: Dict[str, int] = field(default_factory=dict)
    phi_type_summary: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'total_threats': self.total_threats,
            'total_high': self.total_high,
            'total_medium': self.total_medium,
            'total_low': self.total_low,
            'total_files': self.total_files,
            'phi_risk_files': self.phi_risk_files,
            'severity_summary': self.severity_summary,
            'phi_type_summary': self.phi_type_summary,
            'reports': [r.to_dict() for r in self.reports],
        }


class DetectionEngine:
    """PHI 检测引擎整合器

    整合正则检测器、文件名分析器、关键词检测器，
    提供统一的 PHI 检测接口。
    """

    def __init__(self, config_path: Optional[str] = None):
        """初始化检测引擎

        Args:
            config_path: PHI 模式配置文件路径（YAML）
        """
        if config_path is None:
            # 默认配置路径
            base_dir = Path(__file__).parent.parent.parent.parent
            config_path = base_dir / "config" / "phi_patterns.yaml"

        self.config_path = str(config_path)
        self.regex_detector = RegexDetector(self.config_path)
        self.filename_analyzer = FilenameAnalyzer(self.config_path)
        self.keyword_detector = KeywordDetector(self.config_path)

        # severity 优先级
        self.severity_priority = {'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0}

    def scan_text(
        self,
        text: str,
        source: str = 'text',
        source_name: str = ''
    ) -> UnifiedThreatReport:
        """扫描文本内容中的 PHI

        Args:
            text: 待扫描的文本内容
            source: 来源标识 ('text' / 'file' / 'export_log')
            source_name: 来源名称（文件路径或日志标识）

        Returns:
            UnifiedThreatReport: 统一威胁报告
        """
        report = UnifiedThreatReport(source=source, source_name=source_name)

        # 1. 正则检测
        regex_results = self.regex_detector.detect(text)
        for result in regex_results:
            threat = ThreatMatch(
                source='regex',
                pattern_name=result.pattern_name,
                label=result.label,
                start=result.start,
                end=result.end,
                text=result.text,
                severity=result.severity,
                confidence=result.confidence,
            )
            report.threats.append(threat)

        # 2. 关键词检测
        keyword_results = self.keyword_detector.detect_in_text(text)
        for result in keyword_results:
            threat = ThreatMatch(
                source='keyword',
                pattern_name=result.label,
                label=result.label,
                start=result.position,
                end=result.position + len(result.keyword),
                text=result.keyword,
                severity=result.severity,
                confidence=0.8,  # 关键词检测置信度
                context_before=result.context_before,
                context_after=result.context_after,
            )
            report.threats.append(threat)

        # 3. 如果是文件路径，额外进行文件名分析
        if source == 'file' and source_name:
            filename_result = self.filename_analyzer.analyze_file(source_name)
            report.filename_analysis = filename_result
            if filename_result.is_phi:
                # 将文件名分析结果也转为威胁
                threat = ThreatMatch(
                    source='filename',
                    pattern_name='filename_context',
                    label='文件名PHI风险',
                    start=0,
                    end=len(source_name),
                    text=source_name,
                    severity='HIGH' if filename_result.confidence >= 0.7 else 'MEDIUM',
                    confidence=filename_result.confidence,
                )
                report.threats.append(threat)

        # 4. 统计和汇总
        self._aggregate_report(report)

        return report

    def scan_file(self, filepath: str) -> UnifiedThreatReport:
        """扫描文件中的 PHI

        Args:
            filepath: 文件路径

        Returns:
            UnifiedThreatReport: 统一威胁报告
        """
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"文件不存在: {filepath}")

        report = UnifiedThreatReport(source='file', source_name=str(filepath))

        # 1. 文件名分析
        filename_result = self.filename_analyzer.analyze_file(str(filepath))
        report.filename_analysis = filename_result
        if filename_result.is_phi:
            threat = ThreatMatch(
                source='filename',
                pattern_name='filename_context',
                label='文件名PHI风险',
                start=0,
                end=len(path.name),
                text=path.name,
                severity='HIGH' if filename_result.confidence >= 0.7 else 'MEDIUM',
                confidence=filename_result.confidence,
            )
            report.threats.append(threat)

        # 2. 根据文件类型选择检测策略
        file_ext = path.suffix.lower()

        try:
            if file_ext in ['.txt', '.csv', '.log', '.sql', '.xml', '.json']:
                # 文本文件：读取内容并检测
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    # 正则检测
                    regex_results = self.regex_detector.detect(content)
                    for result in regex_results:
                        threat = ThreatMatch(
                            source='regex',
                            pattern_name=result.pattern_name,
                            label=result.label,
                            start=result.start,
                            end=result.end,
                            text=result.text[:200],  # 限制上下文长度
                            severity=result.severity,
                            confidence=result.confidence,
                        )
                        report.threats.append(threat)

                    # 关键词检测
                    keyword_results = self.keyword_detector.detect_in_text(content)
                    for result in keyword_results:
                        threat = ThreatMatch(
                            source='keyword',
                            pattern_name=result.label,
                            label=result.label,
                            start=result.position,
                            end=result.position + len(result.keyword),
                            text=result.keyword,
                            severity=result.severity,
                            confidence=0.8,
                            context_before=result.context_before[:100],
                            context_after=result.context_after[:100],
                        )
                        report.threats.append(threat)

            elif file_ext in ['.xlsx', '.xls']:
                # Excel 文件：使用 pandas 读取
                try:
                    import pandas as pd
                    # 读取所有sheet
                    excel_file = pd.ExcelFile(filepath)
                    for sheet_name in excel_file.sheet_names:
                        df = pd.read_excel(filepath, sheet_name=sheet_name, dtype=str)
                        for col in df.columns:
                            # 检测列名
                            col_results = self.regex_detector.detect(col)
                            for result in col_results:
                                threat = ThreatMatch(
                                    source='regex',
                                    pattern_name=f'excel_col:{result.pattern_name}',
                                    label=result.label,
                                    start=0,
                                    end=len(col),
                                    text=col,
                                    severity=result.severity,
                                    confidence=result.confidence,
                                )
                                report.threats.append(threat)

                            # 检测列值
                            for idx, value in df[col].dropna().items():
                                if isinstance(value, str) and len(value) < 1000:
                                    regex_results = self.regex_detector.detect(value)
                                    for result in regex_results:
                                        threat = ThreatMatch(
                                            source='regex',
                                            pattern_name=f'excel:{result.pattern_name}',
                                            label=result.label,
                                            start=result.start,
                                            end=result.end,
                                            text=result.text,
                                            severity=result.severity,
                                            confidence=result.confidence,
                                        )
                                        report.threats.append(threat)
                except ImportError:
                    # 没有 pandas 时跳过 Excel 详细内容检测
                    pass

        except Exception as e:
            # 文件读取错误不影响整体检测
            report.recommendations.append(f"文件读取警告: {str(e)}")

        # 3. 统计和汇总
        self._aggregate_report(report)

        return report

    def scan_export_log(self, log_entry: Dict[str, Any]) -> UnifiedThreatReport:
        """扫描数据库导出日志条目

        Args:
            log_entry: 导出日志条目，包含以下字段：
                - operation: 操作类型
                - table_names: 表名列表
                - field_names: 字段名列表
                - export_path: 导出路径
                - user: 操作者
                - timestamp: 时间戳
                - sql: SQL 语句（可选）

        Returns:
            UnifiedThreatReport: 统一威胁报告
        """
        source_name = log_entry.get('export_path', log_entry.get('operation', 'unknown'))
        report = UnifiedThreatReport(
            source='export_log',
            source_name=str(source_name),
            timestamp=log_entry.get('timestamp'),
        )

        # 1. 检测导出路径
        export_path = log_entry.get('export_path', '')
        if export_path:
            path_results = self.regex_detector.detect_in_paths([export_path])
            for result in path_results:
                threat = ThreatMatch(
                    source='regex',
                    pattern_name=result.pattern_name,
                    label=result.label,
                    start=result.start,
                    end=result.end,
                    text=result.text,
                    severity=result.severity,
                    confidence=result.confidence,
                )
                report.threats.append(threat)

            # 路径关键词检测
            keyword_results = self.keyword_detector.detect_in_text(export_path)
            for result in keyword_results:
                threat = ThreatMatch(
                    source='keyword',
                    pattern_name=result.label,
                    label=result.label,
                    start=result.position,
                    end=result.position + len(result.keyword),
                    text=result.keyword,
                    severity=result.severity,
                    confidence=0.8,
                    context_before=result.context_before,
                    context_after=result.context_after,
                )
                report.threats.append(threat)

            # 文件名分析
            path_obj = Path(export_path)
            filename_result = self.filename_analyzer.analyze_file(path_obj.name)
            report.filename_analysis = filename_result
            if filename_result.is_phi:
                threat = ThreatMatch(
                    source='filename',
                    pattern_name='filename_context',
                    label='文件名PHI风险',
                    start=0,
                    end=len(path_obj.name),
                    text=path_obj.name,
                    severity='HIGH' if filename_result.confidence >= 0.7 else 'MEDIUM',
                    confidence=filename_result.confidence,
                )
                report.threats.append(threat)

        # 2. 检测字段名
        field_names = log_entry.get('field_names', [])
        for field in field_names:
            if isinstance(field, str):
                results = self.regex_detector.detect(field)
                for result in results:
                    threat = ThreatMatch(
                        source='regex',
                        pattern_name=f'field:{result.pattern_name}',
                        label=result.label,
                        start=result.start,
                        end=result.end,
                        text=result.text,
                        severity=result.severity,
                        confidence=result.confidence,
                    )
                    report.threats.append(threat)

        # 3. 检测 SQL 语句
        sql = log_entry.get('sql', '')
        if sql:
            # 正则检测
            sql_results = self.regex_detector.detect(sql)
            for result in sql_results:
                threat = ThreatMatch(
                    source='regex',
                    pattern_name=f'sql:{result.pattern_name}',
                    label=result.label,
                    start=result.start,
                    end=result.end,
                    text=result.text[:200],
                    severity=result.severity,
                    confidence=result.confidence,
                )
                report.threats.append(threat)

            # SQL 关键词检测
            keyword_results = self.keyword_detector.detect_in_sql(sql)
            for result in keyword_results:
                threat = ThreatMatch(
                    source='keyword',
                    pattern_name=result.source,
                    label=result.label,
                    start=result.position,
                    end=result.position + len(result.keyword),
                    text=result.keyword,
                    severity=result.severity,
                    confidence=0.8,
                    context_before=result.context_before,
                    context_after=result.context_after,
                )
                report.threats.append(threat)

        # 4. 统计和汇总
        self._aggregate_report(report)

        return report

    def _aggregate_report(self, report: UnifiedThreatReport):
        """聚合威胁报告，统计各严重级别数量，生成建议

        Args:
            report: 统一威胁报告
        """
        # 统计
        report.high_count = sum(1 for t in report.threats if t.severity == 'HIGH')
        report.medium_count = sum(1 for t in report.threats if t.severity == 'MEDIUM')
        report.low_count = sum(1 for t in report.threats if t.severity == 'LOW')
        report.threat_count = len(report.threats)

        # 确定总体严重级别
        if report.high_count > 0:
            report.overall_severity = 'HIGH'
        elif report.medium_count > 0:
            report.overall_severity = 'MEDIUM'
        elif report.low_count > 0:
            report.overall_severity = 'LOW'
        else:
            report.overall_severity = 'NONE'

        # PHI 风险判断
        report.is_phi_risk = (
            report.high_count > 0 or
            (report.medium_count > 0 and report.threat_count >= 2) or
            (report.filename_analysis is not None and report.filename_analysis.is_phi)
        )

        # 生成建议
        if report.overall_severity == 'HIGH':
            report.recommendations.append("高风险：立即核查该文件/日志的合规性")
            report.recommendations.append("建议检查是否发生 PHI 外泄")
        elif report.overall_severity == 'MEDIUM':
            report.recommendations.append("中风险：建议检查文件内容是否含 PHI")
            report.recommendations.append("确认导出操作是否经过授权")
        elif report.filename_analysis and report.filename_analysis.is_phi:
            report.recommendations.append("文件名存在 PHI 风险，建议核实")
        else:
            report.recommendations.append("未检测到明显 PHI 泄露风险")

    def aggregate_threats(
        self,
        reports: List[UnifiedThreatReport]
    ) -> AggregatedThreatReport:
        """聚合多个威胁报告

        Args:
            reports: 统一威胁报告列表

        Returns:
            AggregatedThreatReport: 聚合威胁报告
        """
        aggregated = AggregatedThreatReport(reports=reports)

        # 统计
        aggregated.total_threats = sum(r.threat_count for r in reports)
        aggregated.total_high = sum(r.high_count for r in reports)
        aggregated.total_medium = sum(r.medium_count for r in reports)
        aggregated.total_low = sum(r.low_count for r in reports)
        aggregated.total_files = len(reports)

        # PHI 风险文件列表
        for r in reports:
            if r.is_phi_risk:
                aggregated.phi_risk_files.append(r.source_name)

        # 严重级别汇总
        aggregated.severity_summary = {
            'HIGH': aggregated.total_high,
            'MEDIUM': aggregated.total_medium,
            'LOW': aggregated.total_low,
            'NONE': aggregated.total_files - aggregated.total_threats,
        }

        # PHI 类型汇总
        phi_types: Dict[str, int] = {}
        for r in reports:
            for t in r.threats:
                phi_type = t.pattern_name.split(':')[0]  # 去掉前缀
                phi_types[phi_type] = phi_types.get(phi_type, 0) + 1
        aggregated.phi_type_summary = phi_types

        return aggregated

    def scan_directory(
        self,
        directory: str,
        extensions: Optional[List[str]] = None
    ) -> AggregatedThreatReport:
        """扫描目录下的所有文件

        Args:
            directory: 目录路径
            extensions: 要扫描的文件扩展名列表，如 ['.txt', '.csv', '.xlsx']

        Returns:
            AggregatedThreatReport: 聚合威胁报告
        """
        if extensions is None:
            extensions = ['.txt', '.csv', '.log', '.sql', '.xlsx', '.xls', '.json', '.xml']

        reports: List[UnifiedThreatReport] = []
        dir_path = Path(directory)

        if not dir_path.exists() or not dir_path.is_dir():
            raise NotADirectoryError(f"目录不存在: {directory}")

        for filepath in dir_path.rglob('*'):
            if filepath.is_file() and filepath.suffix.lower() in extensions:
                try:
                    report = self.scan_file(str(filepath))
                    reports.append(report)
                except Exception as e:
                    # 记录错误但继续扫描其他文件
                    error_report = UnifiedThreatReport(
                        source='file',
                        source_name=str(filepath),
                    )
                    error_report.recommendations.append(f"扫描错误: {str(e)}")
                    reports.append(error_report)

        return self.aggregate_threats(reports)

    def parallel_scan(
        self,
        directory: str,
        max_workers: int = 4,
        extensions: Optional[List[str]] = None
    ) -> AggregatedThreatReport:
        """并行扫描目录下的所有文件

        使用 ProcessPoolExecutor 并行处理多个文件，提升大目录扫描性能。

        Args:
            directory: 目录路径
            max_workers: 最大并行工作进程数，默认为 4
            extensions: 要扫描的文件扩展名列表

        Returns:
            AggregatedThreatReport: 聚合威胁报告
        """
        if extensions is None:
            extensions = ['.txt', '.csv', '.log', '.sql', '.xlsx', '.xls', '.json', '.xml']

        dir_path = Path(directory)

        if not dir_path.exists() or not dir_path.is_dir():
            raise NotADirectoryError(f"目录不存在: {directory}")

        # 收集所有待扫描文件
        filepaths = [
            str(f) for f in dir_path.rglob('*')
            if f.is_file() and f.suffix.lower() in extensions
        ]

        if not filepaths:
            return self.aggregate_threats([])

        # 如果文件数量少于 2，使用顺序扫描
        if len(filepaths) < 2:
            reports = []
            for fp in filepaths:
                try:
                    reports.append(self.scan_file(fp))
                except Exception as e:
                    error_report = UnifiedThreatReport(source='file', source_name=fp)
                    error_report.recommendations.append(f"扫描错误: {str(e)}")
                    reports.append(error_report)
            return self.aggregate_threats(reports)

        # 使用并行扫描
        reports: List[UnifiedThreatReport] = []

        # 注意：由于 DetectionEngine 包含不可序列化的对象（检测器），
        # 我们传递配置路径给子进程，让子进程创建新的 DetectionEngine 实例
        config_path = self.config_path

        # 根据 CPU 核心数调整 max_workers
        cpu_count = multiprocessing.cpu_count()
        actual_workers = min(max_workers, cpu_count, len(filepaths))

        with ProcessPoolExecutor(max_workers=actual_workers) as executor:
            # 提交所有任务
            future_to_path = {
                executor.submit(_scan_file_worker, fp, config_path): fp
                for fp in filepaths
            }

            # 收集结果
            for future in as_completed(future_to_path):
                filepath = future_to_path[future]
                try:
                    report = future.result()
                    reports.append(report)
                except Exception as e:
                    # 记录错误但继续处理其他文件
                    error_report = UnifiedThreatReport(
                        source='file',
                        source_name=filepath,
                    )
                    error_report.recommendations.append(f"扫描错误: {str(e)}")
                    reports.append(error_report)

        return self.aggregate_threats(reports)
