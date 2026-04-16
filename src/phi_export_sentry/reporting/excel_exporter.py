"""
Excel 巡查报告导出器

生成多 Sheet 的 Excel 格式巡查报告，包含：
- 总览 Sheet（统计数据）
- 告警详情 Sheet
- PHI 泄露风险文件清单 Sheet
支持导出后人工补充「处置结果」。
"""

from datetime import datetime
from pathlib import Path
from typing import List, Optional, Dict, Any

from ..detection_engine.engine import AggregatedThreatReport, UnifiedThreatReport
from ..alert_engine.rule_engine import AlertRecord


class ExcelExporter:
    """Excel 巡查报告导出器

    生成包含总览、告警详情、PHI 风险文件清单的 Excel 报告。
    """

    def __init__(self):
        """初始化 Excel 导出器"""
        self.severity_colors = {
            'CRITICAL': 'FFdc3545',  # 红色
            'HIGH': 'FFfd7e14',       # 橙色
            'MEDIUM': 'FFffc107',     # 黄色
            'LOW': 'FF28a745',        # 绿色
            'NONE': 'FF6c757d',       # 灰色
        }

    def export(
        self,
        file_path: str,
        aggregated: AggregatedThreatReport,
        alerts: List[AlertRecord],
        threats: Optional[List[UnifiedThreatReport]] = None
    ) -> str:
        """导出 Excel 报告

        Args:
            file_path: 输出文件路径
            aggregated: 聚合威胁报告
            alerts: 告警列表
            threats: 威胁报告列表（可选）

        Returns:
            str: 输出文件路径
        """
        try:
            import openpyxl
        except ImportError:
            raise ImportError("openpyxl 未安装，请运行: pip install openpyxl")

        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        from openpyxl.utils import get_column_letter

        wb = Workbook()

        # 1. 总览 Sheet
        self._create_summary_sheet(wb, aggregated, alerts)

        # 2. 告警详情 Sheet
        self._create_alerts_sheet(wb, alerts)

        # 3. PHI 泄露风险文件清单 Sheet
        self._create_phi_files_sheet(wb, aggregated, threats or [])

        # 4. 处置结果 Sheet（空表，供人工补充）
        self._create_disposition_sheet(wb, alerts)

        # 保存文件
        output_path = Path(file_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        wb.save(str(output_path))

        return str(output_path)

    def _create_summary_sheet(
        self,
        wb,
        aggregated: AggregatedThreatReport,
        alerts: List[AlertRecord]
    ):
        """创建总览 Sheet

        Args:
            wb: Workbook 对象
            aggregated: 聚合威胁报告
            alerts: 告警列表
        """
        ws = wb.active
        ws.title = "总览"

        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

        # 定义样式
        header_font = Font(name='Microsoft YaHei', size=14, bold=True, color='FFFFFF')
        header_fill = PatternFill(start_color='1a1a2e', end_color='1a1a2e', fill_type='solid')
        subheader_font = Font(name='Microsoft YaHei', size=11, bold=True)
        subheader_fill = PatternFill(start_color='e8f4f8', end_color='e8f4f8', fill_type='solid')
        value_font = Font(name='Microsoft YaHei', size=12)
        center_align = Alignment(horizontal='center', vertical='center')
        left_align = Alignment(horizontal='left', vertical='center')

        thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )

        # 标题行
        ws.merge_cells('A1:D1')
        ws['A1'] = 'PHI 泄露巡查报告总览'
        ws['A1'].font = Font(name='Microsoft YaHei', size=18, bold=True, color='FFFFFF')
        ws['A1'].fill = PatternFill(start_color='1a1a2e', end_color='1a1a2e', fill_type='solid')
        ws['A1'].alignment = center_align

        # 生成时间
        ws.merge_cells('A2:D2')
        ws['A2'] = f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        ws['A2'].font = Font(name='Microsoft YaHei', size=10, color='666666')
        ws['A2'].alignment = center_align

        # 空行
        ws.append([])

        # 统计信息
        row = 4
        ws.append(['统计项目', '数值', '说明', ''])
        for col in range(1, 5):
            cell = ws.cell(row=row, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_align
            cell.border = thin_border

        # 数据行
        stats_data = [
            ('总文件数', aggregated.total_files, '扫描的文件总数', ''),
            ('PHI 风险文件', len(aggregated.phi_risk_files), '存在 PHI 泄露风险的文件数', ''),
            ('总威胁数', aggregated.total_threats, '检测到的 PHI 威胁总数', ''),
            ('HIGH 级别', aggregated.total_high, '高严重级别威胁数', '🔴'),
            ('MEDIUM 级别', aggregated.total_medium, '中严重级别威胁数', '🟡'),
            ('LOW 级别', aggregated.total_low, '低严重级别威胁数', '🟢'),
            ('告警总数', len(alerts), '触发的告警总数', ''),
            ('CRITICAL 告警', sum(1 for a in alerts if a.severity == 'CRITICAL'), '紧急告警数', '🚨'),
        ]

        for stat_row in stats_data:
            ws.append(list(stat_row))
            row += 1
            for col in range(1, 5):
                cell = ws.cell(row=row, column=col)
                cell.font = value_font
                cell.alignment = left_align if col <= 2 else left_align
                cell.border = thin_border
                if col == 1:
                    cell.fill = PatternFill(start_color='f8f9fa', end_color='f8f9fa', fill_type='solid')

        # 空行
        ws.append([])

        # PHI 类型分布
        row += 1
        ws.append(['PHI 类型', '数量', '占比', ''])
        for col in range(1, 5):
            cell = ws.cell(row=row, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_align
            cell.border = thin_border

        total_phi = sum(aggregated.phi_type_summary.values()) if aggregated.phi_type_summary else 0
        for phi_type, count in sorted(
            aggregated.phi_type_summary.items(),
            key=lambda x: -x[1]
        ) if aggregated.phi_type_summary else []:
            row += 1
            percentage = f"{(count / total_phi * 100):.1f}%" if total_phi > 0 else "0%"
            ws.append([phi_type, count, percentage, ''])
            for col in range(1, 5):
                cell = ws.cell(row=row, column=col)
                cell.font = value_font
                cell.alignment = left_align
                cell.border = thin_border

        # 按规则类型统计告警
        row += 2
        ws.append(['告警规则类型', '数量', ''])
        for col in range(1, 4):
            cell = ws.cell(row=row, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_align
            cell.border = thin_border

        rule_type_counts = {}
        for alert in alerts:
            rule_type = alert.rule_type or 'unknown'
            rule_type_counts[rule_type] = rule_type_counts.get(rule_type, 0) + 1

        rule_type_labels = {
            'severity': '严重级别告警',
            'frequency': '频率异常告警',
            'lineage_missing': '血缘缺失告警',
        }

        for rule_type, count in sorted(rule_type_counts.items(), key=lambda x: -x[1]):
            row += 1
            ws.append([rule_type_labels.get(rule_type, rule_type), count, ''])
            for col in range(1, 4):
                cell = ws.cell(row=row, column=col)
                cell.font = value_font
                cell.alignment = left_align
                cell.border = thin_border

        # 设置列宽
        ws.column_dimensions['A'].width = 20
        ws.column_dimensions['B'].width = 15
        ws.column_dimensions['C'].width = 30
        ws.column_dimensions['D'].width = 15

    def _create_alerts_sheet(self, wb, alerts: List[AlertRecord]):
        """创建告警详情 Sheet

        Args:
            wb: Workbook 对象
            alerts: 告警列表
        """
        ws = wb.create_sheet(title="告警详情")

        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        from openpyxl.utils import get_column_letter

        header_font = Font(name='Microsoft YaHei', size=11, bold=True, color='FFFFFF')
        header_fill = PatternFill(start_color='1a1a2e', end_color='1a1a2e', fill_type='solid')
        value_font = Font(name='Microsoft YaHei', size=10)
        center_align = Alignment(horizontal='center', vertical='center')
        left_align = Alignment(horizontal='left', vertical='center', wrap_text=True)

        thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )

        severity_fills = {
            'CRITICAL': PatternFill(start_color='FFdc3545', end_color='FFdc3545', fill_type='solid'),
            'HIGH': PatternFill(start_color='FFfd7e14', end_color='FFfd7e14', fill_type='solid'),
            'MEDIUM': PatternFill(start_color='FFffc107', end_color='FFffc107', fill_type='solid'),
            'LOW': PatternFill(start_color='FF28a745', end_color='FF28a745', fill_type='solid'),
        }

        # 表头
        headers = ['序号', '严重级别', '告警类型', '告警标题', '来源', '操作者', '时间', '建议操作', '处置状态', '处置人', '处置时间', '备注']
        ws.append(headers)
        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_align
            cell.border = thin_border

        # 数据行
        for idx, alert in enumerate(alerts, 1):
            severity_fill = severity_fills.get(alert.severity, PatternFill())

            rule_type_labels = {
                'severity': '严重级别',
                'frequency': '频率异常',
                'lineage_missing': '血缘缺失',
            }

            row_data = [
                idx,
                alert.severity,
                rule_type_labels.get(alert.rule_type, alert.rule_type or ''),
                alert.title,
                alert.source,
                alert.user or '未知',
                alert.timestamp or '未知',
                alert.recommended_action,
                '',  # 处置状态 - 预留列
                '',  # 处置人 - 预留列
                '',  # 处置时间 - 预留列
                '',  # 备注 - 预留列
            ]

            ws.append(row_data)

            for col in range(1, len(headers) + 1):
                cell = ws.cell(row=idx + 1, column=col)
                cell.font = value_font
                cell.alignment = left_align
                cell.border = thin_border

                # 严重级别列着色
                if col == 2:
                    cell.fill = severity_fill
                    cell.font = Font(name='Microsoft YaHei', size=10, bold=True, color='FFFFFF')

        # 设置列宽
        col_widths = [8, 10, 12, 30, 40, 15, 20, 40, 12, 12, 15, 20]
        for idx, width in enumerate(col_widths, 1):
            ws.column_dimensions[get_column_letter(idx)].width = width

        # 冻结首行
        ws.freeze_panes = 'A2'

    def _create_phi_files_sheet(
        self,
        wb,
        aggregated: AggregatedThreatReport,
        threats: List[UnifiedThreatReport]
    ):
        """创建 PHI 泄露风险文件清单 Sheet

        Args:
            wb: Workbook 对象
            aggregated: 聚合威胁报告
            threats: 威胁报告列表
        """
        ws = wb.create_sheet(title="PHI风险文件清单")

        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        from openpyxl.utils import get_column_letter

        header_font = Font(name='Microsoft YaHei', size=11, bold=True, color='FFFFFF')
        header_fill = PatternFill(start_color='1a1a2e', end_color='1a1a2e', fill_type='solid')
        value_font = Font(name='Microsoft YaHei', size=10)
        center_align = Alignment(horizontal='center', vertical='center')
        left_align = Alignment(horizontal='left', vertical='center', wrap_text=True)

        thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )

        severity_fills = {
            'HIGH': PatternFill(start_color='FFfd7e14', end_color='FFfd7e14', fill_type='solid'),
            'MEDIUM': PatternFill(start_color='FFffc107', end_color='FFffc107', fill_type='solid'),
            'LOW': PatternFill(start_color='FF28a745', end_color='FF28a745', fill_type='solid'),
        }

        # 表头
        headers = ['序号', '文件路径', '严重级别', '泄露类型', '威胁数量', '发现时间', '主要PHI类型', '建议操作', '是否已处置', '处置说明']
        ws.append(headers)
        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_align
            cell.border = thin_border

        # 构建威胁报告索引
        threat_index: Dict[str, UnifiedThreatReport] = {}
        for threat in threats:
            threat_index[threat.source_name] = threat

        # PHI 风险文件数据行
        row_num = 2
        for idx, file_path in enumerate(aggregated.phi_risk_files, 1):
            threat = threat_index.get(file_path)
            if threat is None:
                continue

            # 收集 PHI 类型
            phi_types = set()
            for t in threat.threats:
                if ':' in t.pattern_name:
                    phi_types.add(t.pattern_name.split(':')[0])
                else:
                    phi_types.add(t.pattern_name)

            row_data = [
                idx,
                file_path,
                threat.overall_severity,
                '、'.join(sorted(phi_types)) if phi_types else '未知',
                threat.threat_count,
                threat.timestamp or '未知',
                '、'.join(sorted(phi_types)) if phi_types else '未知',
                '; '.join(threat.recommendations) if threat.recommendations else '核查文件中是否存在 PHI 泄露',
                '否',  # 是否已处置
                '',   # 处置说明
            ]

            ws.append(row_data)

            for col in range(1, len(headers) + 1):
                cell = ws.cell(row=row_num, column=col)
                cell.font = value_font
                cell.alignment = left_align
                cell.border = thin_border

                # 严重级别着色
                if col == 3:
                    fill = severity_fills.get(threat.overall_severity, PatternFill())
                    cell.fill = fill
                    if threat.overall_severity in ('HIGH', 'MEDIUM'):
                        cell.font = Font(name='Microsoft YaHei', size=10, bold=True, color='FFFFFF')

            row_num += 1

        # 设置列宽
        col_widths = [8, 50, 12, 20, 10, 20, 20, 40, 12, 25]
        for idx, width in enumerate(col_widths, 1):
            ws.column_dimensions[get_column_letter(idx)].width = width

        # 冻结首行
        ws.freeze_panes = 'A2'

    def _create_disposition_sheet(self, wb, alerts: List[AlertRecord]):
        """创建处置结果 Sheet（供人工补充）

        Args:
            wb: Workbook 对象
            alerts: 告警列表
        """
        ws = wb.create_sheet(title="处置记录")

        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        from openpyxl.utils import get_column_letter
        from openpyxl.worksheet.datavalidation import DataValidation

        header_font = Font(name='Microsoft YaHei', size=11, bold=True, color='FFFFFF')
        header_fill = PatternFill(start_color='2e7d32', end_color='2e7d32', fill_type='solid')
        value_font = Font(name='Microsoft YaHei', size=10)
        center_align = Alignment(horizontal='center', vertical='center')
        left_align = Alignment(horizontal='left', vertical='center', wrap_text=True)

        thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )

        # 说明行
        ws.merge_cells('A1:F1')
        ws['A1'] = '说明：请在完成处置后填写以下信息。此表格用于记录告警的后续处理情况。'
        ws['A1'].font = Font(name='Microsoft YaHei', size=10, color='666666', italic=True)
        ws['A1'].alignment = left_align

        # 表头
        headers = ['序号', '告警来源', '严重级别', '处置状态', '处置人', '处置时间', '处置说明']
        ws.append([])
        ws.append(headers)

        for col in range(1, len(headers) + 1):
            cell = ws.cell(row=3, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_align
            cell.border = thin_border

        # 预填告警信息（可由人工标记处置状态）
        row_num = 4
        for idx, alert in enumerate(alerts, 1):
            row_data = [
                idx,
                alert.source[:50] + ('...' if len(alert.source) > 50 else ''),
                alert.severity,
                '',  # 处置状态 - 待填写
                '',  # 处置人 - 待填写
                '',  # 处置时间 - 待填写
                '',  # 处置说明 - 待填写
            ]
            ws.append(row_data)

            for col in range(1, len(headers) + 1):
                cell = ws.cell(row=row_num, column=col)
                cell.font = value_font
                cell.alignment = left_align
                cell.border = thin_border

            row_num += 1

        # 添加下拉选项（处置状态）
        from openpyxl.worksheet.datavalidation import DataValidation
        # 只有在有数据时才添加数据验证
        if row_num > 4:
            dv = DataValidation(
                type="list",
                formula1='"待处理,已处置,误报,持续监控"',
                allow_blank=True
            )
            dv.error = '请选择有效的处置状态'
            dv.errorTitle = '无效状态'
            ws.add_data_validation(dv)
            dv.add(f'D4:D{row_num - 1}')

        # 设置列宽
        col_widths = [8, 50, 12, 15, 15, 15, 40]
        for idx, width in enumerate(col_widths, 1):
            ws.column_dimensions[get_column_letter(idx)].width = width

        # 冻结前3行
        ws.freeze_panes = 'A4'


def export_excel_report(
    file_path: str,
    aggregated: AggregatedThreatReport,
    alerts: List[AlertRecord],
    threats: Optional[List[UnifiedThreatReport]] = None
) -> str:
    """导出 Excel 报告的便捷函数

    Args:
        file_path: 输出文件路径
        aggregated: 聚合威胁报告
        alerts: 告警列表
        threats: 威胁报告列表

    Returns:
        str: 输出文件路径
    """
    exporter = ExcelExporter()
    return exporter.export(file_path, aggregated, alerts, threats)
