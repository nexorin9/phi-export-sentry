"""
PDF 巡查报告导出器

生成 PDF 格式巡查报告，包含：
- 报告标题和生成时间
- 总体统计
- 告警详情表
可用于正式场合提交信息科存档。
"""

from datetime import datetime
from pathlib import Path
from typing import List, Optional

from ..detection_engine.engine import AggregatedThreatReport, UnifiedThreatReport
from ..alert_engine.rule_engine import AlertRecord


class PDFExporter:
    """PDF 巡查报告导出器

    生成包含总览、告警详情的 PDF 格式巡查报告。
    """

    def __init__(self):
        """初始化 PDF 导出器"""
        self.severity_colors = {
            'CRITICAL': (220, 53, 69),    # 红色
            'HIGH': (253, 126, 20),        # 橙色
            'MEDIUM': (255, 193, 7),       # 黄色
            'LOW': (40, 167, 69),          # 绿色
            'NONE': (108, 117, 125),       # 灰色
        }

    def export(
        self,
        output_path: str,
        aggregated: AggregatedThreatReport,
        alerts: List[AlertRecord],
        threats: Optional[List[UnifiedThreatReport]] = None
    ) -> str:
        """导出 PDF 报告

        Args:
            output_path: 输出文件路径
            aggregated: 聚合威胁报告
            alerts: 告警列表
            threats: 威胁报告列表（可选）

        Returns:
            str: 输出文件路径
        """
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import cm
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                HRFlowable, KeepTogether
            )
            from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
        except ImportError:
            raise ImportError("reportlab 未安装，请运行: pip install reportlab")

        # 创建文档
        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=A4,
            rightMargin=2*cm,
            leftMargin=2*cm,
            topMargin=2*cm,
            bottomMargin=2*cm
        )

        # 获取样式
        styles = getSampleStyleSheet()

        # 自定义样式
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=20,
            spaceAfter=6,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#1a1a2e')
        )

        subtitle_style = ParagraphStyle(
            'CustomSubtitle',
            parent=styles['Normal'],
            fontSize=10,
            spaceAfter=20,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#666666')
        )

        section_style = ParagraphStyle(
            'CustomSection',
            parent=styles['Heading2'],
            fontSize=14,
            spaceBefore=16,
            spaceAfter=8,
            textColor=colors.HexColor('#1a1a2e'),
            borderPadding=(0, 0, 4, 0)
        )

        body_style = ParagraphStyle(
            'CustomBody',
            parent=styles['Normal'],
            fontSize=10,
            spaceAfter=6,
            leading=14
        )

        # 构建内容
        story = []

        # 标题
        story.append(Paragraph("PHI 泄露巡查报告", title_style))
        story.append(Paragraph(
            f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 信息科 PHI 出口巡查系统",
            subtitle_style
        ))
        story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#1a1a2e')))
        story.append(Spacer(1, 12))

        # 总览统计
        story.append(Paragraph("📊 统计总览", section_style))
        story.append(Spacer(1, 8))

        critical_count = sum(1 for a in alerts if a.severity == 'CRITICAL')
        high_count = sum(1 for a in alerts if a.severity == 'HIGH')
        medium_count = sum(1 for a in alerts if a.severity == 'MEDIUM')
        low_count = sum(1 for a in alerts if a.severity == 'LOW')

        # 统计表格
        summary_data = [
            ['统计项目', '数值', '说明'],
            ['总文件数', str(aggregated.total_files), '扫描的文件总数'],
            ['PHI 风险文件', str(len(aggregated.phi_risk_files)), '存在 PHI 泄露风险的文件数'],
            ['总威胁数', str(aggregated.total_threats), '检测到的 PHI 威胁总数'],
            ['CRITICAL 告警', str(critical_count), '紧急告警数', ],
            ['HIGH 告警', str(high_count), '高严重级别告警'],
            ['MEDIUM 告警', str(medium_count), '中严重级别告警'],
            ['LOW 告警', str(low_count), '低严重级别告警'],
            ['告警总数', str(len(alerts)), '触发的告警总数'],
        ]

        summary_table = Table(summary_data, colWidths=[4*cm, 2.5*cm, 8*cm])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 16))

        # PHI 类型分布
        if aggregated.phi_type_summary:
            story.append(Paragraph("🔍 PHI 类型分布", section_style))
            story.append(Spacer(1, 8))

            phi_data = [['PHI 类型', '数量', '占比']]
            total_phi = sum(aggregated.phi_type_summary.values())
            for phi_type, count in sorted(
                aggregated.phi_type_summary.items(),
                key=lambda x: -x[1]
            ):
                percentage = f"{(count / total_phi * 100):.1f}%" if total_phi > 0 else "0%"
                phi_data.append([phi_type, str(count), percentage])

            phi_table = Table(phi_data, colWidths=[5*cm, 3*cm, 3*cm])
            phi_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 1), (-1, -1), 9),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
                ('LEFTPADDING', (0, 0), (-1, -1), 6),
                ('RIGHTPADDING', (0, 0), (-1, -1), 6),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(phi_table)
            story.append(Spacer(1, 16))

        # 告警详情
        if alerts:
            story.append(Paragraph("🚨 告警详情", section_style))
            story.append(Spacer(1, 8))

            alert_data = [['序号', '严重级别', '告警类型', '来源', '操作者', '时间']]
            for idx, alert in enumerate(alerts, 1):
                rule_type_labels = {
                    'severity': '严重级别',
                    'frequency': '频率异常',
                    'lineage_missing': '血缘缺失',
                }
                alert_data.append([
                    str(idx),
                    alert.severity,
                    rule_type_labels.get(alert.rule_type, alert.rule_type or ''),
                    alert.source[:30] + '...' if len(alert.source) > 30 else alert.source,
                    alert.user or '未知',
                    alert.timestamp or '未知'
                ])

            alert_table = Table(alert_data, colWidths=[1.2*cm, 2*cm, 2.5*cm, 5*cm, 2.5*cm, 3*cm])
            alert_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
                ('LEFTPADDING', (0, 0), (-1, -1), 4),
                ('RIGHTPADDING', (0, 0), (-1, -1), 4),
                ('TOPPADDING', (0, 0), (-1, -1), 3),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ]))

            # 为不同严重级别添加颜色
            for idx, alert in enumerate(alerts, 1):
                row_idx = idx  # 数据行从1开始
                sev = alert.severity.upper()
                if sev == 'CRITICAL':
                    alert_table.setStyle(TableStyle(
                        [('BACKGROUND', (1, row_idx), (1, row_idx), colors.HexColor('#dc3545')),
                         ('TEXTCOLOR', (1, row_idx), (1, row_idx), colors.white)]
                    ))
                elif sev == 'HIGH':
                    alert_table.setStyle(TableStyle(
                        [('BACKGROUND', (1, row_idx), (1, row_idx), colors.HexColor('#fd7e14')),
                         ('TEXTCOLOR', (1, row_idx), (1, row_idx), colors.white)]
                    ))
                elif sev == 'MEDIUM':
                    alert_table.setStyle(TableStyle(
                        [('BACKGROUND', (1, row_idx), (1, row_idx), colors.HexColor('#ffc107'))]
                    ))
                elif sev == 'LOW':
                    alert_table.setStyle(TableStyle(
                        [('BACKGROUND', (1, row_idx), (1, row_idx), colors.HexColor('#28a745')),
                         ('TEXTCOLOR', (1, row_idx), (1, row_idx), colors.white)]
                    ))

            story.append(alert_table)
            story.append(Spacer(1, 16))

        # 建议部分
        if aggregated.total_high > 0 or aggregated.total_medium > 0:
            story.append(Paragraph("💡 处置建议", section_style))
            story.append(Spacer(1, 8))

            recommendation_text = (
                f"<b>高优先级:</b> 立即核查 HIGH 和 MEDIUM 级别的告警，确认是否存在未经授权的 PHI 数据导出行为。"
                f"建议信息科和安全部门联合评估风险，并按医院数据安全管理制度执行处置流程。"
            )
            story.append(Paragraph(recommendation_text, body_style))
            story.append(Spacer(1, 8))

        # 页脚
        story.append(Spacer(1, 20))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cccccc')))
        story.append(Spacer(1, 4))
        footer_text = "由 PHI-Export-Sentry 自动生成 | 医院数据出口巡查系统"
        footer_style = ParagraphStyle(
            'Footer',
            parent=styles['Normal'],
            fontSize=8,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#999999')
        )
        story.append(Paragraph(footer_text, footer_style))

        # 生成 PDF
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        doc.build(story)

        return str(output_path)


def export_pdf_report(
    output_path: str,
    aggregated: AggregatedThreatReport,
    alerts: List[AlertRecord],
    threats: Optional[List[UnifiedThreatReport]] = None
) -> str:
    """导出 PDF 报告的便捷函数

    Args:
        output_path: 输出文件路径
        aggregated: 聚合威胁报告
        alerts: 告警列表
        threats: 威胁报告列表

    Returns:
        str: 输出文件路径
    """
    exporter = PDFExporter()
    return exporter.export(output_path, aggregated, alerts, threats)
