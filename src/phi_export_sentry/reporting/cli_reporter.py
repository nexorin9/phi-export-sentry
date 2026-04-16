"""
CLI 彩色报告生成器

使用 rich 库输出带颜色的告警报告，支持 plain/colored/html 格式。
"""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Optional, TextIO

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.markdown import Markdown
from rich.box import ROUNDED

from ..detection_engine.engine import AggregatedThreatReport, UnifiedThreatReport
from ..alert_engine.rule_engine import AlertRecord


# HTML 报告模板
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PHI 泄露巡查报告 - {title}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
               background: #f5f7fa; color: #333; line-height: 1.6; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
                   color: white; padding: 30px; border-radius: 12px; margin-bottom: 24px; }}
        .header h1 {{ font-size: 28px; margin-bottom: 8px; }}
        .header .subtitle {{ opacity: 0.8; font-size: 14px; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
        .stat-card {{ background: white; padding: 20px; border-radius: 10px;
                      box-shadow: 0 2px 8px rgba(0,0,0,0.08); text-align: center; }}
        .stat-card.critical {{ border-left: 4px solid #dc3545; }}
        .stat-card.high {{ border-left: 4px solid #fd7e14; }}
        .stat-card.medium {{ border-left: 4px solid #ffc107; }}
        .stat-card.low {{ border-left: 4px solid #28a745; }}
        .stat-card .number {{ font-size: 36px; font-weight: bold; margin-bottom: 4px; }}
        .stat-card .label {{ color: #666; font-size: 14px; }}
        .section {{ background: white; border-radius: 10px; padding: 24px; margin-bottom: 20px;
                    box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
        .section h2 {{ font-size: 18px; margin-bottom: 16px; padding-bottom: 10px; border-bottom: 2px solid #eee; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 12px 8px; text-align: left; border-bottom: 1px solid #eee; }}
        th {{ background: #f8f9fa; font-weight: 600; color: #555; }}
        tr:hover {{ background: #f8f9fa; }}
        .badge {{ display: inline-block; padding: 4px 10px; border-radius: 20px; font-size: 12px; font-weight: 600; }}
        .badge-critical {{ background: #dc3545; color: white; }}
        .badge-high {{ background: #fd7e14; color: white; }}
        .badge-medium {{ background: #ffc107; color: #333; }}
        .badge-low {{ background: #28a745; color: white; }}
        .phi-file {{ background: #fff3cd; padding: 12px; border-radius: 6px; margin-bottom: 8px; border-left: 4px solid #ffc107; }}
        .no-findings {{ text-align: center; padding: 40px; color: #28a745; font-size: 18px; }}
        .recommendation {{ background: #e7f3ff; padding: 12px; border-radius: 6px; margin-top: 8px; border-left: 4px solid #007bff; }}
        .footer {{ text-align: center; color: #999; font-size: 12px; margin-top: 20px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ PHI 泄露巡查报告</h1>
            <div class="subtitle">生成时间: {generated_at} | 信息科 PHI 出口巡查系统</div>
        </div>

        <div class="stats-grid">
            <div class="stat-card critical">
                <div class="number" style="color: #dc3545;">{critical_count}</div>
                <div class="label">🔴 CRITICAL</div>
            </div>
            <div class="stat-card high">
                <div class="number" style="color: #fd7e14;">{high_count}</div>
                <div class="label">🟠 HIGH</div>
            </div>
            <div class="stat-card medium">
                <div class="number" style="color: #ffc107;">{medium_count}</div>
                <div class="label">🟡 MEDIUM</div>
            </div>
            <div class="stat-card low">
                <div class="number" style="color: #28a745;">{low_count}</div>
                <div class="label">🟢 LOW</div>
            </div>
        </div>

        <div class="section">
            <h2>📊 统计总览</h2>
            <table>
                <tr><td style="width: 200px;"><strong>总文件数</strong></td><td>{total_files}</td></tr>
                <tr><td><strong>PHI 风险文件</strong></td><td>{phi_risk_count}</td></tr>
                <tr><td><strong>总威胁数</strong></td><td>{total_threats}</td></tr>
                <tr><td><strong>告警总数</strong></td><td>{total_alerts}</td></tr>
            </table>
        </div>

        {alerts_section}

        {phi_files_section}

        {recommendations_section}

        <div class="footer">
            由 PHI-Export-Sentry 自动生成 | 医院数据出口巡查系统
        </div>
    </div>
</body>
</html>"""


class CLIReporter:
    """CLI 彩色报告生成器

    使用 rich 库在终端输出带颜色的告警报告，
    支持 plain/colored/html 多种输出格式。
    """

    def __init__(self, output: Optional[TextIO] = None):
        """初始化 CLI 报告生成器

        Args:
            output: 输出流，默认为 stdout
        """
        self.console = Console(file=output or None)

    def print_summary(self, aggregated: AggregatedThreatReport) -> None:
        """输出总览统计信息

        Args:
            aggregated: 聚合威胁报告
        """
        # 构建统计面板
        stats_text = Text()
        stats_text.append(f"📁 总文件数: {aggregated.total_files}\n")
        stats_text.append(f"⚠️  PHI 风险文件: {len(aggregated.phi_risk_files)}\n")
        stats_text.append(f"🔴 HIGH: {aggregated.total_high}  ")
        stats_text.append(f"🟡 MEDIUM: {aggregated.total_medium}  ")
        stats_text.append(f"🟢 LOW: {aggregated.total_low}\n")
        stats_text.append(f"📋 总威胁数: {aggregated.total_threats}")

        # 严重级别分布
        severity_text = Text()
        if aggregated.total_high > 0:
            severity_text.append(f"  🔴 HIGH: {aggregated.total_high}", style="bold red")
        if aggregated.total_medium > 0:
            severity_text.append(f"  🟡 MEDIUM: {aggregated.total_medium}", style="bold yellow")
        if aggregated.total_low > 0:
            severity_text.append(f"  🟢 LOW: {aggregated.total_low}", style="bold green")

        # PHI 类型统计
        phi_types_text = Text()
        if aggregated.phi_type_summary:
            for phi_type, count in sorted(aggregated.phi_type_summary.items(), key=lambda x: -x[1])[:5]:
                phi_types_text.append(f"  • {phi_type}: {count}\n")

        # 组合面板
        summary_panel = Panel(
            stats_text,
            title="📊 PHI 泄露巡查报告总览",
            border_style="blue",
            padding=(1, 2)
        )

        self.console.print(summary_panel)

        # PHI 类型分布
        if aggregated.phi_type_summary:
            phi_panel = Panel(
                phi_types_text or Text("无"),
                title="🔍 PHI 类型分布（Top 5）",
                border_style="cyan",
                padding=(1, 2)
            )
            self.console.print(phi_panel)

        self.console.print()

    def print_alerts(self, alerts: List[AlertRecord]) -> None:
        """输出告警列表

        Args:
            alerts: 告警记录列表
        """
        if not alerts:
            self.console.print(Panel(
                Text("✅ 未检测到告警", style="bold green"),
                title="告警列表",
                border_style="green",
                padding=(1, 2)
            ))
            return

        # 按严重级别分组输出表格
        self.console.print(Panel(
            Text(f"🚨 共检测到 {len(alerts)} 条告警", style="bold yellow"),
            title="告警列表",
            border_style="yellow",
            padding=(1, 2)
        ))
        self.console.print()

        # 创建告警表格
        table = Table(show_header=True, header_style="bold magenta", box=ROUNDED)
        table.add_column("严重级别", width=10)
        table.add_column("告警类型", width=12)
        table.add_column("来源", width=30)
        table.add_column("操作者", width=15)
        table.add_column("时间", width=18)

        for alert in alerts:
            severity_badge = self._get_severity_badge(alert.severity)
            table.add_row(
                severity_badge,
                self._get_rule_type_label(alert.rule_type),
                alert.source[:28] + "..." if len(alert.source) > 28 else alert.source,
                alert.user or "未知",
                alert.timestamp or "未知"
            )

        self.console.print(table)
        self.console.print()

        # 详细告警信息
        for i, alert in enumerate(alerts[:5], 1):  # 最多显示5条详细
            self._print_alert_detail(alert, i)

    def _print_alert_detail(self, alert: AlertRecord, index: int) -> None:
        """输出单条告警详情

        Args:
            alert: 告警记录
            index: 序号
        """
        severity_style = self._get_severity_style(alert.severity)

        content = Text()
        content.append(f"📌 {alert.title}\n\n", style=severity_style)
        content.append(f"📝 {alert.message}\n\n")
        content.append(f"💡 建议操作: {alert.recommended_action}\n")
        if alert.export_path:
            content.append(f"📁 导出路径: {alert.export_path}\n")

        panel = Panel(
            content,
            title=f"告警详情 #{index}",
            border_style=severity_style,
            padding=(1, 2)
        )
        self.console.print(panel)
        self.console.print()

    def print_threat_detail(self, report: UnifiedThreatReport) -> None:
        """输出单条威胁报告详情

        Args:
            report: 统一威胁报告
        """
        severity_style = self._get_severity_style(report.overall_severity)

        # 头部信息
        header_text = Text()
        header_text.append(f"来源: {report.source}\n")
        header_text.append(f"文件名: {report.source_name}\n")
        header_text.append(f"严重级别: {report.overall_severity}\n")
        header_text.append(f"威胁数量: {report.threat_count}\n")
        if report.timestamp:
            header_text.append(f"时间: {report.timestamp}\n")

        header_panel = Panel(
            header_text,
            title="🔍 威胁详情",
            border_style=severity_style,
            padding=(1, 2)
        )
        self.console.print(header_panel)

        # 威胁列表
        if report.threats:
            table = Table(show_header=True, header_style="bold cyan", box=ROUNDED)
            table.add_column("来源", width=10)
            table.add_column("类型", width=15)
            table.add_column("匹配内容", width=35)
            table.add_column("严重级别", width=10)

            for threat in report.threats:
                threat_style = self._get_severity_style(threat.severity)
                threat_text = threat.text[:33] + "..." if len(threat.text) > 33 else threat.text
                table.add_row(
                    threat.source,
                    threat.label,
                    threat_text,
                    self._get_severity_badge(threat.severity)
                )

            self.console.print(table)

        # 建议
        if report.recommendations:
            rec_text = Text()
            for rec in report.recommendations:
                rec_text.append(f"• {rec}\n")

            rec_panel = Panel(
                rec_text,
                title="💡 建议操作",
                border_style="blue",
                padding=(1, 2)
            )
            self.console.print(rec_panel)

        self.console.print()

    def print_no_findings(self) -> None:
        """输出无发现时的友好提示"""
        content = Text()
        content.append("✅ 本次巡查未检测到 PHI 泄露风险\n\n", style="bold green")
        content.append("📋 巡查结论:\n")
        content.append("  • 所有数据导出操作均在安全路径下进行\n")
        content.append("  • 未检测到疑似 PHI 敏感信息泄露\n")
        content.append("  • 告警规则未触发\n\n")
        content.append("💡 建议:\n")
        content.append("  • 继续保持日常巡查频率\n")
        content.append("  • 定期更新 PHI 检测规则库\n")

        panel = Panel(
            content,
            title="🛡️ PHI 泄露巡查报告",
            border_style="green",
            padding=(2, 2)
        )
        self.console.print(panel)

    def export_html(
        self,
        aggregated: AggregatedThreatReport,
        alerts: List[AlertRecord],
        output_path: str
    ) -> str:
        """导出 HTML 格式报告

        Args:
            aggregated: 聚合威胁报告
            alerts: 告警列表
            output_path: 输出文件路径

        Returns:
            str: 输出文件路径
        """
        # 统计告警数量
        critical_count = sum(1 for a in alerts if a.severity == 'CRITICAL')
        high_count = sum(1 for a in alerts if a.severity == 'HIGH')
        medium_count = sum(1 for a in alerts if a.severity == 'MEDIUM')
        low_count = sum(1 for a in alerts if a.severity == 'LOW')

        # 生成告警表格
        alerts_section = ""
        if alerts:
            alerts_rows = ""
            for alert in alerts:
                badge_class = f"badge-{alert.severity.lower()}"
                alerts_rows += f"""
                <tr>
                    <td><span class="badge {badge_class}">{alert.severity}</span></td>
                    <td>{alert.rule_type}</td>
                    <td>{alert.source}</td>
                    <td>{alert.user or '未知'}</td>
                    <td>{alert.timestamp or '未知'}</td>
                    <td>{alert.recommended_action[:50]}...</td>
                </tr>"""

            alerts_section = f"""
        <div class="section">
            <h2>🚨 告警详情</h2>
            <table>
                <thead>
                    <tr>
                        <th>严重级别</th>
                        <th>告警类型</th>
                        <th>来源</th>
                        <th>操作者</th>
                        <th>时间</th>
                        <th>建议操作</th>
                    </tr>
                </thead>
                <tbody>
                    {alerts_rows}
                </tbody>
            </table>
        </div>"""

        # 生成 PHI 风险文件列表
        phi_files_section = ""
        if aggregated.phi_risk_files:
            phi_files_items = ""
            for f in aggregated.phi_risk_files[:20]:  # 最多显示20个
                phi_files_items += f'<div class="phi-file">📁 {f}</div>'

            phi_files_section = f"""
        <div class="section">
            <h2>⚠️ PHI 风险文件清单</h2>
            {phi_files_items}
        </div>"""

        # 生成建议部分
        recommendations_section = ""
        if aggregated.total_high > 0 or aggregated.total_medium > 0:
            recommendations_section = f"""
        <div class="section">
            <h2>💡 处置建议</h2>
            <div class="recommendation">
                <strong>高优先级:</strong> 立即核查 HIGH 和 MEDIUM 级别的告警，确认是否存在未经授权的 PHI 数据导出行为。
                建议信息科和安全部门联合评估风险，并按医院数据安全管理制度执行处置流程。
            </div>
        </div>"""

        # 渲染 HTML
        html_content = HTML_TEMPLATE.format(
            title=datetime.now().strftime("%Y-%m-%d %H:%M"),
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            total_files=aggregated.total_files,
            phi_risk_count=len(aggregated.phi_risk_files),
            total_threats=aggregated.total_threats,
            total_alerts=len(alerts),
            alerts_section=alerts_section,
            phi_files_section=phi_files_section,
            recommendations_section=recommendations_section,
        )

        # 写入文件
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        with open(output, 'w', encoding='utf-8') as f:
            f.write(html_content)

        return str(output)

    def _get_severity_badge(self, severity: str) -> str:
        """获取严重级别徽章文本"""
        badges = {
            'CRITICAL': '[CRITICAL]',
            'HIGH': '[HIGH]',
            'MEDIUM': '[MEDIUM]',
            'LOW': '[LOW]',
        }
        return badges.get(severity, severity)

    def _get_severity_style(self, severity: str) -> str:
        """获取严重级别对应的 rich 样式"""
        styles = {
            'CRITICAL': 'bold white on red',
            'HIGH': 'bold red',
            'MEDIUM': 'bold yellow',
            'LOW': 'bold green',
        }
        return styles.get(severity, '')

    def _get_rule_type_label(self, rule_type: str) -> str:
        """获取规则类型标签"""
        labels = {
            'severity': '严重级别',
            'frequency': '频率异常',
            'lineage_missing': '血缘缺失',
        }
        return labels.get(rule_type, rule_type)


def create_reporter(output: Optional[TextIO] = None) -> CLIReporter:
    """创建 CLI 报告生成器实例

    Args:
        output: 输出流

    Returns:
        CLIReporter 实例
    """
    return CLIReporter(output=output)
