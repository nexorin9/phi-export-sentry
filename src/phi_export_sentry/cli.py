"""
PHI Export Sentry CLI

命令行接口，支持 scan、config、serve 命令。
"""

import sys
import yaml
from pathlib import Path
from typing import Optional

import click
from rich.console import Console

# 添加 src 目录到路径以支持直接运行
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from phi_export_sentry.detection_engine.engine import DetectionEngine
from phi_export_sentry.alert_engine.rule_engine import AlertEngine
from phi_export_sentry.reporting.cli_reporter import CLIReporter
from phi_export_sentry.incremental_scanner import IncrementalScanner


console = Console()


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """PHI Export Sentry - 数据脱敏出口巡查与 PHI 泄露预警系统"""
    pass


@cli.command()
@click.argument('path', type=click.Path(exists=True))
@click.option('--format', '-f', type=click.Choice(['colored', 'plain', 'html']), default='colored',
              help='输出格式')
@click.option('--output', '-o', type=click.Path(), default=None,
              help='输出文件路径（HTML 格式时必需）')
@click.option('--severity-filter', '-s', type=click.Choice(['HIGH', 'MEDIUM', 'LOW', 'ALL']), default='ALL',
              help='严重级别过滤')
@click.option('--config', '-c', type=click.Path(), default=None,
              help='PHI 检测配置文件路径')
@click.option('--parallel', '-p', type=int, default=4,
              help='并行扫描的工作进程数（仅对目录扫描有效）')
@click.option('--incremental', '-i', is_flag=True, default=False,
              help='启用增量扫描，只扫描新产生或已修改的文件')
@click.option('--no-cache', is_flag=True, default=False,
              help='禁用缓存，强制重新扫描所有文件')
def scan(path: str, format: str, output: Optional[str], severity_filter: str, config: Optional[str], parallel: int, incremental: bool, no_cache: bool):
    """扫描指定路径的日志文件或目录，检测 PHI 泄露风险

    PATH: 要扫描的文件或目录路径
    """
    try:
        # 初始化检测引擎
        config_path = config or str(Path(__file__).parent.parent.parent / "config" / "phi_patterns.yaml")
        engine = DetectionEngine(config_path=config_path)

        # 执行扫描
        path_obj = Path(path)

        if path_obj.is_file():
            # 单文件扫描
            reports = [engine.scan_file(str(path_obj))]
            aggregated = engine.aggregate_threats(reports)
        elif path_obj.is_dir():
            if incremental:
                # 增量扫描模式
                scanner = IncrementalScanner(config_path=config_path)
                reports, new_files = scanner.incremental_scan_directory(
                    str(path_obj),
                    use_cache=not no_cache
                )
                if new_files:
                    console.print(f"[cyan]增量扫描：发现 {len(new_files)} 个新/已修改文件[/cyan]")
                else:
                    console.print("[cyan]增量扫描：自上次扫描以来无新文件[/cyan]")
                aggregated = engine.aggregate_threats(reports)
            elif parallel > 1:
                # 并行扫描
                aggregated = engine.parallel_scan(str(path_obj), max_workers=parallel)
                reports = aggregated.reports
            else:
                # 顺序扫描
                aggregated = engine.scan_directory(str(path_obj))
                reports = aggregated.reports
        else:
            console.print(f"[red]错误: 无效路径 {path}[/red]")
            sys.exit(1)

        # 聚合结果
        aggregated = engine.aggregate_threats(reports)

        # 初始化告警引擎
        alert_engine = AlertEngine()

        # 评估告警
        evaluation = alert_engine.evaluate_with_aggregation(reports)

        # 创建报告生成器
        reporter = CLIReporter()

        # 输出报告
        if format == 'html':
            if not output:
                output = 'phi_report.html'
            reporter.export_html(aggregated, [alert_engine.evaluate(reports) if hasattr(alert_engine.evaluate(reports), '__iter__') else [] for _ in [1]][0], output)
            console.print(f"[green]✅ HTML 报告已生成: {output}[/green]")
        else:
            # 控制台输出
            if aggregated.total_threats == 0:
                reporter.print_no_findings()
            else:
                reporter.print_summary(aggregated)
                if severity_filter == 'ALL':
                    reporter.print_alerts(evaluation['alerts'])
                else:
                    filtered_alerts = [a for a in evaluation['alerts'] if a.severity == severity_filter]
                    reporter.print_alerts(filtered_alerts)

    except FileNotFoundError as e:
        console.print(f"[red]错误: 配置文件不存在 - {str(e)}[/red]")
        console.print(f"[yellow]提示: 请检查配置文件路径是否正确，或使用 --config 参数指定配置文件[/yellow]")
        sys.exit(1)
    except PermissionError as e:
        console.print(f"[red]错误: 权限不足 - {str(e)}[/red]")
        console.print(f"[yellow]提示: 请检查文件或目录的读取权限[/yellow]")
        sys.exit(1)
    except yaml.YAMLError as e:
        console.print(f"[red]错误: 配置文件格式错误 - {str(e)}[/red]")
        console.print(f"[yellow]提示: 请检查 phi_patterns.yaml 配置文件格式是否正确[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]错误: {str(e)}[/red]")
        sys.exit(1)


@cli.command()
@click.option('--config', '-c', type=click.Path(), default=None,
              help='配置文件路径')
def config_show(config: Optional[str]):
    """显示当前配置信息"""
    try:
        config_path = config or str(Path(__file__).parent.parent.parent / "config" / "phi_patterns.yaml")
        config_file = Path(config_path)

        if not config_file.exists():
            console.print(f"[yellow]配置文件不存在: {config_path}[/yellow]")
            return

        import yaml
        with open(config_file, 'r', encoding='utf-8') as f:
            config_data = yaml.safe_load(f)

        console.print(Panel(
            f"[cyan]{yaml.dump(config_data, ensure_ascii=False, default_flow_style=False)}[/cyan]",
            title=f"📋 配置文件: {config_path}",
            border_style="green"
        ))

    except Exception as e:
        console.print(f"[red]错误: {str(e)}[/red]")
        sys.exit(1)


@cli.command()
@click.option('--port', '-p', type=int, default=8080,
              help='服务端口')
@click.option('--host', '-h', type=str, default='127.0.0.1',
              help='服务地址')
def serve(port: int, host: str):
    """启动 Web API 服务（需要先启动 FastAPI 服务）"""
    console.print(f"[yellow]提示: 请使用 uvicorn 或 npm run serve 启动 Web API 服务[/yellow]")
    console.print(f"[cyan]示例: uvicorn phi_export_sentry.web.api:app --reload --host {host} --port {port}[/cyan]")


def main():
    """CLI 入口点"""
    cli()


if __name__ == '__main__':
    main()
