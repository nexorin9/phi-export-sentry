"""
FastAPI Web API
提供 PHI 泄露巡查系统的 REST API 接口
"""

import os
import sys
import tempfile
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta

from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Query, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
import uvicorn
import yaml
import traceback

# 添加 src 目录到 Python 路径
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from phi_export_sentry.detection_engine.engine import DetectionEngine, UnifiedThreatReport, AggregatedThreatReport
from phi_export_sentry.alert_engine.rule_engine import AlertEngine, AlertRecord
from phi_export_sentry.data_adapters.db_export_adapter import DBExportAdapter, DBExportLogEntry
from phi_export_sentry.data_adapters.file_share_adapter import FileShareAdapter, FileShareLogEntry
from phi_export_sentry.data_adapters.email_adapter import EmailAdapter, EmailAttachmentLogEntry
from phi_export_sentry.reporting.excel_exporter import ExcelExporter

# 创建 FastAPI 应用
app = FastAPI(
    title="PHI Export Sentry API",
    description="医院数据出口 PHI 泄露巡查系统 API",
    version="1.0.0",
)

# 配置 CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# 全局异常处理器
@app.exception_handler(FileNotFoundError)
async def file_not_found_handler(request: Request, exc: FileNotFoundError):
    """处理文件不存在错误"""
    return JSONResponse(
        status_code=404,
        content={
            "success": False,
            "error": "文件不存在",
            "detail": str(exc),
            "suggestion": "请检查配置文件路径或日志文件路径是否正确"
        }
    )


@app.exception_handler(PermissionError)
async def permission_error_handler(request: Request, exc: PermissionError):
    """处理权限错误"""
    return JSONResponse(
        status_code=403,
        content={
            "success": False,
            "error": "权限不足",
            "detail": str(exc),
            "suggestion": "请检查文件或目录的读取权限"
        }
    )


@app.exception_handler(yaml.YAMLError)
async def yaml_error_handler(request: Request, exc: yaml.YAMLError):
    """处理 YAML 配置文件错误"""
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": "配置文件格式错误",
            "detail": str(exc),
            "suggestion": "请检查 phi_patterns.yaml 或 alert_rules.yaml 配置文件格式是否正确"
        }
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """处理请求验证错误"""
    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "error": "请求参数验证失败",
            "detail": exc.errors(),
            "suggestion": "请检查请求参数格式是否正确"
        }
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """处理未捕获的异常"""
    # 记录完整堆栈跟踪用于调试
    error_trace = traceback.format_exc()
    print(f"未处理的异常: {error_trace}")

    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": "服务器内部错误",
            "detail": str(exc),
            "suggestion": "请联系管理员或查看服务器日志"
        }
    )


# 初始化引擎（使用相对路径）
BASE_DIR = Path(__file__).parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"


def get_detection_engine() -> DetectionEngine:
    """获取检测引擎实例"""
    config_path = CONFIG_DIR / "phi_patterns.yaml"
    return DetectionEngine(str(config_path))


def get_alert_engine() -> AlertEngine:
    """获取告警引擎实例"""
    config_path = CONFIG_DIR / "alert_rules.yaml"
    return AlertEngine(str(config_path))


def parse_log_file(file_path: str) -> tuple:
    """解析日志文件，返回 (threat_reports, export_records)"""
    engine = get_detection_engine()
    path = Path(file_path)
    suffix = path.suffix.lower()

    threat_reports: List[UnifiedThreatReport] = []
    export_records: List[Any] = []

    if suffix == '.csv':
        # 尝试解析为数据库导出日志
        db_adapter = DBExportAdapter()
        try:
            entries = db_adapter.parse_csv(file_path)
            for entry in entries:
                log_dict = entry.to_dict()
                report = engine.scan_export_log(log_dict)
                threat_reports.append(report)
                export_records.append(entry)
        except Exception:
            pass

        # 尝试解析为文件共享日志
        fs_adapter = FileShareAdapter()
        try:
            entries = fs_adapter.parse_log_file(file_path)
            for entry in entries:
                log_dict = entry.to_dict()
                # 文件共享日志的路径分析
                if entry.dest_path:
                    report = engine.scan_text(entry.dest_path, source='file', source_name=entry.file_name or entry.dest_path)
                    threat_reports.append(report)
                export_records.append(entry)
        except Exception:
            pass

        # 尝试解析为邮件附件日志
        email_adapter = EmailAdapter()
        try:
            entries = email_adapter.parse_log(file_path)
            for entry in entries:
                report = engine.scan_text(
                    ','.join(entry.attachment_names) if entry.attachment_names else '',
                    source='email',
                    source_name=entry.subject or 'email_attachment'
                )
                threat_reports.append(report)
                export_records.append(entry)
        except Exception:
            pass

    elif suffix in ['.xlsx', '.xls']:
        # Excel 文件直接扫描
        report = engine.scan_file(file_path)
        threat_reports.append(report)

    elif suffix in ['.txt', '.log', '.sql', '.json', '.xml']:
        # 文本文件直接扫描
        report = engine.scan_file(file_path)
        threat_reports.append(report)

    return threat_reports, export_records


@app.get("/health")
async def health_check():
    """健康检查接口"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0",
    }


@app.post("/scan")
async def scan_file(
    file: UploadFile = File(...),
    severity_filter: Optional[str] = Form(None),
):
    """扫描上传的日志文件

    Args:
        file: 上传的日志文件（支持 CSV、Excel、文本格式）
        severity_filter: 严重级别过滤（HIGH, MEDIUM, LOW, ALL）

    Returns:
        扫描结果 JSON
    """
    # 保存上传文件到临时目录
    with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = tmp.name

    try:
        # 解析日志文件
        threat_reports, export_records = parse_log_file(tmp_path)

        # 聚合威胁报告
        engine = get_detection_engine()
        aggregated = engine.aggregate_threats(threat_reports)

        # 评估告警
        alert_engine = get_alert_engine()
        alerts = alert_engine.evaluate(threat_reports, export_records)

        # 应用严重级别过滤
        if severity_filter and severity_filter.upper() != 'ALL':
            severity_upper = severity_filter.upper()
            alerts = [a for a in alerts if a.severity == severity_upper]
            # 同时过滤报告
            threat_reports = [r for r in threat_reports if r.overall_severity == severity_upper]

        return {
            "success": True,
            "filename": file.filename,
            "aggregated": aggregated.to_dict(),
            "alerts": [a.to_dict() for a in alerts],
            "reports": [r.to_dict() for r in threat_reports],
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"扫描失败: {str(e)}")
    finally:
        # 清理临时文件
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


@app.get("/alerts")
async def get_alerts(
    severity: Optional[str] = Query(None, description="严重级别过滤"),
    since_hours: Optional[int] = Query(None, description="时间窗口（小时）"),
    rule_type: Optional[str] = Query(None, description="规则类型过滤"),
    limit: Optional[int] = Query(100, description="返回数量限制"),
):
    """获取告警列表

    Args:
        severity: 严重级别过滤（HIGH, MEDIUM, LOW, CRITICAL）
        since_hours: 只返回最近 N 小时的告警
        rule_type: 规则类型（severity, frequency, lineage_missing）
        limit: 返回数量限制

    Returns:
        告警列表 JSON
    """
    # 扫描所有 mock 数据获取告警
    mock_dir = DATA_DIR / "mock"
    all_reports: List[UnifiedThreatReport] = []
    all_records: List[Any] = []

    if mock_dir.exists():
        for csv_file in mock_dir.glob("*.csv"):
            try:
                reports, records = parse_log_file(str(csv_file))
                all_reports.extend(reports)
                all_records.extend(records)
            except Exception:
                continue

    # 评估告警
    alert_engine = get_alert_engine()
    all_alerts = alert_engine.evaluate(all_reports, all_records)

    # 应用过滤
    filtered_alerts = all_alerts

    if severity:
        filtered_alerts = [a for a in filtered_alerts if a.severity.upper() == severity.upper()]

    if rule_type:
        filtered_alerts = [a for a in filtered_alerts if a.rule_type == rule_type]

    if since_hours:
        cutoff = datetime.now() - timedelta(hours=since_hours)
        filtered_alerts = [
            a for a in filtered_alerts
            if a.timestamp and datetime.fromisoformat(a.timestamp.replace('Z', '+00:00')) >= cutoff
        ]

    # 限制数量前先计算总数
    total_count = len(filtered_alerts)
    filtered_alerts = filtered_alerts[:limit]

    return {
        "total": total_count,
        "alerts": [a.to_dict() for a in filtered_alerts],
    }


@app.get("/stats")
async def get_stats():
    """获取统计摘要

    Returns:
        统计摘要 JSON
    """
    # 扫描所有 mock 数据
    mock_dir = DATA_DIR / "mock"
    all_reports: List[UnifiedThreatReport] = []
    all_records: List[Any] = []

    if mock_dir.exists():
        for csv_file in mock_dir.glob("*.csv"):
            try:
                reports, records = parse_log_file(str(csv_file))
                all_reports.extend(reports)
                all_records.extend(records)
            except Exception:
                continue

    # 聚合威胁报告
    engine = get_detection_engine()
    aggregated = engine.aggregate_threats(all_reports)

    # 评估告警
    alert_engine = get_alert_engine()
    alerts = alert_engine.evaluate(all_reports, all_records)

    # 按严重级别统计
    by_severity = {
        'CRITICAL': sum(1 for a in alerts if a.severity == 'CRITICAL'),
        'HIGH': sum(1 for a in alerts if a.severity == 'HIGH'),
        'MEDIUM': sum(1 for a in alerts if a.severity == 'MEDIUM'),
        'LOW': sum(1 for a in alerts if a.severity == 'LOW'),
    }

    # 按规则类型统计
    by_rule_type = {
        'severity': sum(1 for a in alerts if a.rule_type == 'severity'),
        'frequency': sum(1 for a in alerts if a.rule_type == 'frequency'),
        'lineage_missing': sum(1 for a in alerts if a.rule_type == 'lineage_missing'),
    }

    # 按用户统计
    by_user: Dict[str, int] = {}
    for a in alerts:
        user = a.user or 'unknown'
        by_user[user] = by_user.get(user, 0) + 1

    # Top PHI 类型
    top_phi_types = dict(sorted(
        aggregated.phi_type_summary.items(),
        key=lambda x: -x[1]
    )[:10])

    return {
        "summary": {
            "total_files": aggregated.total_files,
            "total_threats": aggregated.total_threats,
            "total_high": aggregated.total_high,
            "total_medium": aggregated.total_medium,
            "total_low": aggregated.total_low,
            "phi_risk_files_count": len(aggregated.phi_risk_files),
        },
        "by_severity": by_severity,
        "by_rule_type": by_rule_type,
        "by_user": by_user,
        "top_phi_types": top_phi_types,
        "phi_risk_files": aggregated.phi_risk_files[:20],  # 限制返回数量
    }


@app.get("/report/export")
async def export_report(
    severity: Optional[str] = Query(None, description="严重级别过滤"),
    format: Optional[str] = Query("xlsx", description="导出格式（仅支持 xlsx）"),
):
    """导出 Excel 巡查报告

    Args:
        severity: 严重级别过滤
        format: 导出格式（仅支持 xlsx）

    Returns:
        Excel 文件下载
    """
    if format.lower() != 'xlsx':
        raise HTTPException(status_code=400, detail="目前仅支持 xlsx 格式导出")

    # 扫描所有 mock 数据
    mock_dir = DATA_DIR / "mock"
    all_reports: List[UnifiedThreatReport] = []
    all_records: List[Any] = []

    if mock_dir.exists():
        for csv_file in mock_dir.glob("*.csv"):
            try:
                reports, records = parse_log_file(str(csv_file))
                all_reports.extend(reports)
                all_records.extend(records)
            except Exception:
                continue

    # 应用过滤
    if severity:
        all_reports = [r for r in all_reports if r.overall_severity.upper() == severity.upper()]

    # 聚合威胁报告
    engine = get_detection_engine()
    aggregated = engine.aggregate_threats(all_reports)

    # 评估告警
    alert_engine = get_alert_engine()
    alerts = alert_engine.evaluate(all_reports, all_records)

    # 导出 Excel
    exporter = ExcelExporter()
    output_path = tempfile.NamedTemporaryFile(delete=False, suffix='.xlsx').name

    try:
        exporter.export(output_path, aggregated, alerts, all_reports)

        return FileResponse(
            output_path,
            media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            filename=f"phi_export_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"导出失败: {str(e)}")


@app.post("/alerts/suppress")
async def suppress_alert(
    rule_name: str = Form(...),
    minutes: Optional[int] = Form(60, description="抑制时长（分钟）"),
):
    """抑制指定规则的告警

    Args:
        rule_name: 规则名称
        minutes: 抑制时长（分钟）

    Returns:
        操作结果
    """
    alert_engine = get_alert_engine()
    alert_engine.suppress(rule_name, minutes)

    return {
        "success": True,
        "message": f"规则 {rule_name} 已抑制 {minutes} 分钟",
        "suppressed_until": alert_engine.suppression_list.get(rule_name).isoformat() if alert_engine.suppression_list.get(rule_name) else None,
    }


@app.get("/rules")
async def get_rules():
    """获取当前告警规则列表

    Returns:
        规则列表
    """
    alert_engine = get_alert_engine()

    rules_info = []
    for rule in alert_engine.rules:
        rules_info.append({
            "name": rule.name,
            "type": rule.__class__.__name__.replace('Rule', '').lower(),
            "severity_threshold": rule.severity_threshold,
            "description": rule.description,
        })

    return {
        "rules": rules_info,
        "suppressed_rules": list(alert_engine.get_suppressed_rules().keys()),
    }


# 启动服务时的入口点
if __name__ == "__main__":
    import os
    from dotenv import load_dotenv

    load_dotenv()

    port = int(os.getenv("PORT", "8080"))
    host = os.getenv("HOST", "0.0.0.0")
    log_level = os.getenv("LOG_LEVEL", "info")

    uvicorn.run(
        "api:app",
        host=host,
        port=port,
        log_level=log_level,
        reload=True,
    )