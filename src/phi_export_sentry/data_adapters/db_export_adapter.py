"""
数据库导出日志适配器
解析 HIS/EMR 的 SQL 查询导出日志（CSV/JSON 格式），
提取导出的表名、字段名、操作者、目标路径
"""

import csv
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Dict, Any


@dataclass
class DBExportLogEntry:
    """数据库导出日志条目"""
    timestamp: str
    user: str
    operation: str  # 'SELECT', 'EXPORT', 'BACKUP', etc.
    table_names: List[str] = field(default_factory=list)
    field_names: List[str] = field(default_factory=list)
    export_path: str = ""
    file_size: int = 0  # bytes
    sql: str = ""
    workstation: str = ""
    ip_address: str = ""
    record_count: int = 0
    status: str = "SUCCESS"  # SUCCESS, FAILED, PARTIAL

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'timestamp': self.timestamp,
            'user': self.user,
            'operation': self.operation,
            'table_names': self.table_names,
            'field_names': self.field_names,
            'export_path': self.export_path,
            'file_size': self.file_size,
            'sql': self.sql,
            'workstation': self.workstation,
            'ip_address': self.ip_address,
            'record_count': self.record_count,
            'status': self.status,
        }

    @property
    def is_phi_risk_table(self) -> bool:
        """判断是否涉及 PHI 相关表"""
        phi_tables = {
            'patient', 'patients', 'patient_info', 'patient_master',
            'medical_record', 'medical_records', 'emr', 'emrs',
            'diagnosis', 'diagnoses', 'prescription', 'prescriptions',
            'lab_result', 'lab_results', 'imaging', 'imaging_report',
            'infection', 'surgery', 'nursing_record', 'nursing_records',
        }
        for table in self.table_names:
            table_lower = table.lower()
            if table_lower in phi_tables:
                return True
            # 模糊匹配
            if 'patient' in table_lower or 'medical' in table_lower:
                return True
        return False


class DBExportAdapter:
    """数据库导出日志适配器

    解析 HIS/EMR 系统导出的 CSV/JSON 格式日志，
    提取导出操作的关键信息供 PHI 检测使用。
    """

    def __init__(self):
        """初始化适配器"""
        self.entries: List[DBExportLogEntry] = []

    def parse_csv(self, path: str) -> List[DBExportLogEntry]:
        """解析 CSV 格式的数据库导出日志

        Args:
            path: CSV 文件路径

        Returns:
            List[DBExportLogEntry]: 解析后的日志条目列表
        """
        entries: List[DBExportLogEntry] = []

        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.DictReader(f)

            for row in reader:
                # 解析表名列表（逗号分隔）
                table_names = []
                if 'table_names' in row and row['table_names']:
                    table_names = [t.strip() for t in row['table_names'].split(',')]

                # 解析字段名列表（逗号分隔）
                field_names = []
                if 'field_names' in row and row['field_names']:
                    field_names = [f.strip() for f in row['field_names'].split(',')]

                # 解析整型字段
                file_size = 0
                if 'file_size' in row and row['file_size']:
                    try:
                        file_size = int(row['file_size'])
                    except ValueError:
                        pass

                record_count = 0
                if 'record_count' in row and row['record_count']:
                    try:
                        record_count = int(row['record_count'])
                    except ValueError:
                        pass

                entry = DBExportLogEntry(
                    timestamp=row.get('timestamp', ''),
                    user=row.get('user', ''),
                    operation=row.get('operation', 'EXPORT'),
                    table_names=table_names,
                    field_names=field_names,
                    export_path=row.get('export_path', ''),
                    file_size=file_size,
                    sql=row.get('sql', ''),
                    workstation=row.get('workstation', ''),
                    ip_address=row.get('ip_address', ''),
                    record_count=record_count,
                    status=row.get('status', 'SUCCESS'),
                )
                entries.append(entry)

        self.entries = entries
        return entries

    def parse_json(self, path: str) -> List[DBExportLogEntry]:
        """解析 JSON 格式的数据库导出日志

        Args:
            path: JSON 文件路径

        Returns:
            List[DBExportLogEntry]: 解析后的日志条目列表
        """
        entries: List[DBExportLogEntry] = []

        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            data = json.load(f)

        # 支持多种 JSON 格式
        if isinstance(data, list):
            rows = data
        elif isinstance(data, dict):
            if 'exports' in data:
                rows = data['exports']
            elif 'logs' in data:
                rows = data['logs']
            elif 'entries' in data:
                rows = data['entries']
            else:
                rows = [data]
        else:
            return entries

        for row in rows:
            # 解析表名列表
            table_names = []
            if 'table_names' in row:
                if isinstance(row['table_names'], list):
                    table_names = row['table_names']
                elif isinstance(row['table_names'], str):
                    table_names = [t.strip() for t in row['table_names'].split(',')]

            # 解析字段名列表
            field_names = []
            if 'field_names' in row:
                if isinstance(row['field_names'], list):
                    field_names = row['field_names']
                elif isinstance(row['field_names'], str):
                    field_names = [f.strip() for f in row['field_names'].split(',')]

            # 解析整型字段
            file_size = 0
            if 'file_size' in row:
                try:
                    file_size = int(row['file_size'])
                except (ValueError, TypeError):
                    pass

            record_count = 0
            if 'record_count' in row:
                try:
                    record_count = int(row['record_count'])
                except (ValueError, TypeError):
                    pass

            entry = DBExportLogEntry(
                timestamp=row.get('timestamp', ''),
                user=row.get('user', ''),
                operation=row.get('operation', row.get('type', 'EXPORT')),
                table_names=table_names,
                field_names=field_names,
                export_path=row.get('export_path', row.get('output_path', '')),
                file_size=file_size,
                sql=row.get('sql', row.get('query', '')),
                workstation=row.get('workstation', row.get('host', '')),
                ip_address=row.get('ip_address', row.get('client_ip', '')),
                record_count=record_count,
                status=row.get('status', 'SUCCESS'),
            )
            entries.append(entry)

        self.entries = entries
        return entries

    def parse_sql_log(self, sql_text: str) -> Dict[str, Any]:
        """解析 SQL 语句，提取表名和 WHERE 条件中的 PHI 指示词

        Args:
            sql_text: SQL 语句文本

        Returns:
            Dict containing:
                - table_names: 提取的表名列表
                - phi_indicators: WHERE 条件中的 PHI 指示词列表
                - where_clauses: WHERE 条件片段列表
        """
        result = {
            'table_names': [],
            'phi_indicators': [],
            'where_clauses': [],
        }

        if not sql_text:
            return result

        # 提取表名（FROM, JOIN 子句）
        table_pattern = r'(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_]*(?:\s*,\s*[a-zA-Z_][a-zA-Z0-9_]*)*)'
        table_matches = re.findall(table_pattern, sql_text, re.IGNORECASE)
        result['table_names'] = [t.strip() for t in table_matches]

        # 提取 WHERE 子句
        where_pattern = r'WHERE\s+(.+?)(?:GROUP|ORDER|LIMIT|UNION|$)'
        where_matches = re.findall(where_pattern, sql_text, re.IGNORECASE | re.DOTALL)
        result['where_clauses'] = [w.strip() for w in where_matches]

        # PHI 指示词（可能在 WHERE 条件中出现）
        phi_keywords = [
            'name', 'patient_name', 'patientname', 'patient_id', 'patientid',
            'id_card', 'idcard', 'id_number', 'idnumber', 'identity',
            'phone', 'mobile', 'telephone', 'tel',
            'address', 'home_address',
            'birth_date', 'birthdate', 'birthday', 'dob',
            'diagnosis', 'diagnosis_text',
            'prescription', 'prescription_text',
            'medical_record', 'medicalrecord', 'mr_no', 'br_no',
            'social_security', 'insurance',
        ]

        for where_clause in result['where_clauses']:
            where_lower = where_clause.lower()
            for keyword in phi_keywords:
                if keyword in where_lower:
                    # 提取包含关键词的片段
                    match = re.search(
                        rf'({keyword}\s*[=<>LIKE]+\s*[\'"]?[a-zA-Z0-9\u4e00-\u9fa5]+[\'"]?)',
                        where_lower
                    )
                    if match:
                        result['phi_indicators'].append(match.group(1))

        return result

    def get_recent_exports(
        self,
        since_hours: int = 24
    ) -> List[DBExportLogEntry]:
        """获取最近 N 小时内的新导出记录

        Args:
            since_hours: 时间窗口（小时）

        Returns:
            List[DBExportLogEntry]: 符合条件的导出记录
        """
        recent_entries: List[DBExportLogEntry] = []
        cutoff_time = datetime.now() - timedelta(hours=since_hours)

        for entry in self.entries:
            if not entry.timestamp:
                continue

            try:
                # 尝试解析时间戳
                entry_time = None
                for fmt in [
                    '%Y-%m-%d %H:%M:%S',
                    '%Y-%m-%d %H:%M:%S.%f',
                    '%Y/%m/%d %H:%M:%S',
                    '%Y-%m-%dT%H:%M:%S',
                    '%Y-%m-%dT%H:%M:%S.%f',
                ]:
                    try:
                        entry_time = datetime.strptime(entry.timestamp, fmt)
                        break
                    except ValueError:
                        continue

                if entry_time and entry_time >= cutoff_time:
                    recent_entries.append(entry)

            except Exception:
                # 时间解析失败时跳过
                continue

        return recent_entries

    def get_phi_risk_exports(self) -> List[DBExportLogEntry]:
        """获取涉及 PHI 表的导出记录

        Returns:
            List[DBExportLogEntry]: 涉及 PHI 表的导出记录
        """
        return [e for e in self.entries if e.is_phi_risk_table]

    def get_exports_by_user(
        self,
        username: str
    ) -> List[DBExportLogEntry]:
        """获取指定用户的导出记录

        Args:
            username: 用户名

        Returns:
            List[DBExportLogEntry]: 该用户的导出记录
        """
        return [e for e in self.entries if e.user.lower() == username.lower()]

    def to_dict_list(self) -> List[Dict[str, Any]]:
        """将所有条目转换为字典列表

        Returns:
            List[Dict[str, Any]]: 字典列表
        """
        return [e.to_dict() for e in self.entries]