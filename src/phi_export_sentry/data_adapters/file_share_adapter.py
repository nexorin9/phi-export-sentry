"""
文件共享日志适配器
解析 SMB/NFS 文件共享访问日志，提取文件操作信息
用于检测通过文件共享渠道的 PHI 数据泄露
"""

import csv
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Dict, Any


# 外部设备/路径指示词（按优先级排序）
EXTERNAL_DEVICE_PATTERNS = [
    (r'[A-Z]:[/\\]', False),     # Windows 盘符（所有本地盘）
    (r'/media/', False),          # Linux/Mac 外挂载点
    (r'/mnt/usb', True),         # Linux/Mac USB 挂载点
    (r'/Volumes/', False),       # Mac 外置卷
    (r'\\\\[^\\]+\\[^\\]+', False), # UNC 路径（远程共享）
    (r'U:[/\\]', True),          # U 盘盘符（高风险）
    (r'D:[/\\]', True),          # D 盘（可能有 USB）
    (r'E:[/\\]', True),          # E 盘（可能有 USB）
    (r'external', True),         # external 目录
    (r'usb', True),              # usb 关键词
]

# 内部存储路径（不视为外部设备）
INTERNAL_PATHS = [
    '/mnt/nas/',
    '/mnt/shared/',
    '/shared/',
]

# PHI 相关文件类型
PHI_FILE_EXTENSIONS = {
    '.xlsx', '.xls',       # Excel - 常见数据载体
    '.csv',                # CSV - 常见数据载体
    '.docx', '.doc',       # Word - 文档
    '.txt',                # 文本文件
    '.bak',                # 备份文件
}

# PHI 相关路径关键词
PHI_PATH_KEYWORDS = [
    'patient', 'patients',
    'medical_record', 'medical_records', 'emr',
    'diagnosis', 'diagnoses',
    'lab_result', 'lab_results',
    'imaging', 'imaging_report',
    'prescription', 'prescriptions',
    'nursing', 'nursing_record',
    'patient_info', 'patient_master',
    '出院小结', '检验报告', '影像报告',
    '病案号', '患者', '病人',
]


@dataclass
class FileShareLogEntry:
    """文件共享日志条目"""
    timestamp: str
    user: str
    workstation: str
    ip_address: str
    operation: str  # 'COPY', 'MOVE', 'WRITE', 'READ', 'DELETE'
    src_path: str = ""
    dest_path: str = ""
    file_size: int = 0  # bytes
    file_name: str = ""
    status: str = "SUCCESS"  # SUCCESS, FAILED, PARTIAL
    duration_ms: int = 0  # 操作耗时（毫秒）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'timestamp': self.timestamp,
            'user': self.user,
            'workstation': self.workstation,
            'ip_address': self.ip_address,
            'operation': self.operation,
            'src_path': self.src_path,
            'dest_path': self.dest_path,
            'file_size': self.file_size,
            'file_name': self.file_name,
            'status': self.status,
            'duration_ms': self.duration_ms,
        }

    @property
    def is_external_destination(self) -> bool:
        """判断目标路径是否指向外部设备

        排除内部共享路径（如 /mnt/nas/, /shared/），
        只识别真正的外部设备（USB、挂载的外部存储等）。
        """
        if not self.dest_path:
            return False

        dest_lower = self.dest_path.lower()

        # 首先检查是否为内部路径
        for internal_path in INTERNAL_PATHS:
            if internal_path.lower() in dest_lower:
                return False

        # 然后检查外部设备模式
        for pattern, _ in EXTERNAL_DEVICE_PATTERNS:
            if re.search(pattern, self.dest_path, re.IGNORECASE):
                return True
        return False

    @property
    def is_phi_risk_file(self) -> bool:
        """判断文件是否为 PHI 相关文件"""
        # 检查文件扩展名
        if self.file_name:
            ext = Path(self.file_name).suffix.lower()
            if ext in PHI_FILE_EXTENSIONS:
                return True

        # 检查路径关键词
        combined_path = f"{self.src_path} {self.dest_path}".lower()
        for keyword in PHI_PATH_KEYWORDS:
            if keyword.lower() in combined_path:
                return True
        return False

    @property
    def is_suspicious_operation(self) -> bool:
        """判断是否为可疑操作（COPY/MOVE 到外部设备 + PHI 文件）"""
        return (
            self.operation in ('COPY', 'MOVE') and
            self.is_external_destination and
            self.is_phi_risk_file
        )


class FileShareAdapter:
    """文件共享日志适配器

    解析 SMB/NFS 文件共享访问日志，
    提取文件操作信息用于 PHI 泄露检测。
    """

    def __init__(self):
        """初始化适配器"""
        self.entries: List[FileShareLogEntry] = []

    def parse_log_file(self, path: str) -> List[FileShareLogEntry]:
        """解析文件共享日志文件

        支持 CSV 和 JSON 两种格式。

        Args:
            path: 日志文件路径

        Returns:
            List[FileShareLogEntry]: 解析后的日志条目列表
        """
        file_path = Path(path)

        if not file_path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")

        suffix = file_path.suffix.lower()

        if suffix == '.csv':
            return self._parse_csv(path)
        elif suffix == '.json':
            return self._parse_json(path)
        else:
            # 尝试自动检测格式
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                first_line = f.readline().strip()
                if first_line.startswith('{') or first_line.startswith('['):
                    return self._parse_json(path)
                else:
                    return self._parse_csv(path)

    def _parse_csv(self, path: str) -> List[FileShareLogEntry]:
        """解析 CSV 格式文件共享日志

        期望的 CSV 字段：
        timestamp, user, workstation, ip_address, operation,
        src_path, dest_path, file_size, file_name, status, duration_ms
        """
        entries: List[FileShareLogEntry] = []

        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.DictReader(f)

            for row in reader:
                # 解析整数字段
                file_size = 0
                if 'file_size' in row and row['file_size']:
                    try:
                        file_size = int(row['file_size'])
                    except ValueError:
                        pass

                duration_ms = 0
                if 'duration_ms' in row and row['duration_ms']:
                    try:
                        duration_ms = int(row['duration_ms'])
                    except ValueError:
                        pass

                entry = FileShareLogEntry(
                    timestamp=row.get('timestamp', ''),
                    user=row.get('user', ''),
                    workstation=row.get('workstation', ''),
                    ip_address=row.get('ip_address', ''),
                    operation=row.get('operation', 'READ'),
                    src_path=row.get('src_path', ''),
                    dest_path=row.get('dest_path', ''),
                    file_size=file_size,
                    file_name=row.get('file_name', ''),
                    status=row.get('status', 'SUCCESS'),
                    duration_ms=duration_ms,
                )
                entries.append(entry)

        self.entries = entries
        return entries

    def _parse_json(self, path: str) -> List[FileShareLogEntry]:
        """解析 JSON 格式文件共享日志

        支持的格式：
        - {"entries": [...]} 或 {"logs": [...]} 或直接数组
        """
        entries: List[FileShareLogEntry] = []

        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            data = json.load(f)

        # 支持多种 JSON 格式
        if isinstance(data, list):
            rows = data
        elif isinstance(data, dict):
            if 'entries' in data:
                rows = data['entries']
            elif 'logs' in data:
                rows = data['logs']
            elif 'file_operations' in data:
                rows = data['file_operations']
            else:
                rows = [data]
        else:
            return entries

        for row in rows:
            # 解析整数字段
            file_size = 0
            if 'file_size' in row:
                try:
                    file_size = int(row['file_size'])
                except (ValueError, TypeError):
                    pass

            duration_ms = 0
            if 'duration_ms' in row:
                try:
                    duration_ms = int(row['duration_ms'])
                except (ValueError, TypeError):
                    pass

            entry = FileShareLogEntry(
                timestamp=row.get('timestamp', ''),
                user=row.get('user', row.get('username', '')),
                workstation=row.get('workstation', row.get('host', '')),
                ip_address=row.get('ip_address', row.get('client_ip', '')),
                operation=row.get('operation', row.get('action', 'READ')),
                src_path=row.get('src_path', row.get('source', '')),
                dest_path=row.get('dest_path', row.get('destination', '')),
                file_size=file_size,
                file_name=row.get('file_name', row.get('filename', '')),
                status=row.get('status', 'SUCCESS'),
                duration_ms=duration_ms,
            )
            entries.append(entry)

        self.entries = entries
        return entries

    def detect_external_destination(self, entry: FileShareLogEntry) -> bool:
        """检测文件操作是否导出到外部设备

        Args:
            entry: 文件共享日志条目

        Returns:
            bool: True 表示导出到外部设备
        """
        return entry.is_external_destination

    def get_file_operations_by_user(
        self,
        username: str,
        entries: List[FileShareLogEntry] = None
    ) -> List[FileShareLogEntry]:
        """获取指定用户的文件操作记录

        Args:
            username: 用户名
            entries: 可选，指定条目列表（默认为 self.entries）

        Returns:
            List[FileShareLogEntry]: 该用户的文件操作记录
        """
        if entries is None:
            entries = self.entries

        return [
            e for e in entries
            if e.user.lower() == username.lower()
        ]

    def get_suspicious_operations(
        self,
        entries: List[FileShareLogEntry] = None
    ) -> List[FileShareLogEntry]:
        """获取可疑的文件操作（COPY/MOVE 到外部 + PHI 文件）

        Args:
            entries: 可选，指定条目列表

        Returns:
            List[FileShareLogEntry]: 可疑操作列表
        """
        if entries is None:
            entries = self.entries

        return [e for e in entries if e.is_suspicious_operation]

    def get_external_exports(
        self,
        entries: List[FileShareLogEntry] = None
    ) -> List[FileShareLogEntry]:
        """获取所有导出到外部设备的操作

        Args:
            entries: 可选，指定条目列表

        Returns:
            List[FileShareLogEntry]: 导出到外部设备的操作列表
        """
        if entries is None:
            entries = self.entries

        return [e for e in entries if e.is_external_destination]

    def get_phi_risk_operations(
        self,
        entries: List[FileShareLogEntry] = None
    ) -> List[FileShareLogEntry]:
        """获取涉及 PHI 文件的操作

        Args:
            entries: 可选，指定条目列表

        Returns:
            List[FileShareLogEntry]: PHI 风险操作列表
        """
        if entries is None:
            entries = self.entries

        return [e for e in entries if e.is_phi_risk_file]

    def get_recent_operations(
        self,
        since_hours: int = 24,
        entries: List[FileShareLogEntry] = None
    ) -> List[FileShareLogEntry]:
        """获取最近 N 小时内的文件操作

        Args:
            since_hours: 时间窗口（小时）
            entries: 可选，指定条目列表

        Returns:
            List[FileShareLogEntry]: 最近的操作记录
        """
        if entries is None:
            entries = self.entries

        recent_entries: List[FileShareLogEntry] = []
        cutoff_time = datetime.now() - timedelta(hours=since_hours)

        for entry in entries:
            if not entry.timestamp:
                continue

            try:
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
                continue

        return recent_entries

    def get_operations_by_workstation(
        self,
        workstation: str,
        entries: List[FileShareLogEntry] = None
    ) -> List[FileShareLogEntry]:
        """获取指定工作站的的所有操作

        Args:
            workstation: 工作站名称
            entries: 可选，指定条目列表

        Returns:
            List[FileShareLogEntry]: 该工作站的记录
        """
        if entries is None:
            entries = self.entries

        return [
            e for e in entries
            if e.workstation.lower() == workstation.lower()
        ]

    def to_dict_list(self) -> List[Dict[str, Any]]:
        """将所有条目转换为字典列表

        Returns:
            List[Dict[str, Any]]: 字典列表
        """
        return [e.to_dict() for e in self.entries]

    def get_statistics(self) -> Dict[str, Any]:
        """获取文件共享操作的统计信息

        Returns:
            Dict containing statistics about file operations
        """
        if not self.entries:
            return {
                'total_operations': 0,
                'by_operation': {},
                'by_user': {},
                'external_exports_count': 0,
                'phi_risk_count': 0,
                'suspicious_count': 0,
            }

        stats = {
            'total_operations': len(self.entries),
            'by_operation': {},
            'by_user': {},
            'external_exports_count': len(self.get_external_exports()),
            'phi_risk_count': len(self.get_phi_risk_operations()),
            'suspicious_count': len(self.get_suspicious_operations()),
        }

        # 按操作类型统计
        for entry in self.entries:
            stats['by_operation'][entry.operation] = \
                stats['by_operation'].get(entry.operation, 0) + 1

        # 按用户统计
        for entry in self.entries:
            stats['by_user'][entry.user] = \
                stats['by_user'].get(entry.user, 0) + 1

        return stats