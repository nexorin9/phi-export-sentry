"""
邮件网关附件日志适配器
解析邮件外发日志，提取附件信息用于 PHI 泄露检测
"""

import csv
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Dict, Any

from ..detection_engine.engine import DetectionEngine, UnifiedThreatReport


# PHI 相关附件名模式
PHI_ATTACHMENT_PATTERNS = [
    r'.*患者.*\.xlsx?',
    r'.*病人.*\.xlsx?',
    r'.*病案.*\.xlsx?',
    r'.*诊断.*\.xlsx?',
    r'.*检验报告.*\.pdf',
    r'.*影像报告.*\.pdf',
    r'.*出院小结.*\.docx?',
    r'.*处方.*\.xlsx?',
    r'.*检验结果.*\.csv',
    r'.*_[\u4e00-\u9fa5]{2,4}_.*\.xlsx?',  # 姓名_日期格式
    r'.*\d{15,18}.*\.xlsx?',  # 含身份证号
    r'.*MR\d{6,12}.*\.xlsx?',  # 病案号
    r'.*BR\d{6,12}.*\.xlsx?',  # 病案号
]

# 高风险邮件主题关键词
HIGH_RISK_SUBJECT_KEYWORDS = [
    '患者数据', '病人信息', '病案导出', '检验报告', '影像数据',
    '处方明细', '诊断列表', '医疗数据', 'PHI', '隐私数据',
    '敏感信息', '内部数据', '数据导出', '批量导出',
]

# 中风险邮件主题关键词
MEDIUM_RISK_SUBJECT_KEYWORDS = [
    '数据', '报告', '导出', '清单', '明细', '列表',
    '统计', '汇总', '分析', '材料',
]


@dataclass
class EmailAttachmentLogEntry:
    """邮件附件日志条目"""
    timestamp: str
    sender: str
    recipient: str
    subject: str
    attachment_names: List[str] = field(default_factory=list)
    attachment_sizes: List[int] = field(default_factory=list)  # bytes
    cc: str = ""  # 抄送
    bcc: str = ""  # 密送
    status: str = "SENT"  # SENT, FAILED, BLOCKED
    server: str = ""  # 邮件服务器
    ip_address: str = ""  # 发送IP
    department: str = ""  # 部门
    reason: str = ""  # 拦截原因（如被拦截）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'timestamp': self.timestamp,
            'sender': self.sender,
            'recipient': self.recipient,
            'subject': self.subject,
            'attachment_names': self.attachment_names,
            'attachment_sizes': self.attachment_sizes,
            'cc': self.cc,
            'bcc': self.bcc,
            'status': self.status,
            'server': self.server,
            'ip_address': self.ip_address,
            'department': self.department,
            'reason': self.reason,
        }

    @property
    def attachment_count(self) -> int:
        """附件数量"""
        return len(self.attachment_names)

    @property
    def total_attachment_size(self) -> int:
        """附件总大小"""
        return sum(self.attachment_sizes)

    @property
    def has_phi_suspicious_attachment(self) -> bool:
        """判断附件名是否疑似包含 PHI"""
        for filename in self.attachment_names:
            for pattern in PHI_ATTACHMENT_PATTERNS:
                if re.match(pattern, filename, re.IGNORECASE):
                    return True
            # 额外检查：文件名含中文姓名格式
            if re.search(r'[\u4e00-\u9fa5]{2,4}', filename):
                # 检查是否紧跟数字或下划线（疑似患者姓名）
                if re.search(r'[\u4e00-\u9fa5]{2,4}[_\d]', filename):
                    return True
        return False

    @property
    def subject_risk_level(self) -> str:
        """评估邮件主题的风险级别"""
        subject_lower = self.subject.lower()

        # 高风险关键词
        for keyword in HIGH_RISK_SUBJECT_KEYWORDS:
            if keyword in subject_lower:
                return 'HIGH'

        # 中风险关键词
        for keyword in MEDIUM_RISK_SUBJECT_KEYWORDS:
            if keyword in subject_lower:
                return 'MEDIUM'

        return 'LOW'

    @property
    def is_externalRecipient(self) -> bool:
        """判断是否发送给外部邮箱（@后不是内部域名）"""
        if not self.recipient or '@' not in self.recipient:
            return False

        # 常见内部域名白名单
        internal_domains = [
            'hospital.org',
            'hospital.com',
            'internal.hospital',
            'his.hospital',
            'hospital.local',
        ]

        recipient_domain = self.recipient.split('@')[1].lower()
        for domain in internal_domains:
            if domain in recipient_domain:
                return False
        return True

    @property
    def is_phi_risk_email(self) -> bool:
        """综合判断是否为 PHI 泄露风险邮件"""
        # 条件1：附件名疑似含 PHI
        if self.has_phi_suspicious_attachment:
            return True

        # 条件2：发送给外部 + 主题高风险
        if self.is_externalRecipient and self.subject_risk_level == 'HIGH':
            return True

        # 条件3：多个附件 + 主题高风险
        if self.attachment_count > 2 and self.subject_risk_level == 'HIGH':
            return True

        return False


class EmailAdapter:
    """邮件网关附件日志适配器

    解析邮件外发日志（如邮件网关、DLP 系统的日志），
    提取附件信息用于 PHI 泄露检测。
    """

    def __init__(self):
        """初始化适配器"""
        self.entries: List[EmailAttachmentLogEntry] = []

    def parse_log(self, path: str) -> List[EmailAttachmentLogEntry]:
        """解析邮件附件日志文件

        支持 CSV 和 JSON 两种格式。

        Args:
            path: 日志文件路径

        Returns:
            List[EmailAttachmentLogEntry]: 解析后的日志条目列表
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

    def _parse_csv(self, path: str) -> List[EmailAttachmentLogEntry]:
        """解析 CSV 格式邮件附件日志

        期望的 CSV 字段：
        timestamp, sender, recipient, subject, attachment_names,
        attachment_sizes, cc, bcc, status, server, ip_address, department, reason
        """
        entries: List[EmailAttachmentLogEntry] = []

        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.DictReader(f)

            for row in reader:
                # 解析附件名列表（逗号分隔）
                attachment_names = []
                if 'attachment_names' in row and row['attachment_names']:
                    attachment_names = [
                        name.strip()
                        for name in row['attachment_names'].split(',')
                        if name.strip()
                    ]

                # 解析附件大小列表（逗号分隔，转换为字节）
                attachment_sizes = []
                if 'attachment_sizes' in row and row['attachment_sizes']:
                    for size_str in row['attachment_sizes'].split(','):
                        try:
                            size_str = size_str.strip()
                            if size_str.endswith('KB'):
                                attachment_sizes.append(int(float(size_str[:-2]) * 1024))
                            elif size_str.endswith('MB'):
                                attachment_sizes.append(int(float(size_str[:-2]) * 1024 * 1024))
                            elif size_str.endswith('GB'):
                                attachment_sizes.append(int(float(size_str[:-2]) * 1024 * 1024 * 1024))
                            else:
                                attachment_sizes.append(int(size_str))
                        except (ValueError, IndexError):
                            pass

                entry = EmailAttachmentLogEntry(
                    timestamp=row.get('timestamp', ''),
                    sender=row.get('sender', ''),
                    recipient=row.get('recipient', ''),
                    subject=row.get('subject', ''),
                    attachment_names=attachment_names,
                    attachment_sizes=attachment_sizes,
                    cc=row.get('cc', ''),
                    bcc=row.get('bcc', ''),
                    status=row.get('status', 'SENT'),
                    server=row.get('server', ''),
                    ip_address=row.get('ip_address', ''),
                    department=row.get('department', ''),
                    reason=row.get('reason', ''),
                )
                entries.append(entry)

        self.entries = entries
        return entries

    def _parse_json(self, path: str) -> List[EmailAttachmentLogEntry]:
        """解析 JSON 格式邮件附件日志

        支持的格式：
        - {"entries": [...]} 或 {"logs": [...]} 或直接数组
        """
        entries: List[EmailAttachmentLogEntry] = []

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
            elif 'email_logs' in data:
                rows = data['email_logs']
            elif 'attachments' in data:
                rows = data['attachments']
            else:
                rows = [data]
        else:
            return entries

        for row in rows:
            # 解析附件名列表
            attachment_names = []
            if 'attachment_names' in row:
                if isinstance(row['attachment_names'], list):
                    attachment_names = row['attachment_names']
                elif isinstance(row['attachment_names'], str):
                    attachment_names = [
                        name.strip()
                        for name in row['attachment_names'].split(',')
                        if name.strip()
                    ]

            # 解析附件大小列表
            attachment_sizes = []
            if 'attachment_sizes' in row:
                if isinstance(row['attachment_sizes'], list):
                    attachment_sizes = row['attachment_sizes']
                elif isinstance(row['attachment_sizes'], str):
                    for size_str in row['attachment_sizes'].split(','):
                        try:
                            size_str = size_str.strip()
                            if size_str.endswith('KB'):
                                attachment_sizes.append(int(float(size_str[:-2]) * 1024))
                            elif size_str.endswith('MB'):
                                attachment_sizes.append(int(float(size_str[:-2]) * 1024 * 1024))
                            elif size_str.endswith('GB'):
                                attachment_sizes.append(int(float(size_str[:-2]) * 1024 * 1024 * 1024))
                            else:
                                attachment_sizes.append(int(size_str))
                        except (ValueError, IndexError):
                            pass

            entry = EmailAttachmentLogEntry(
                timestamp=row.get('timestamp', ''),
                sender=row.get('sender', row.get('from', '')),
                recipient=row.get('recipient', row.get('to', row.get('recipients', ''))),
                subject=row.get('subject', ''),
                attachment_names=attachment_names,
                attachment_sizes=attachment_sizes,
                cc=row.get('cc', ''),
                bcc=row.get('bcc', ''),
                status=row.get('status', row.get('delivery_status', 'SENT')),
                server=row.get('server', row.get('mail_server', '')),
                ip_address=row.get('ip_address', row.get('client_ip', '')),
                department=row.get('department', row.get('dept', '')),
                reason=row.get('reason', row.get('block_reason', '')),
            )
            entries.append(entry)

        self.entries = entries
        return entries

    def detect_phi_attachment(
        self,
        entry: EmailAttachmentLogEntry,
        engine: DetectionEngine
    ) -> List[UnifiedThreatReport]:
        """检测邮件附件中的 PHI

        Args:
            entry: 邮件附件日志条目
            engine: PHI 检测引擎

        Returns:
            List[UnifiedThreatReport]: 威胁报告列表
        """
        reports: List[UnifiedThreatReport] = []

        for idx, filename in enumerate(entry.attachment_names):
            # 1. 使用文件名分析器
            from ..detection_engine.filename_analyzer import FilenameAnalyzer
            analyzer = FilenameAnalyzer(engine.config_path)
            context_result = analyzer.analyze_file(filename)

            # 2. 创建威胁报告
            report = UnifiedThreatReport(
                source='email_attachment',
                source_name=f"{entry.sender} -> {entry.recipient}: {filename}",
                timestamp=entry.timestamp,
            )

            if context_result.is_phi:
                from ..detection_engine.engine import ThreatMatch
                threat = ThreatMatch(
                    source='filename',
                    pattern_name='filename_phi_context',
                    label='邮件附件文件名PHI风险',
                    start=0,
                    end=len(filename),
                    text=filename,
                    severity='HIGH' if context_result.confidence >= 0.7 else 'MEDIUM',
                    confidence=context_result.confidence,
                )
                report.threats.append(threat)

            # 3. 检查附件名中的模式匹配
            for pattern in PHI_ATTACHMENT_PATTERNS:
                match = re.match(pattern, filename, re.IGNORECASE)
                if match:
                    from ..detection_engine.engine import ThreatMatch
                    threat = ThreatMatch(
                        source='pattern',
                        pattern_name='phi_attachment_pattern',
                        label='PHI附件名模式',
                        start=0,
                        end=len(filename),
                        text=filename,
                        severity='HIGH',
                        confidence=0.9,
                    )
                    report.threats.append(threat)
                    break

            # 4. 聚合报告
            if report.threats:
                engine._aggregate_report(report)
                reports.append(report)

        return reports

    def get_phi_risk_emails(
        self,
        entries: List[EmailAttachmentLogEntry] = None
    ) -> List[EmailAttachmentLogEntry]:
        """获取 PHI 泄露风险的邮件

        Args:
            entries: 可选，指定条目列表

        Returns:
            List[EmailAttachmentLogEntry]: PHI 风险邮件列表
        """
        if entries is None:
            entries = self.entries

        return [e for e in entries if e.is_phi_risk_email]

    def get_external_emails(
        self,
        entries: List[EmailAttachmentLogEntry] = None
    ) -> List[EmailAttachmentLogEntry]:
        """获取发送给外部的邮件

        Args:
            entries: 可选，指定条目列表

        Returns:
            List[EmailAttachmentLogEntry]: 外部邮件列表
        """
        if entries is None:
            entries = self.entries

        return [e for e in entries if e.is_externalRecipient]

    def get_blocked_emails(
        self,
        entries: List[EmailAttachmentLogEntry] = None
    ) -> List[EmailAttachmentLogEntry]:
        """获取被拦截的邮件

        Args:
            entries: 可选，指定条目列表

        Returns:
            List[EmailAttachmentLogEntry]: 被拦截的邮件列表
        """
        if entries is None:
            entries = self.entries

        return [e for e in entries if e.status == 'BLOCKED']

    def get_emails_by_sender(
        self,
        sender: str,
        entries: List[EmailAttachmentLogEntry] = None
    ) -> List[EmailAttachmentLogEntry]:
        """获取指定发件人的邮件

        Args:
            sender: 发件人邮箱或用户名
            entries: 可选，指定条目列表

        Returns:
            List[EmailAttachmentLogEntry]: 该发件人的邮件列表
        """
        if entries is None:
            entries = self.entries

        sender_lower = sender.lower()
        return [
            e for e in entries
            if sender_lower in e.sender.lower()
        ]

    def get_recent_emails(
        self,
        since_hours: int = 24,
        entries: List[EmailAttachmentLogEntry] = None
    ) -> List[EmailAttachmentLogEntry]:
        """获取最近 N 小时内的邮件

        Args:
            since_hours: 时间窗口（小时）
            entries: 可选，指定条目列表

        Returns:
            List[EmailAttachmentLogEntry]: 最近的邮件列表
        """
        if entries is None:
            entries = self.entries

        recent_entries: List[EmailAttachmentLogEntry] = []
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

    def to_dict_list(self) -> List[Dict[str, Any]]:
        """将所有条目转换为字典列表

        Returns:
            List[Dict[str, Any]]: 字典列表
        """
        return [e.to_dict() for e in self.entries]

    def get_statistics(self) -> Dict[str, Any]:
        """获取邮件发送统计信息

        Returns:
            Dict containing statistics about email attachments
        """
        if not self.entries:
            return {
                'total_emails': 0,
                'external_emails': 0,
                'phi_risk_emails': 0,
                'blocked_emails': 0,
                'total_attachments': 0,
                'by_department': {},
                'by_status': {},
            }

        stats = {
            'total_emails': len(self.entries),
            'external_emails': len(self.get_external_emails()),
            'phi_risk_emails': len(self.get_phi_risk_emails()),
            'blocked_emails': len(self.get_blocked_emails()),
            'total_attachments': sum(e.attachment_count for e in self.entries),
            'by_department': {},
            'by_status': {},
        }

        # 按部门统计
        for entry in self.entries:
            dept = entry.department or 'UNKNOWN'
            stats['by_department'][dept] = stats['by_department'].get(dept, 0) + 1

        # 按状态统计
        for entry in self.entries:
            stats['by_status'][entry.status] = stats['by_status'].get(entry.status, 0) + 1

        return stats