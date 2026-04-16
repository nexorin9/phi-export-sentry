"""
关键词 PHI 检测引擎
基于预定义关键词列表，检测文件路径、SQL 日志内容中的 PHI 指示词
（患者姓名、科室、诊断等），结合上下文判断是否为 PHI 泄露
"""

import re
import yaml
from dataclasses import dataclass
from typing import List, Set, Optional, Dict
from pathlib import Path


@dataclass
class KeywordMatch:
    """关键词匹配结果"""
    keyword: str
    label: str
    position: int
    context_before: str  # 匹配位置前 N 个字符
    context_after: str   # 匹配位置后 N 个字符
    severity: str
    source: str  # 'text' / 'sql_column' / 'sql_where'


class KeywordDetector:
    """基于关键词的 PHI 检测器

    从 YAML 配置加载 PHI 指示词列表，检测文本和 SQL 中的关键词匹配。
    专门处理：
    - 文件路径中的 PHI 指示词（患者、病人、病案号等）
    - SQL 列名中的敏感字段（patient_name、id_card 等）
    - SQL WHERE 条件中的 PHI 指示词
    """

    def __init__(self, config_path: Optional[str] = None):
        """初始化关键词检测器

        Args:
            config_path: 可选的 YAML 配置文件路径
        """
        self.config_path = config_path
        self.path_keywords: Set[str] = set()
        self.sql_columns: Set[str] = set()
        self.sql_where_values: Set[str] = set()
        self.severity_levels: Dict[str, str] = {}

        if config_path:
            self.load_keywords(config_path)

    def load_keywords(self, yaml_path: str) -> Set[str]:
        """从 YAML 配置文件加载关键词

        Args:
            yaml_path: YAML 配置文件路径

        Returns:
            Set[str]: 所有加载的关键词集合
        """
        path = Path(yaml_path)
        if not path.exists():
            raise FileNotFoundError(f"配置文件不存在: {yaml_path}")

        with open(path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)

        # 加载路径 PHI 指示词
        if 'path_keywords' in config:
            path_config = config['path_keywords']
            keywords = path_config.get('keywords', [])
            self.path_keywords.update(keywords)
            self.severity_levels['path_keywords'] = path_config.get('severity', 'MEDIUM')

        # 加载 SQL 列名关键词
        if 'sql_phi_keywords' in config:
            sql_config = config['sql_phi_keywords']
            columns = sql_config.get('columns', [])
            self.sql_columns.update(columns)
            where_values = sql_config.get('where_values', [])
            self.sql_where_values.update(where_values)
            self.severity_levels['sql_phi_keywords'] = sql_config.get('severity', 'MEDIUM')

        return self.path_keywords

    def detect_in_text(self, text: str) -> List[KeywordMatch]:
        """检测文本中的 PHI 关键词

        Args:
            text: 待检测的文本内容

        Returns:
            List[KeywordMatch]: 关键词匹配结果列表
        """
        if not text:
            return []

        results: List[KeywordMatch] = []
        severity = self.severity_levels.get('path_keywords', 'MEDIUM')

        # 检测路径关键词
        for keyword in self.path_keywords:
            # 使用正则进行大小写不敏感匹配
            pattern = re.escape(keyword)
            for match in re.finditer(pattern, text, re.IGNORECASE):
                pos = match.start()
                context_before = self.get_context_window(text, pos, window=50)
                context_after = self.get_context_window(
                    text, pos + len(keyword), window=50
                )

                results.append(KeywordMatch(
                    keyword=keyword,
                    label=f"路径PHI指示词:{keyword}",
                    position=pos,
                    context_before=context_before,
                    context_after=context_after,
                    severity=severity,
                    source='text'
                ))

        # 按位置排序
        results.sort(key=lambda x: x.position)
        return results

    def detect_in_sql(self, sql: str) -> List[KeywordMatch]:
        """检测 SQL 中的 PHI 关键词

        专门解析 SQL 中的：
        - SELECT/FROM 子句的列名
        - WHERE 条件中的值

        Args:
            sql: SQL 语句

        Returns:
            List[KeywordMatch]: 关键词匹配结果列表
        """
        if not sql:
            return []

        results: List[KeywordMatch] = []
        sql_severity = self.severity_levels.get('sql_phi_keywords', 'MEDIUM')

        # 检测 SQL 列名
        results.extend(self._detect_sql_columns(sql, sql_severity))

        # 检测 WHERE 子句中的值
        results.extend(self._detect_sql_where_values(sql, sql_severity))

        # 按位置排序
        results.sort(key=lambda x: x.position)
        return results

    def _detect_sql_columns(self, sql: str, severity: str) -> List[KeywordMatch]:
        """检测 SQL SELECT/FROM 子句中的敏感列名

        Args:
            sql: SQL 语句
            severity: 严重级别

        Returns:
            List[KeywordMatch]: 列名匹配结果
        """
        results: List[KeywordMatch] = []
        sql_upper = sql.upper()

        for column in self.sql_columns:
            # 匹配 SELECT 和 FROM 之间的列名（处理各种写法）
            # 例如: SELECT patient_name, id_card FROM
            # 例如: SELECT patient_name AS "姓名" FROM
            patterns = [
                # SELECT ... column ... FROM
                rf'(?i)SELECT\s+.+?\b{re.escape(column)}\b.+?FROM',
                # column 单独出现
                rf'(?i)\b{re.escape(column)}\b',
            ]

            for pattern in patterns:
                for match in re.finditer(pattern, sql):
                    # 检查是否是真正的列名上下文
                    pos = match.start()
                    context_before = self.get_context_window(sql, pos, window=30)
                    context_after = self.get_context_window(
                        sql, pos + len(match.group()), window=30
                    )

                    # 检查上下文是否在 SELECT 或 FROM 附近
                    nearby_select = 'SELECT' in sql_upper[max(0, pos-100):pos]
                    nearby_from = 'FROM' in sql_upper[pos:min(len(sql), pos+100)]

                    if nearby_select or nearby_from or pattern == patterns[1]:
                        results.append(KeywordMatch(
                            keyword=column,
                            label=f"SQL敏感列名:{column}",
                            position=pos,
                            context_before=context_before,
                            context_after=context_after,
                            severity=severity,
                            source='sql_column'
                        ))
                        break  # 避免同一列多次匹配

        return results

    def _detect_sql_where_values(self, sql: str, severity: str) -> List[KeywordMatch]:
        """检测 SQL WHERE 条件中的 PHI 指示词

        例如: WHERE patient_name = '张三' 或 WHERE 姓名 = '李四'

        Args:
            sql: SQL 语句
            severity: 严重级别

        Returns:
            List[KeywordMatch]: WHERE 值匹配结果
        """
        results: List[KeywordMatch] = []

        # 分割 SQL 找到每个 WHERE 条件
        # 先找到 WHERE 关键字位置
        where_pattern = re.compile(r'(?i)\bWHERE\b', re.IGNORECASE)

        for where_match in where_pattern.finditer(sql):
            where_start = where_match.start()
            # 找到 WHERE 后面的内容，直到 ORDER BY/GROUP BY/LIMIT/; 或字符串结尾
            after_where = sql[where_start + len(where_match.group()):]

            # 找到 WHERE 条件的边界
            clause_end = len(after_where)
            for boundary in [r'\bORDER\b', r'\bGROUP\b', r'\bLIMIT\b', r'\bHAVING\b']:
                boundary_match = re.search(boundary, after_where, re.IGNORECASE)
                if boundary_match:
                    clause_end = min(clause_end, boundary_match.start())

            where_clause = after_where[:clause_end].strip()

            # 在 WHERE 子句中查找关键词
            for keyword in self.sql_where_values:
                # 匹配 keyword 在 WHERE 值中（引号内的值）
                # 例如: 姓名 = '李四' 中的 '李四' 包含 "姓名"
                value_pattern = rf"(?i)({re.escape(keyword)})\s*(?:=|LIKE|IN)\s*['\"]([^'\"]+)['\"]"
                for value_match in re.finditer(value_pattern, where_clause, re.IGNORECASE):
                    keyword_pos = value_match.start()
                    actual_pos = where_start + 6 + keyword_pos  # 6 = len("WHERE ")
                    context_before = self.get_context_window(sql, actual_pos, window=50)
                    context_after = self.get_context_window(sql, actual_pos + len(keyword), window=50)

                    results.append(KeywordMatch(
                        keyword=keyword,
                        label=f"SQL WHERE PHI值:{keyword}",
                        position=actual_pos,
                        context_before=context_before,
                        context_after=context_after,
                        severity=severity,
                        source='sql_where'
                    ))

                # 也检测 WHERE 值中直接包含关键词（用于捕获列名 = 值 的情况）
                # 例如: 诊断 = '感冒' 但关键词中没有"诊断"
                # 这种直接在整个 where  clause 中搜索关键词
                if keyword.lower() in where_clause.lower():
                    # 检查关键词是否在引号内
                    quoted_keyword = rf"['\"].*?{re.escape(keyword)}.*?['\"]"
                    if re.search(quoted_keyword, where_clause, re.IGNORECASE):
                        # 关键词在引号内，说明是值的一部分
                        keyword_match = re.search(rf"{re.escape(keyword)}", where_clause, re.IGNORECASE)
                        if keyword_match:
                            actual_pos = where_start + 6 + keyword_match.start()
                            context_before = self.get_context_window(sql, actual_pos, window=50)
                            context_after = self.get_context_window(sql, actual_pos + len(keyword), window=50)

                            results.append(KeywordMatch(
                                keyword=keyword,
                                label=f"SQL WHERE PHI值:{keyword}",
                                position=actual_pos,
                                context_before=context_before,
                                context_after=context_after,
                                severity=severity,
                                source='sql_where'
                            ))

        return results

    def get_context_window(self, text: str, position: int, window: int = 50) -> str:
        """获取指定位置的上下文窗口

        Args:
            text: 原始文本
            position: 位置索引
            window: 上下文窗口大小（前后各多少字符）

        Returns:
            str: 上下文文本
        """
        context_start = max(0, position - window)
        context_end = min(len(text), position + window)
        return text[context_start:context_end]

    def get_all_keywords(self) -> Dict[str, Set[str]]:
        """获取所有已加载的关键词分类

        Returns:
            Dict[str, Set[str]]: 分类关键词字典
        """
        return {
            'path_keywords': self.path_keywords,
            'sql_columns': self.sql_columns,
            'sql_where_values': self.sql_where_values
        }

    def get_severity_stats(self, matches: List[KeywordMatch]) -> Dict[str, int]:
        """统计匹配结果的严重级别分布

        Args:
            matches: 匹配结果列表

        Returns:
            Dict[str, int]: 各严重级别的数量
        """
        stats = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for match in matches:
            if match.severity in stats:
                stats[match.severity] += 1
        return stats

    def has_phi_indicators(self, text: str) -> bool:
        """快速检查文本是否包含 PHI 指示词

        Args:
            text: 待检测文本

        Returns:
            bool: 是否包含 PHI 指示词
        """
        if not text:
            return False

        text_lower = text.lower()
        for keyword in self.path_keywords:
            if keyword.lower() in text_lower:
                return True
        return False

    def has_phi_columns(self, sql: str) -> bool:
        """快速检查 SQL 是否包含敏感列名

        Args:
            sql: SQL 语句

        Returns:
            bool: 是否包含敏感列名
        """
        if not sql:
            return False

        sql_lower = sql.lower()
        for column in self.sql_columns:
            if column.lower() in sql_lower:
                return True
        return False
