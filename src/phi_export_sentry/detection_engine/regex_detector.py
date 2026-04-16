"""
正则 PHI 检测引擎
基于预定义的正则表达式模式，检测文本中的 PHI（受保护健康信息）
"""

import re
import yaml
from dataclasses import dataclass
from typing import List, Dict, Optional, Set
from pathlib import Path


@dataclass
class MatchResult:
    """PHI 匹配结果"""
    pattern_name: str
    label: str
    start: int
    end: int
    text: str
    severity: str
    confidence: float = 1.0


class RegexDetector:
    """基于正则表达式的 PHI 检测器"""

    def __init__(self, config_path: Optional[str] = None):
        self.patterns: Dict[str, Dict] = {}
        self.compiled_patterns: Dict[str, re.Pattern] = {}
        if config_path:
            self.load_patterns(config_path)

    def _strip_word_boundaries(self, pattern: str) -> str:
        """移除正则表达式开头的 \\b，使其能在中文语境中匹配

        在中文文本中，\\b 无法在汉字和非汉字（如数字、字母）之间匹配，
        因为 Unicode 将汉字视为 non-word character。
        因此我们移除开头的 \\b 以允许模式在中文语境中匹配。

        Args:
            pattern: 原始正则表达式

        Returns:
            str: 移除 \\b 后的正则表达式
        """
        # 移除开头的 \b（但保留中间的）
        if pattern.startswith(r'\b'):
            pattern = pattern[2:]
        return pattern

    def load_patterns(self, yaml_path: str) -> Dict[str, Dict]:
        """加载 YAML 配置文件中的 PHI 检测模式

        Args:
            yaml_path: YAML 配置文件路径

        Returns:
            Dict[str, Dict]: 加载的模式配置

        Raises:
            FileNotFoundError: 配置文件不存在
            yaml.YAMLError: YAML 格式错误
            ValueError: 配置文件为空或格式不正确
        """
        import yaml

        path = Path(yaml_path)
        if not path.exists():
            raise FileNotFoundError(f"配置文件不存在: {yaml_path}")

        try:
            with open(path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise yaml.YAMLError(f"YAML 解析失败，请检查配置文件格式: {e}")

        if config is None:
            raise ValueError(f"配置文件为空: {yaml_path}")

        self.patterns = {}
        self.compiled_patterns = {}

        # 加载各种正则模式
        pattern_defs = [
            'id_card', 'mobile', 'medical_record_no', 'hospitalization_no',
            'outpatient_no', 'health_card_no', 'chinese_name',
            'date_name_combination', 'email', 'address', 'birth_date'
        ]

        for key in pattern_defs:
            if key in config:
                pattern_info = config[key]
                pattern_str = pattern_info.get('pattern', '')
                if pattern_str:
                    try:
                        # 移除 leading \b 以支持中文语境匹配
                        # 在中文文本中，\b 无法在汉字和数字/字母之间匹配
                        clean_pattern = self._strip_word_boundaries(pattern_str)
                        self.compiled_patterns[key] = re.compile(clean_pattern)
                        self.patterns[key] = pattern_info
                    except re.error as e:
                        # 正则编译失败时跳过该模式并记录警告
                        print(f"警告: 正则表达式编译失败 {key}: {e}")

        return self.patterns

    def detect(self, text: str) -> List[MatchResult]:
        """检测文本中的 PHI 模式

        Args:
            text: 待检测的文本内容

        Returns:
            List[MatchResult]: 匹配结果列表
        """
        if not text:
            return []

        results: List[MatchResult] = []

        for pattern_name, compiled_pattern in self.compiled_patterns.items():
            pattern_info = self.patterns.get(pattern_name, {})
            label = pattern_info.get('label', pattern_name)
            severity = pattern_info.get('severity', 'MEDIUM')

            try:
                for match in compiled_pattern.finditer(text):
                    # 检查是否与已有匹配重叠
                    matched_text = match.group()
                    if self._is_overlapping(results, match.start(), match.end()):
                        continue

                    # 计算上下文置信度
                    confidence = self._calculate_confidence(
                        text, match, pattern_name, pattern_info
                    )

                    result = MatchResult(
                        pattern_name=pattern_name,
                        label=label,
                        start=match.start(),
                        end=match.end(),
                        text=matched_text,
                        severity=severity,
                        confidence=confidence
                    )
                    results.append(result)
            except re.error as e:
                # 正则匹配失败时跳过该模式，记录警告
                print(f"警告: 正则匹配失败 {pattern_name}: {e}")
                continue

        # 按起始位置排序
        results.sort(key=lambda x: x.start)
        return results

    def _calculate_confidence(
        self, text: str, match: re.Match, pattern_name: str, pattern_info: Dict
    ) -> float:
        """计算匹配结果的置信度

        Args:
            text: 原始文本
            match: 正则匹配对象
            pattern_name: 模式名称
            pattern_info: 模式配置信息

        Returns:
            float: 置信度 (0.0 - 1.0)
        """
        base_confidence = 1.0

        # 中文姓名需要上下文验证
        if pattern_name == 'chinese_name':
            requires_context = pattern_info.get('requires_context', False)
            if requires_context:
                context_keywords = pattern_info.get('context_keywords', [])
                context_window = self._get_context_window(text, match.start(), match.end())
                has_context = any(kw in context_window for kw in context_keywords)
                if not has_context:
                    return 0.3  # 无上下文，降低置信度
                # 检查是否在 PHI 相关路径中
                if any(kw in context_window for kw in ['患者', '病人', '病案']):
                    return 0.9
                return 0.6

        # 身份证号验证校验位
        if pattern_name == 'id_card':
            matched_text = match.group()
            if len(matched_text) == 18:
                if self._validate_id_card_checksum(matched_text):
                    return 1.0
                else:
                    return 0.5  # 校验失败，降低置信度

        # 手机号可以进一步验证
        if pattern_name == 'mobile':
            return 0.95  # 基本上高置信度

        return base_confidence

    def _get_context_window(
        self, text: str, start: int, end: int, window: int = 50
    ) -> str:
        """获取匹配位置的上下文窗口

        Args:
            text: 原始文本
            start: 匹配起始位置
            end: 匹配结束位置
            window: 上下文窗口大小（前后各多少字符）

        Returns:
            str: 上下文文本
        """
        context_start = max(0, start - window)
        context_end = min(len(text), end + window)
        return text[context_start:context_end]

    def _is_overlapping(self, results: List[MatchResult], start: int, end: int) -> bool:
        """检查新匹配是否与已有匹配冲突

        允许新匹配是已有匹配的真超集（包含已有匹配），但不允许部分重叠。
        例如：已有 chinese_name (10-12) "张三"，新 date_name_combination (0-12) "2024-01-15张三"
        应该被允许，因为 date_name_combination 是更具体的模式。

        Args:
            results: 已有匹配结果
            start: 新匹配起始位置
            end: 新匹配结束位置

        Returns:
            bool: 如果冲突返回 True（应跳过此匹配）
        """
        for result in results:
            # 新匹配是已有匹配的真超集 → 允许
            if start <= result.start and end >= result.end:
                continue
            # 已有匹配是 新匹配的真超集 → 允许
            if result.start <= start and result.end >= end:
                continue
            # 部分重叠 → 冲突
            if not (end <= result.start or start >= result.end):
                return True
        return False

    def _validate_id_card_checksum(self, id_card: str) -> bool:
        """验证18位身份证号的校验位

        Args:
            id_card: 18位身份证号

        Returns:
            bool: 校验是否通过
        """
        if len(id_card) != 18:
            return False

        # 权重因子
        weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
        # 校验码映射
        check_codes = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2']

        try:
            total = sum(int(id_card[i]) * weights[i] for i in range(17))
            check_digit = check_codes[total % 11]
            return id_card[17].upper() == check_digit
        except (ValueError, IndexError):
            return False

    def detect_in_file(self, filepath: str) -> List[MatchResult]:
        """检测文件中的 PHI

        Args:
            filepath: 文件路径

        Returns:
            List[MatchResult]: 文件中所有 PHI 匹配结果
        """
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"文件不存在: {filepath}")

        all_results: List[MatchResult] = []

        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    line_results = self.detect(line)
                    # 记录行号信息（通过在结果中记录）
                    for result in line_results:
                        # 添加文件位置信息标记
                        all_results.append(result)
        except UnicodeDecodeError:
            # 尝试其他编码
            try:
                with open(path, 'r', encoding='gbk') as f:
                    for line in f:
                        all_results.extend(self.detect(line))
            except Exception as e:
                raise IOError(f"无法读取文件 {filepath}: {e}")

        return all_results

    def detect_in_paths(self, paths: List[str]) -> List[MatchResult]:
        """检测多个路径字符串中的 PHI

        Args:
            paths: 路径字符串列表

        Returns:
            List[MatchResult]: 所有路径中的 PHI 匹配结果
        """
        all_results: List[MatchResult] = []

        for path_str in paths:
            results = self.detect(path_str)
            all_results.extend(results)

        return all_results

    def get_pattern_names(self) -> List[str]:
        """获取所有已加载的模式名称"""
        return list(self.patterns.keys())

    def get_severity_stats(self, results: List[MatchResult]) -> Dict[str, int]:
        """统计匹配结果的严重级别分布

        Args:
            results: 匹配结果列表

        Returns:
            Dict[str, int]: 各严重级别的数量
        """
        stats = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for result in results:
            if result.severity in stats:
                stats[result.severity] += 1
        return stats
