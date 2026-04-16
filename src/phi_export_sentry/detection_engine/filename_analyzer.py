"""
文件名上下文 PHI 分析器
对文件名进行分词，检测【姓名+数字】【日期+病案号】等组合模式，
提升纯正则的上下文感知能力
"""

import re
import yaml
from dataclasses import dataclass
from typing import List, Dict, Optional, Set, Tuple
from pathlib import Path


@dataclass
class ContextResult:
    """文件名上下文分析结果"""
    is_phi: bool
    confidence: float  # 0.0 - 1.0
    detected_patterns: List[str]  # 检测到的模式列表
    token_types: Dict[str, str]  # token -> 类型 (name/date/number/keyword/separator/unknown)
    risk_indicators: List[str]  # 风险指示词
    suggestion: str  # 建议操作


@dataclass
class TokenInfo:
    """分词信息"""
    value: str
    token_type: str  # chinese_name, date, number, record_no, keyword, separator, other
    start_pos: int
    end_pos: int


class FilenameAnalyzer:
    """文件名上下文 PHI 分析器

    通过分词和上下文分析，检测文件名中是否存在 PHI 泄露风险。
    重点识别以下组合模式：
    - 中文姓名 + 数字（如 王五_20240115）
    - 日期字符串 + 报告/小结等关键词
    - 病案号 + 报告类型
    - 患者相关关键词 + 具体信息
    """

    # 中文姓名常见长度为 2-4 字
    CHINESE_NAME_MIN_LEN = 2
    CHINESE_NAME_MAX_LEN = 4

    # 常见分隔符
    SEPARATORS = set('_/-.()（）【】[]{}《》<>＋＋##')

    # PHI 相关关键词（高风险）
    PHI_KEYWORDS = {
        '患者', '病人', '病案号', '诊断', '检验报告', '影像报告',
        '出院小结', '病历', '处方', '化验单', '检查单', '手术记录',
        '麻醉记录', '体温单', '护理记录', '会诊记录', '知情同意书',
        '入院记录', '出院记录', '死亡记录', '抢救记录', '输血记录',
        '病案', '检验结果', '检查报告', '诊断证明', '医学影像'
    }

    # 报告类型关键词（需配合其他信息才构成高风险）
    REPORT_KEYWORDS = {
        '报告', '小结', '记录', '单', '证明', '单据', '清单',
        '明细', '列表', '详情', '说明'
    }

    # 日期格式模式
    DATE_PATTERNS = [
        r'\d{8}',           # 20240115
        r'\d{4}[-/年]\d{1,2}[-/月]\d{1,2}',  # 2024-01-15 或 2024年01月15日
        r'\d{4}\d{2}\d{2}',  # 20240115
        r'\d{1,2}[-/月]\d{1,2}',  # 01-15
    ]

    # 病案号格式模式
    RECORD_NO_PATTERNS = [
        r'(MR|BR|ZY|M|Z|Y)\d{6,12}',  # MR20240001
        r'(MZ|OP|CL)\d{8,12}',       # MZ20240001
        r'(ZY|BN|IN)\d{8,12}',       # ZY20240001
    ]

    def __init__(self, config_path: Optional[str] = None):
        """初始化文件名分析器

        Args:
            config_path: 可选的 YAML 配置文件路径
        """
        self.config_path = config_path
        self.custom_phi_keywords: Set[str] = set()
        self.custom_record_patterns: List[re.Pattern] = []
        self._compiled_date_patterns: List[re.Pattern] = []
        self._compiled_record_patterns: List[re.Pattern] = []

        self._init_patterns()
        if config_path:
            self.load_custom_config(config_path)

    def _init_patterns(self):
        """初始化预编译的正则模式"""
        # 编译日期模式
        for pattern in self.DATE_PATTERNS:
            try:
                self._compiled_date_patterns.append(re.compile(pattern))
            except re.error:
                pass

        # 编译病案号模式
        for pattern in self.RECORD_NO_PATTERNS:
            try:
                self._compiled_record_patterns.append(re.compile(pattern))
            except re.error:
                pass

    def load_custom_config(self, yaml_path: str):
        """从 YAML 配置文件加载自定义 PHI 模式

        Args:
            yaml_path: YAML 配置文件路径
        """
        path = Path(yaml_path)
        if not path.exists():
            return

        try:
            with open(path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)

            # 加载自定义 PHI 关键词
            if 'path_keywords' in config:
                keywords = config['path_keywords'].get('keywords', [])
                self.custom_phi_keywords.update(keywords)

            # 加载自定义病案号格式
            if 'medical_record_no' in config:
                pattern = config['medical_record_no'].get('pattern', '')
                if pattern:
                    try:
                        # 移除 leading \b
                        clean_pattern = pattern
                        if clean_pattern.startswith(r'\b'):
                            clean_pattern = clean_pattern[2:]
                        self._compiled_record_patterns.append(re.compile(clean_pattern))
                    except re.error:
                        pass

        except Exception as e:
            print(f"警告: 加载自定义配置失败 {yaml_path}: {e}")

    def tokenize_filename(self, filename: str) -> List[TokenInfo]:
        """对文件名进行分词

        基于字符级+常用分隔符进行分词，识别：
        - 中文姓名（2-4个连续汉字）
        - 日期字符串
        - 数字
        - 病案号
        - PHI 关键词
        - 分隔符
        - 其他

        Args:
            filename: 文件名（不含路径）

        Returns:
            List[TokenInfo]: 分词结果列表
        """
        tokens: List[TokenInfo] = []
        filename = filename.strip()

        # 移除文件扩展名
        if '.' in filename:
            # 处理多级扩展名如 .tar.gz
            parts = filename.rsplit('.', 1)
            filename = parts[0]

        i = 0
        while i < len(filename):
            char = filename[i]

            # 检查是否为分隔符
            if char in self.SEPARATORS:
                tokens.append(TokenInfo(
                    value=char,
                    token_type='separator',
                    start_pos=i,
                    end_pos=i + 1
                ))
                i += 1
                continue

            # 检查是否为空格
            if char.isspace():
                i += 1
                continue

            # 检查中文
            if '\u4e00' <= char <= '\u9fff':
                # 尝试识别连续的中文字符串
                start = i
                end = i + 1
                while end < len(filename) and '\u4e00' <= filename[end] <= '\u9fff':
                    end += 1

                chinese_str = filename[start:end]

                # 判断是否为 PHI 关键词
                if chinese_str in self.PHI_KEYWORDS or chinese_str in self.custom_phi_keywords:
                    token_type = 'keyword'
                elif chinese_str in self.REPORT_KEYWORDS:
                    token_type = 'report_keyword'
                elif self.CHINESE_NAME_MIN_LEN <= len(chinese_str) <= self.CHINESE_NAME_MAX_LEN:
                    # 可能是中文姓名（需要上下文验证）
                    token_type = 'chinese_name'
                else:
                    token_type = 'other_chinese'

                tokens.append(TokenInfo(
                    value=chinese_str,
                    token_type=token_type,
                    start_pos=start,
                    end_pos=end
                ))
                i = end
                continue

            # 检查数字或字母开头的标识符
            if char.isalnum():
                start = i
                end = i + 1
                while end < len(filename) and filename[end].isalnum():
                    end += 1

                identifier = filename[start:end]

                # 判断类型
                token_type = self._identify_identifier_type(identifier)
                tokens.append(TokenInfo(
                    value=identifier,
                    token_type=token_type,
                    start_pos=start,
                    end_pos=end
                ))
                i = end
                continue

            # 其他字符
            tokens.append(TokenInfo(
                value=char,
                token_type='other',
                start_pos=i,
                end_pos=i + 1
            ))
            i += 1

        return tokens

    def _identify_identifier_type(self, identifier: str) -> str:
        """识别标识符类型

        Args:
            identifier: 标识符字符串

        Returns:
            str: 标识符类型
        """
        # 检查是否为日期
        for pattern in self._compiled_date_patterns:
            if pattern.fullmatch(identifier):
                return 'date'

        # 检查是否为病案号
        for pattern in self._compiled_record_patterns:
            if pattern.fullmatch(identifier):
                return 'record_no'

        # 全是数字
        if identifier.isdigit():
            # 8位数字可能是日期
            if len(identifier) == 8:
                return 'date'
            return 'number'

        # 全是字母
        if identifier.isalpha():
            return 'other'

        # 字母数字混合
        return 'mixed'

    def analyze_context(self, tokens: List[TokenInfo]) -> ContextResult:
        """分析分词后的上下文，检测 PHI 风险

        Args:
            tokens: 分词结果列表

        Returns:
            ContextResult: 上下文分析结果
        """
        detected_patterns: List[str] = []
        risk_indicators: List[str] = []
        token_types: Dict[str, str] = {t.value: t.token_type for t in tokens}

        # 风险评分
        risk_score = 0.0

        # 检查1: 中文姓名 + 数字/日期 组合
        name_num_score = self._check_name_number_pattern(tokens)
        if name_num_score > 0:
            risk_score += name_num_score
            detected_patterns.append('姓名+数字/日期组合')
            risk_indicators.append('文件名含中文姓名后跟数字')

        # 检查2: 病案号 + 报告类型 组合
        record_report_score = self._check_record_report_pattern(tokens)
        if record_report_score > 0:
            risk_score += record_report_score
            detected_patterns.append('病案号+报告类型组合')
            risk_indicators.append('文件名含病案号和报告类型')

        # 检查3: PHI关键词 + 具体信息 组合
        keyword_score = self._check_keyword_context_pattern(tokens)
        if keyword_score > 0:
            risk_score += keyword_score
            detected_patterns.append('PHI关键词+具体信息')
            risk_indicators.append('文件名含敏感关键词')

        # 检查4: 日期 + 报告类型 组合
        date_report_score = self._check_date_report_pattern(tokens)
        if date_report_score > 0:
            risk_score += date_report_score
            detected_patterns.append('日期+报告类型组合')
            risk_indicators.append('文件名含日期和报告类型')

        # 检查5: 高风险文件名格式模板匹配
        template_score = self._check_filename_template(tokens)
        if template_score > 0:
            risk_score += template_score
            detected_patterns.append('高风险文件名格式')
            risk_indicators.append('文件名符合已知PHI泄露格式')

        # 计算最终置信度
        confidence = min(risk_score, 1.0)

        # 生成建议
        if confidence >= 0.7:
            suggestion = "高风险：建议立即核查该文件的合规性"
        elif confidence >= 0.4:
            suggestion = "中风险：建议检查文件内容是否含PHI"
        elif confidence >= 0.2:
            suggestion = "低风险：建议确认文件用途"
        else:
            suggestion = "无明显PHI风险"
            confidence = 0.0

        is_phi = confidence >= 0.4

        return ContextResult(
            is_phi=is_phi,
            confidence=confidence,
            detected_patterns=detected_patterns,
            token_types=token_types,
            risk_indicators=risk_indicators,
            suggestion=suggestion
        )

    def _check_name_number_pattern(self, tokens: List[TokenInfo]) -> float:
        """检查中文姓名+数字/日期模式

        例如: 张三_20240115.pdf, 李四_12345.xlsx

        Returns:
            float: 风险评分 (0.0 - 0.4)
        """
        for i, token in enumerate(tokens):
            if token.token_type == 'chinese_name':
                # 检查后面的token
                for j in range(i + 1, min(i + 3, len(tokens))):
                    next_token = tokens[j]
                    if next_token.token_type in ('number', 'date', 'mixed'):
                        # 确认这是姓名+信息的模式
                        return 0.35
                    elif next_token.token_type == 'separator':
                        continue
                    else:
                        break

                # 检查前面的token（可能是 日期_姓名 模式）
                for j in range(i - 1, max(i - 3, -1), -1):
                    prev_token = tokens[j]
                    if prev_token.token_type in ('number', 'date', 'mixed'):
                        return 0.35
                    elif prev_token.token_type == 'separator':
                        continue
                    else:
                        break
        return 0.0

    def _check_record_report_pattern(self, tokens: List[TokenInfo]) -> float:
        """检查病案号+报告类型模式

        例如: MR2024001_报告.pdf, BR12345678_检验结果.xlsx

        Returns:
            float: 风险评分 (0.0 - 0.4)
        """
        has_record = False
        has_report = False

        for token in tokens:
            if token.token_type == 'record_no':
                has_record = True
            if token.token_type in ('report_keyword', 'keyword'):
                # 进一步检查是否为报告类型
                # 直接匹配或包含报告关键词
                if token.value in self.REPORT_KEYWORDS:
                    has_report = True
                elif any(rk in token.value for rk in self.REPORT_KEYWORDS):
                    has_report = True

        if has_record and has_report:
            return 0.4
        return 0.0

    def _check_keyword_context_pattern(self, tokens: List[TokenInfo]) -> float:
        """检查PHI关键词+具体信息模式

        例如: 患者张三_20240115.pdf, 病案号_MR2024001

        Returns:
            float: 风险评分 (0.0 - 0.35)
        """
        has_keyword = False
        has_detail = False

        for token in tokens:
            if token.token_type == 'keyword':
                has_keyword = True
            if token.token_type in ('chinese_name', 'record_no', 'date'):
                has_detail = True

        if has_keyword and has_detail:
            return 0.35
        return 0.0

    def _check_date_report_pattern(self, tokens: List[TokenInfo]) -> float:
        """检查日期+报告类型模式

        例如: 20240115_检验报告.pdf, 2024-01-15_出院小结.xlsx

        Returns:
            float: 风险评分 (0.0 - 0.3)
        """
        has_date = False
        has_report = False

        for token in tokens:
            if token.token_type == 'date':
                has_date = True
            if token.token_type == 'report_keyword':
                has_report = True

        if has_date and has_report:
            return 0.3
        return 0.0

    def _check_filename_template(self, tokens: List[TokenInfo]) -> float:
        """检查是否符合高风险文件名格式模板

        Returns:
            float: 风险评分 (0.0 - 0.35)
        """
        token_values = [t.value for t in tokens]
        token_string = ''.join(token_values)

        # 高风险模板检查
        high_risk_templates = [
            r'患者?.+.+',  # 患者XXX_XXX
            r'.+患者',     # XXX_患者
            r'姓名?.+.+',  # 姓名XXX_XXX
            r'.+病案号',   # XXX_病案号
        ]

        for template in high_risk_templates:
            if re.search(template, token_string):
                # 进一步确认
                if any(t.token_type == 'chinese_name' for t in tokens):
                    return 0.35

        return 0.0

    def is_phi_filename(self, filename: str) -> Tuple[bool, float]:
        """判断文件名是否为 PHI 高风险

        这是便捷方法，封装了 tokenize_filename 和 analyze_context

        Args:
            filename: 文件名（不含路径）

        Returns:
            Tuple[bool, float]: (是否为PHI高风险, 置信度)
        """
        tokens = self.tokenize_filename(filename)
        result = self.analyze_context(tokens)
        return result.is_phi, result.confidence

    def analyze_file(self, filepath: str) -> ContextResult:
        """分析文件路径是否为 PHI 高风险

        Args:
            filepath: 文件完整路径

        Returns:
            ContextResult: 上下文分析结果
        """
        path = Path(filepath)
        filename = path.name
        tokens = self.tokenize_filename(filename)
        return self.analyze_context(tokens)


# 便捷函数
def analyze_phi_filename(filename: str, config_path: Optional[str] = None) -> ContextResult:
    """便捷函数：分析文件名是否为 PHI 高风险

    Args:
        filename: 文件名（不含路径）
        config_path: 可选的配置文件路径

    Returns:
        ContextResult: 上下文分析结果
    """
    analyzer = FilenameAnalyzer(config_path)
    tokens = analyzer.tokenize_filename(filename)
    return analyzer.analyze_context(tokens)
