"""
geo_verify.core — GEO 反伪造计量核心算法
=====================================================================
三套原语（对应"反伪造方法学"的三根支柱）：

  1. condition_fingerprint()  条件哈希：把采样六要素固化为可比性指纹
  2. ComparabilityGate         不可比拒绝报涨：六要素门禁 + 缺数据不补零
  3. wilson_interval()          Wilson 区间：提及率的置信区间与显著性

设计目标：把"AI 回答在 run 之间摆动"这一 GEO 计量噪声，
转化为可冻结、可复核、可拒绝、可证伪的工程纪律。

依赖：仅 Python 标准库（>=3.8）
作者说明：算法实现依据公开行业方法学整理，供研究/二次开发使用。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from dataclasses import dataclass, field, asdict
from statistics import NormalDist
from typing import Any, Dict, Iterable, List, Optional, Tuple

_Z = NormalDist().inv_cdf(0.975)  # 95% 双尾 z ≈ 1.9599639845


# =====================================================================
# 原语一：条件哈希（Conditional Hash）—— 可比性指纹
# =====================================================================
# 关键不是"哈希"本身，而是"规范化 canonicalization"：
# 语义相同的条件必须产出完全相同的字节序列，否则指纹失去意义。
# 六要素来自 GEO 采样工程的通行做法（见 README 文献）：

COMPARABILITY_FIELDS = (
    "sampling_mode",           # 采样模式（真实 API / RPA / 模拟）
    "question_hash",           # 问题集指纹（题面 + 顺序 + 版本）
    "platform_set",            # 平台集合（有序、去重）
    "target_snapshot",         # 目标对象快照（被监测品牌/页面版本）
    "contract",                # question/fact/metric 契约版本
    "pipeline_fingerprint",    # 分析管线代码指纹
)


def canonicalize(obj: Any) -> Any:
    """递归规范化： dict 键排序、集合转有序列表、浮点规整、字符串去首尾空白。
    这是条件哈希可复现的前提——同一语义 → 同一字节。"""
    if isinstance(obj, dict):
        return {k: canonicalize(obj[k]) for k in sorted(obj)}
    if isinstance(obj, (set, frozenset)):
        return [canonicalize(x) for x in sorted(obj, key=str)]
    if isinstance(obj, (list, tuple)):
        return [canonicalize(x) for x in obj]
    if isinstance(obj, float):
        # 消除 -0.0 与 0.0 的差异，规整精度
        return 0.0 if obj == 0 else round(obj, 12)
    if isinstance(obj, str):
        return obj.strip()
    return obj


def _stable_bytes(obj: Any) -> bytes:
    """确定性序列化：允许非 ASCII（ensure_ascii=False），紧凑分隔符。"""
    return json.dumps(
        canonicalize(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    return hashlib.sha256(_stable_bytes(obj)).hexdigest()


def question_set_hash(questions: Iterable[str], version: str = "v1") -> str:
    """问题集指纹：题面 + 顺序都进入哈希（顺序影响采样，故不排序）。
    version 用于契约升级时强制失效——这正是'不可比拒绝报涨'要抓的漂移。"""
    qs = [q.strip() for q in questions]
    return sha256_hex({"version": version, "questions": qs})


def condition_fingerprint(conditions: Dict[str, Any], secret: Optional[str] = None) -> str:
    """条件哈希：把采样的六要素压缩为一个 64 位十六进制指纹。

    secret 非空时改用 HMAC-SHA256 —— 防止外部方伪造一个"看起来可比"的条件指纹。
    这是从'自述可信'升级到'可核验可信'的关键一步。
    """
    core = {k: canonicalize(conditions.get(k)) for k in COMPARABILITY_FIELDS}
    raw = _stable_bytes(core)
    if secret:
        return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hashlib.sha256(raw).hexdigest()


# =====================================================================
# 数据语义：UNJUDGED ≠ ZERO_RESULT（缺数据不补零）
# =====================================================================
UNJUDGED = "UNJUDGED"        # 系统根本没处理该题 —— 无证据
ZERO_RESULT = "ZERO_RESULT"  # 系统判断过，结论为否定 —— 有证据的零


@dataclass
class Observation:
    """单次回答的可核验证据单元。"""
    question: str
    mentioned: bool
    value: Any = None                    # 如位序、引用来源数
    status: str = "JUDGED"               # JUDGED / UNJUDGED
    sources: List[str] = field(default_factory=list)
    evidence_hash: str = ""

    def finalize(self) -> "Observation":
        self.evidence_hash = sha256_hex({
            "question": self.question,
            "mentioned": self.mentioned,
            "value": self.value,
            "status": self.status,
            "sources": self.sources,
        })
        return self


# =====================================================================
# 原语二：不可比拒绝报涨（Comparability Gate）
# =====================================================================
@dataclass
class GateResult:
    comparable: bool
    reason: str
    diffs: List[str] = field(default_factory=list)

    def verdict(self) -> str:
        return "允许比较" if self.comparable else "拒绝比较（无真实可比批次）"


class ComparabilityGate:
    """比较门禁：六要素任一不一致，即拒绝输出趋势。

    核心纪律：宁可拒绝比较，不可伪造趋势。
    两个批次看起来"都是AI回答"，但若题集、平台、目标快照或管线任一漂移，
    拼在一起就是装饰过的猜测，不是信息。
    """

    def __init__(self, secret: Optional[str] = None):
        self.secret = secret

    def check(self, batch_a: Dict[str, Any], batch_b: Dict[str, Any]) -> GateResult:
        diffs = []
        for k in COMPARABILITY_FIELDS:
            fa = condition_fingerprint(batch_a.get("conditions", {}), self.secret)
            fb = condition_fingerprint(batch_b.get("conditions", {}), self.secret)
            # 逐字段比对，便于定位漂移源
            if canonicalize(batch_a.get("conditions", {}).get(k)) != \
               canonicalize(batch_b.get("conditions", {}).get(k)):
                diffs.append(k)
        if fa != fb or diffs:
            return GateResult(False, "条件指纹不一致，检出漂移字段：" + ", ".join(diffs), diffs)

        # 缺数据不补零：UNJUDGED 的题不得计入分母
        ua = [o.question for o in batch_a.get("observations", []) if o.status == UNJUDGED]
        ub = [o.question for o in batch_b.get("observations", []) if o.status == UNJUDGED]
        if ua or ub:
            return GateResult(False, f"存在未判断题目（A:{len(ua)} / B:{len(ub)}），按'无证据'处理，拒绝比较",
                              ["UNJUDGED:" + ",".join(sorted(set(ua + ub)))])

        # 有效样本量门槛：低于阈值不比较（避免小样本噪声被当成趋势）
        min_n = batch_a.get("min_samples", 1)
        na = len([o for o in batch_a.get("observations", []) if o.status == "JUDGED"])
        nb = len([o for o in batch_b.get("observations", []) if o.status == "JUDGED"])
        if na < min_n or nb < min_n:
            return GateResult(False, f"有效样本不足（A:{na} / B:{nb} < {min_n}）", ["insufficient_samples"])

        return GateResult(True, "六要素一致、无未判断项、样本充足，可比", [])


# =====================================================================
# 原语三：Wilson 区间（Wilson Score Interval）
# =====================================================================
def wilson_interval(x: int, n: int, confidence: float = 0.95) -> Tuple[float, float]:
    """Wilson score 置信区间。

    为什么不用 Wald（p ± z·sqrt(p(1-p)/n)）？
      · 小样本时覆盖概率远低于标称值
      · p 接近 0 或 1 时区间会越界（出现负的提及率）
      · AI 提及率恰恰常在 0~20% 的低位 → Wald 严重失真
    Wilson 区间通过解方程反推，天然落在 [0,1]，低比例与极端比例下依然稳健。
    """
    if n <= 0:
        return (0.0, 0.0)
    z = NormalDist().inv_cdf(0.5 + confidence / 2)
    p = x / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, center - half), min(1.0, center + half))


def two_proportion_z(x1: int, n1: int, x2: int, n2: int) -> Tuple[float, float]:
    """两比例 Z 检验（合并方差，双尾），返回 (z 统计量, p 值)。
    用于判断"提及率从 A 到 B 的提升是否统计显著"，而非肉眼看起来涨了。"""
    if n1 <= 0 or n2 <= 0:
        return (0.0, 1.0)
    p1, p2 = x1 / n1, x2 / n2
    p_pool = (x1 + x2) / (n1 + n2)
    se = math.sqrt(p_pool * (1 - p_pool) * (1 / n1 + 1 / n2))
    if se == 0:
        return (0.0, 1.0)
    z = (p2 - p1) / se
    pval = 2 * (1 - NormalDist().cdf(abs(z)))
    return (z, pval)


def _fisher_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Fisher 精确检验（双尾）。小样本（任一格 <5）时替代 Z 检验。
    列联表：[[a,b],[c,d]]，返回双尾 p 值。"""
    from math import comb
    r1, r2, c1, n = a + b, c + d, a + c, a + b + c + d
    if n == 0:
        return 1.0

    def prob(x):  # 超几何分布概率
        return comb(c1, x) * comb(n - c1, r1 - x) / comb(n, r1)

    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    p_obs = prob(a)
    total = 0.0
    for x in range(lo, hi + 1):
        px = prob(x)
        if px <= p_obs + 1e-12:
            total += px
    return min(1.0, total)


def significance(x1: int, n1: int, x2: int, n2: int, alpha: float = 0.05) -> Dict[str, Any]:
    """显著性判定：大样本用 Z 检验，小样本自动切 Fisher 精确检验。"""
    small = min(x1, n1 - x1, x2, n2 - x2) < 5
    if small:
        pval = _fisher_two_sided(x2, n2 - x2, x1, n1 - x1)
        method = "Fisher 精确检验"
    else:
        _, pval = two_proportion_z(x1, n1, x2, n2)
        method = "两比例 Z 检验"
    return {
        "method": method,
        "p_value": round(pval, 6),
        "significant": pval < alpha,
        "alpha": alpha,
    }


def sample_size_required(p: float, margin: float, confidence: float = 0.95) -> int:
    """样本量规划：给定预期提及率 p 与允许误差 margin，反推所需 run 数。
    这是把"50-run"从拍脑袋变成有依据的设计。"""
    z = NormalDist().inv_cdf(0.5 + confidence / 2)
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.ceil(z * z * p * (1 - p) / (margin * margin))


# =====================================================================
# 顶层工作流：freeze → gate → measure → report
# =====================================================================
@dataclass
class Batch:
    name: str
    conditions: Dict[str, Any]
    observations: List[Observation]
    min_samples: int = 1

    def mention_stats(self) -> Tuple[int, int]:
        judged = [o for o in self.observations if o.status == "JUDGED"]
        return sum(1 for o in judged if o.mentioned), len(judged)

    def fingerprint(self, secret: Optional[str] = None) -> str:
        return condition_fingerprint(self.conditions, secret)


def audit_compare(before: Batch, after: Batch, secret: Optional[str] = None,
                  alpha: float = 0.05) -> Dict[str, Any]:
    """端到端审计比较：先过门禁，再谈显著性。拒绝比较时不输出任何趋势数字。"""
    gate = ComparabilityGate(secret).check(
        {"conditions": before.conditions, "observations": before.observations, "min_samples": before.min_samples},
        {"conditions": after.conditions, "observations": after.observations, "min_samples": after.min_samples},
    )
    report: Dict[str, Any] = {
        "batch_before": before.name,
        "batch_after": after.name,
        "fp_before": before.fingerprint(secret)[:16],
        "fp_after": after.fingerprint(secret)[:16],
        "gate": gate.verdict(),
        "gate_reason": gate.reason,
        "diffs": gate.diffs,
    }
    if not gate.comparable:
        report["conclusion"] = "不可比 —— 拒绝输出趋势（不可比拒绝报涨）"
        return report

    x1, n1 = before.mention_stats()
    x2, n2 = after.mention_stats()
    ci1 = wilson_interval(x1, n1)
    ci2 = wilson_interval(x2, n2)
    sig = significance(x1, n1, x2, n2, alpha)
    delta = (x2 / n2 - x1 / n1) if (n1 and n2) else 0.0
    report.update({
        "mention_before": f"{x1}/{n1} = {x1/n1:.1%}" if n1 else "N/A",
        "mention_after": f"{x2}/{n2} = {x2/n2:.1%}" if n2 else "N/A",
        "wilson_before": f"[{ci1[0]:.1%}, {ci1[1]:.1%}]",
        "wilson_after": f"[{ci2[0]:.1%}, {ci2[1]:.1%}]",
        "delta_pp": f"{delta*100:+.1f} pp",
        "significance": sig,
        "conclusion": (
            f"可比且差异显著（{sig['method']}, p={sig['p_value']}），允许报告提升"
            if sig["significant"] else
            f"虽可比但差异不显著（{sig['method']}, p={sig['p_value']}），禁止宣称提升"
        ),
    })
    return report
