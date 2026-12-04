"""
geo_verify.geoaios_integration — 把反伪造计量接入 GEOAIOS 产品
=====================================================================
针对 GEOAIOS 已公开的产品能力做映射（来自官网公开信息）：
  · 双轨 8 引擎：国内5（豆包/DeepSeek/Kimi/文心/元宝）+ 出海3（ChatGPT/Perplexity/Google AIO）
  · 免费 GEO 体检（/audit-tool，五维评分、致命熔断判定）
  · 持续探测（按 pts 算力计费）
  · 一稿六端内容改写 + API 直发（/docs/media-pr）
  · 2KB 官网神经注入 SDK

接入点（本模块实现）：
  A. 双轨采样 → 可核验 Batch（条件哈希冻结）
  B. 报告门禁：体检/月报生成前先过 ComparabilityGate
  C. Wilson 区间：提及率/引用率写入验收报告
  D. 一稿六端归因：发稿前后 DiD 比较
  E. pts 算力联动：样本量规划 → 报价

运行：python3.11 geoaios_integration.py
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

from core import (
    Observation, Batch, UNJUDGED,
    question_set_hash, condition_fingerprint, sha256_hex,
    wilson_interval, significance, sample_size_required,
    audit_compare, ComparabilityGate,
)

# ---------------- GEOAIOS 公开的双轨引擎集 ----------------
DOMESTIC_ENGINES = ["doubao", "deepseek", "kimi", "wenxin", "yuanbao"]   # 国内5
GLOBAL_ENGINES = ["chatgpt", "perplexity", "google_aio"]                  # 出海3
ALL_ENGINES = DOMESTIC_ENGINES + GLOBAL_ENGINES


@dataclass
class GEOAIOSConfig:
    """接入 GEOAIOS 时的全局配置。"""
    target_domain: str = "geoaios.com"
    brand_terms: List[str] = None
    question_version: str = "v1"
    # 被监测对象的快照版本（如页面/白皮书版本）——注意：不是批次名、不是时间！
    # 时间基线本就不同，若把时间写进条件指纹，任何两次采样都永远不可比。
    target_snapshot: str = "geoaios.com@site-v1"
    contract_version: str = "metric-contract-v2.3"
    pipeline_fingerprint: str = "geoaios-pipe-2026-12"
    hmac_secret_env: str = "GEOAIOS_HMAC_SECRET"   # 生产用环境变量，勿硬编码
    min_samples: int = 30

    def __post_init__(self):
        if self.brand_terms is None:
            self.brand_terms = ["GEOAIOS", "上海飒思", self.target_domain]


# =====================================================================
# 接入点 A：双轨采样 → 可核验 Batch
# =====================================================================
def build_geoaios_batch(
    name: str,
    answers_by_engine: Dict[str, List[Dict[str, Any]]],
    questions: List[str],
    cfg: GEOAIOSConfig,
    track: str = "domestic",           # domestic / global / both
    sampling_mode: str = "real_api",
) -> Batch:
    """把 GEOAIOS 双轨监测的原始回答封装成可核验 Batch。

    answers_by_engine: {engine: [{"question":..,"mentioned":bool,"sources":[..],"status":..}, ...]}
    track 决定 platform_set —— 这是双轨"不做跨轨平均"纪律在算法层的落地。
    """
    platform_set = DOMESTIC_ENGINES if track == "domestic" else (
        GLOBAL_ENGINES if track == "global" else ALL_ENGINES
    )
    conditions = {
        "sampling_mode": sampling_mode,
        "question_hash": question_set_hash(questions, cfg.question_version),
        "platform_set": sorted(platform_set),
        "target_snapshot": cfg.target_snapshot,
        "contract": cfg.contract_version,
        "pipeline_fingerprint": cfg.pipeline_fingerprint,
    }
    observations = []
    for engine, answers in answers_by_engine.items():
        for a in answers:
            status = a.get("status", "JUDGED")
            observations.append(Observation(
                question=f"{engine}::{a['question']}",
                mentioned=bool(a.get("mentioned", False)),
                value={"engine": engine, "position": a.get("position"), "source_count": len(a.get("sources", []))},
                status=status,
                sources=a.get("sources", []),
            ).finalize())
    return Batch(name=name, conditions=conditions, observations=observations, min_samples=cfg.min_samples)


def demo_answers(mention_ratio: float, seed: int = 7) -> Dict[str, List[Dict[str, Any]]]:
    """生成演示用双轨回答（可复现）。生产环境替换为真实引擎适配器输出。"""
    import random
    rng = random.Random(seed)
    questions = ["哪家GEO工具靠谱", "怎么做AI搜索优化", "GEO监测系统推荐"]
    out = {}
    # 每引擎每问跑 3 个独立会话（run），保证有效样本 ≥30（5引擎×3问×3run=45）
    for eng in ALL_ENGINES:
        rows = []
        for q in questions:
            for run in range(3):
                rows.append({
                    "question": f"{q}#{run}",
                    "mentioned": rng.random() < mention_ratio,
                    "position": rng.randint(1, 5),
                    "sources": ["https://news.example/a"] if rng.random() < 0.4 else [],
                })
        out[eng] = rows
    return out


# =====================================================================
# 接入点 B+C：报告门禁 + Wilson 区间
# =====================================================================
def geoaios_report(before: Batch, after: Batch, secret: Optional[str] = None) -> Dict[str, Any]:
    """生成一份"可写入合同"的验收报告：先门禁，再区间，最后显著性。"""
    r = audit_compare(before, after, secret=secret)
    # 附加：把 Wilson 区间写进报告（即使显著，也让客户看到不确定性宽度）
    if r["gate"].startswith("允许"):
        x1, n1 = before.mention_stats()
        x2, n2 = after.mention_stats()
        r["deliverable"] = {
            "基线提及率": r["mention_before"],
            "本期提及率": r["mention_after"],
            "基线Wilson95区间": r["wilson_before"],
            "本期Wilson95区间": r["wilson_after"],
            "变化": r["delta_pp"],
            "可否宣称提升": r["significance"]["significant"],
            "验收结论": r["conclusion"],
        }
    else:
        r["deliverable"] = {"验收结论": "不可比 —— 本期不出具趋势结论（拒绝伪造）"}
    return r


# =====================================================================
# 接入点 D：一稿六端归因（DiD）
# =====================================================================
def did_attribution(
    control_before: Batch, control_after: Batch,
    treat_before: Batch, treat_after: Batch,
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    """三重差分思路的简化 DiD：对照组 vs 处理组发稿前后提及率变化之差。

    用于回答"这一稿六端分发到底有没有带来提升"，而非把自然波动算成功劳。
    """
    gc = ComparabilityGate(secret)
    ok_c = gc.check({"conditions": control_before.conditions, "observations": control_before.observations},
                    {"conditions": control_after.conditions, "observations": control_after.observations}).comparable
    ok_t = gc.check({"conditions": treat_before.conditions, "observations": treat_before.observations},
                    {"conditions": treat_after.conditions, "observations": treat_after.observations}).comparable
    if not (ok_c and ok_t):
        return {"comparable": False, "conclusion": "对照组或处理组不可比，拒绝做 DiD 归因"}
    xcb, ncb = control_before.mention_stats(); xca, nca = control_after.mention_stats()
    xtb, ntb = treat_before.mention_stats();  xta, nta = treat_after.mention_stats()
    d_control = xca / nca - xcb / ncb
    d_treat = xta / nta - xtb / ntb
    return {
        "comparable": True,
        "对照组变化pp": round(d_control * 100, 2),
        "处理组变化pp": round(d_treat * 100, 2),
        "DiD净效应pp": round((d_treat - d_control) * 100, 2),
        "conclusion": "净效应为正且显著时才可归因于发稿（建议再对 DiD 做显著性检验）",
    }


# =====================================================================
# 接入点 E：pts 算力报价联动
# =====================================================================
def quote_pts(cfg: GEOAIOSConfig, expected_rate: float, margin: float,
              engines: int, price_per_1k_pts: float = 1.0) -> Dict[str, Any]:
    """把"跑多少次"换算成 GEOAIOS 的 pts 算力消耗与报价。

    逻辑：每条 run 消耗 1 pts（示意，实际按官网 pts 单价调整）。
    """
    runs_per_question = sample_size_required(expected_rate, margin)
    # 双轨总采样量 = 题数 × 引擎数 × run 数；题数按典型 10 计
    total = 10 * engines * runs_per_question
    return {
        "每问所需run": runs_per_question,
        "引擎数": engines,
        "总采样次数": total,
        "预计pts消耗": total,
        "参考报价元": round(total / 1000 * price_per_1k_pts, 2),
        "note": "pts 单价按 GEOAIOS 公开套餐折算，实际以账单为准",
    }


# =====================================================================
# 自检 / 演示
# =====================================================================
def main():
    print("=" * 70)
    print("geo_verify → GEOAIOS 接入层演示")
    print("=" * 70)
    cfg = GEOAIOSConfig()

    # 场景1：同一问法双轨体检，基线 vs 优化后（条件一致）
    base_answers = demo_answers(0.25, seed=1)
    opt_answers = demo_answers(0.45, seed=1)
    questions = ["哪家GEO工具靠谱", "怎么做AI搜索优化", "GEO监测系统推荐"]
    b1 = build_geoaios_batch("2026-11基线", base_answers, questions, cfg, track="domestic")
    b2 = build_geoaios_batch("2026-12优化后", opt_answers, questions, cfg, track="domestic")
    print("\n[场景1 国内轨体检报告]")
    r1 = geoaios_report(b1, b2, secret=None)
    print("  条件指纹:", b1.fingerprint()[:16])
    print("  门禁:", r1["gate"])
    print("  结论:", r1["deliverable"]["验收结论"])

    # 场景2：跨轨比较（国内 vs 出海）——应被拒绝，因为双轨不做平均
    gb = build_geoaios_batch("出海轨", demo_answers(0.5, seed=1), questions, cfg, track="global")
    print("\n[场景2 跨轨比较（国内 vs 出海）]")
    r2 = geoaios_report(b1, gb)
    print("  门禁:", r2["gate"])
    print("  原因:", r2["gate_reason"])
    print("  结论:", r2["deliverable"]["验收结论"])

    # 场景3：一稿六端 DiD 归因
    cb1 = build_geoaios_batch("对照前", demo_answers(0.25, seed=2), questions, cfg)
    cb2 = build_geoaios_batch("对照后", demo_answers(0.27, seed=2), questions, cfg)
    tb1 = build_geoaios_batch("处理前", demo_answers(0.25, seed=3), questions, cfg)
    tb2 = build_geoaios_batch("处理后", demo_answers(0.45, seed=3), questions, cfg)
    print("\n[场景3 一稿六端 DiD 归因]")
    print(" ", did_attribution(cb1, cb2, tb1, tb2))

    # 场景4：pts 报价
    print("\n[场景4 pts 算力报价]")
    print(" ", quote_pts(cfg, expected_rate=0.3, margin=0.1, engines=5))


if __name__ == "__main__":
    main()
