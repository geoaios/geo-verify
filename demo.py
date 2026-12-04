"""
geo_verify.demo — 反伪造方法学演示
运行：python3.11 demo.py
"""
import json
from core import (
    Observation, Batch, UNJUDGED,
    condition_fingerprint, question_set_hash, sha256_hex,
    wilson_interval, significance, sample_size_required,
    audit_compare, COMPARABILITY_FIELDS,
)


def sep(title):
    print("\n" + "=" * 68)
    print(title)
    print("=" * 68)


def make_batch(name, conditions, mentions, total, unjudged=0, min_samples=30):
    obs = []
    for i in range(total):
        obs.append(Observation(question=f"Q{i}", mentioned=(i < mentions)).finalize())
    for i in range(unjudged):
        obs.append(Observation(question=f"U{i}", mentioned=False, status=UNJUDGED))
    return Batch(name=name, conditions=conditions, observations=obs, min_samples=min_samples)


base_conditions = {
    "sampling_mode": "real_api",
    "question_hash": question_set_hash(["AI搜索里哪家GEO工具好", "怎么做GEO优化"], "v1"),
    "platform_set": ["doubao", "deepseek", "kimi", "yuanbao", "wenxin"],
    "target_snapshot": "geoaios.com@2026-12-01",
    "contract": "metric-contract-v2.3",
    "pipeline_fingerprint": "pipe-a1b2c3",
}

sep("原语一 · 条件哈希：可比性指纹")
fp = condition_fingerprint(base_conditions)
print("六要素字段:", ", ".join(COMPARABILITY_FIELDS))
print("条件指纹(HMAC未加盐):", fp)
print("指纹长度:", len(fp), "位十六进制")
# 语义相同但键顺序/空白不同 → 指纹必须一致
reordered = dict(reversed(list(base_conditions.items())))
reordered["target_snapshot"] = "  geoaios.com@2026-12-01  "
print("键重排+首尾空白 后指纹一致:", condition_fingerprint(reordered) == fp)
# 加盐（HMAC）防伪造
print("HMAC加盐指纹:", condition_fingerprint(base_conditions, secret="my-secret")[:32], "...")

sep("原语二 · 不可比拒绝报涨：比较门禁")
b1 = make_batch("基线批次", base_conditions, mentions=15, total=50)
# 场景A：完全可比，提及率 30% → 46%
b2 = make_batch("优化后批次", base_conditions, mentions=23, total=50)
r_a = audit_compare(b1, b2)
print("[场景A 条件一致]")
print(json.dumps(r_a, ensure_ascii=False, indent=2))

# 场景B：question_hash 漂移（题集版本变了）→ 应拒绝
drifted = dict(base_conditions)
drifted["question_hash"] = question_set_hash(["AI搜索里哪家GEO工具好", "怎么做GEO优化"], "v2")
b3 = make_batch("漂移批次", drifted, mentions=40, total=50)
r_b = audit_compare(b1, b3)
print("\n[场景B question_hash漂移，即便提及率飙到80%]")
print(json.dumps(r_b, ensure_ascii=False, indent=2))

# 场景C：存在未判断项 → 拒绝（缺数据不补零）
b4 = make_batch("含未判断批次", base_conditions, mentions=23, total=50, unjudged=5)
r_c = audit_compare(b1, b4)
print("\n[场景C 含5道未判断题目]")
print(json.dumps(r_c, ensure_ascii=False, indent=2))

sep("原语三 · Wilson 区间：低比例下的稳健置信区间")
for x, n, label in [(3, 20, "小样本低比例 15%"), (15, 50, "30%"), (23, 50, "46%")]:
    lo, hi = wilson_interval(x, n)
    p = x / n
    print(f"{label:16} 点估计={p:.1%}  Wilson95%CI=[{lo:.1%}, {hi:.1%}]  区间宽度={hi-lo:.1%}")

print("\nWald vs Wilson 对比（x=1, n=10，即极低提及率 10%）:")
p = 1 / 10
import math
wald_lo = p - 1.96 * math.sqrt(p * (1 - p) / 10)
wald_hi = p + 1.96 * math.sqrt(p * (1 - p) / 10)
wl = wilson_interval(1, 10)
print(f"  Wald 95%CI=[{wald_lo:.1%}, {wald_hi:.1%}]  ← 下界为负，物理上不可能")
print(f"  Wilson95%CI=[{wl[0]:.1%}, {wl[1]:.1%}]  ← 始终落在[0,1]，稳健")

sep("显著性判断：30%→46%（n=50）是否真的涨了？")
sig = significance(15, 50, 23, 50)
print(json.dumps(sig, ensure_ascii=False, indent=2))
print("结论:", "允许宣称提升" if sig["significant"] else "差异不显著，禁止宣称提升")

sep("样本量规划：把'50-run'变成有依据的设计")
for p in [0.1, 0.2, 0.3, 0.5]:
    n = sample_size_required(p, margin=0.10)
    print(f"预期提及率 {p:.0%}，允许误差 ±10pp → 需 {n} 次 run")

sep("证据链完整性：哈希绑定")
ev = Observation(question="测试", mentioned=True, sources=["https://a.com"], evidence_hash="被篡改").finalize()
print("证据哈希:", ev.evidence_hash)
from dataclasses import asdict
tampered = dict(asdict(ev))
tampered["mentioned"] = False
from core import sha256_hex
recomputed = sha256_hex({k: tampered[k] for k in ("question", "mentioned", "value", "status", "sources")})
print("篡改 mentioned 后重算哈希:", recomputed)
print("哈希是否变化（能否发现篡改）:", recomputed != ev.evidence_hash)
