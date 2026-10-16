# Axiom 收敛日志 (Consolidation Log)

> 遵循 Phase Consolidation & Project Cleanup Protocol v3.0。
> 规则：§26 基线（git diff --check 干净状态）→ §32 目标定位 → §33 执行 → §34 结果。
> 不得借整理机会增加新业务能力；最小变更 P0→P1→P2；合并/迁移有效逻辑后再删除。

## §31 收敛基线
- 状态：工作树干净（`git status` 无未提交改动）。
- 基线测试：`pytest -q --ignore-glob='*aimy*'` → 1355 passed（aimy 测试需 `/tmp/aimy-ext`，预存无关失败）。
- 生产入口：`python/scripts/run_targeted_audit.py`（`run_pipeline`）可用。
- 收敛进度（累计）：基线 1355 → C-01 后 1325 → C-02 后 1309 → C-03 后 **1195 passed，0 failed**（减少的测试全部来自被删模块自身，无回归）。

## §32 收敛目标定位（`canary_*` 模块审计）
- `python/packages/core/src/axiom/brain/` 下共 **59** 个 `canary_*` 模块——平行主干污染。
- Import 图审计结果：
  - **9 个 Canonical-DIRECT**（生产入口 `run_targeted_audit.py` 直接 import）：
    `canary_controller`、`canary_evidence_verification_integration`、`canary_fresh_confirmation_integration`、
    `canary_runtime_boundary`、`canary_runtime_evidence_integration`、`canary_submission_package_integration`、
    `canary_submission_preparation_integration`、`canary_submission_review_handoff_integration`、
    `canary_verification_receipt_integration`。
- **0 个纯死代码模块**（均有 importer）。
- **1 个 TEST-ONLY 孤儿模块**：`canary_gate_adapters`（仅 `tests/test_canary_gate_adapter_wiring_contract.py` import）。
- **49 个 PROD-TRANSITIVE 模块**（经 `canary_runtime_boundary` 接线 hub 传递依赖）。
- 待深度语义分析的平行重复簇（P2，未收敛）：`PromotionPipeline`（3 adapter）、`RealPromotion`（2）、`execution`/`runtime_execution` 簇。

## §33 §34 收敛执行与结果

### [C-01] 删除被取代的孤儿模块 `canary_gate_adapters`（P1 / 低风险）
- **证据**：
  - 5 个 GateAdapter 类在生产代码中引用数 = 0（全仓 grep）。
  - 生产编排器 `CanaryController` 自带 `evaluate(adapter_bundle: dict[str, GateAdapter])` DI 门控协议（duck typing 消费 adapter，不 import 本模块）。
  - 模块 docstring 自证"canary_controller 不反向 import 本模块，adapter_bundle 经 duck typing 消费"。
  - 该层为薄适配层（委托 `scope`/`gates.verification`，不复制 gate 规则），对齐已废弃的 AT28 冻结方案。
- **决策**：**删除** `canary_gate_adapters.py` + 其唯一测试 `tests/test_canary_gate_adapter_wiring_contract.py`。
  - 有效逻辑（GateAdapter 协议）保留在 `canary_contracts`；回退能力（scope/gates.verification）保留。
- **验证**：
  - 删除后全仓无残留引用（grep 确认）。
  - `pytest -q --ignore-glob='*aimy*'` → **1325 passed，0 failed**（基线 1355，减少的 30 个测试全部来自被删模块自身）。
  - 生产入口冒烟：`run_pipeline`、`CanaryController`、`CanaryRuntimeBoundary`、`IndependentVerifier`、`PromotionGate` 均可导入 ✓。
  - `git diff --check` 干净。

### [C-02] 删除平行重复的薄封装 `canary_promotion_pipeline_integration`（P2 / 中风险）
- **证据**：
  - `CanaryPromotionPipelineAdapter.evaluate(request)` docstring 自证"复用 PromotionPipelineAdapter"——提取 request 中的 receipt 后委托 `self._promotion_pipeline_adapter`（= `canary_promotion_pipeline_adapter` 的 canonical 实现）。
  - 其 facade 方法 `RuntimeBoundary.prepare_canary_promotion_pipeline` 仅由 `CanaryController.prepare_canary_promotion_pipeline` 委托调用；生产路径 `run_pipeline` 对 finding 晋级直接用 `PromotionGate.promote()`，**未触达任何 promotion  facade 方法**。
  - `canary_controller.py` 中 `canary_promotion_pipeline_integration` 仅出现在 docstring（非实际 import，控制器经 duck typing 委托 boundary）。
- **决策**：**删除** `canary_promotion_pipeline_integration.py` + 其契约测试；从 `canary_runtime_boundary` 移除 import / 字段 / 构造参数 / 字段赋值 / `prepare_canary_promotion_pipeline` + `_canary_promotion_pipeline_block`；从 `canary_controller` 移除委托方法 `prepare_canary_promotion_pipeline`。
  - 保留 canonical `canary_promotion_pipeline_adapter` + `prepare_promotion_pipeline`（core adapter，`prepare_promotion_pipeline(receipt)`）。
- **验证**：
  - 全仓无残留引用（grep，排除 execution 簇同名前缀）。
  - `pytest -q --ignore-glob='*aimy*'` → **1309 passed，0 failed**（较 C-01 基线 1325 减少的 16 个测试全部来自被删薄封装自身契约测试）。
  - 生产入口冒烟：`prepare_promotion_pipeline`（canonical）保留、`prepare_canary_promotion_pipeline`（薄封装）已从 boundary + controller 清除 ✓。
  - `git diff --check` 干净。

### [C-03] 删除 promotion 簇 7 个平行重复薄封装（P2 / 中风险）
- **证据（3 簇，7 个 `canary_*_integration` 封装）**：
  - 全部为薄封装——`__init__` 接收一个 core X boundary/adapter/executor 后委托之（`canary_finding_promotion`、`canary_finding_promotion_handoff`、`canary_promotion_readiness`、`canary_promotion_pipeline_execution`、`canary_promotion_execution_receipt`、`canary_real_promotion_execution`、`canary_real_promotion_execution_receipt`）。
  - 生产路径 `run_pipeline` + `build_submission_handoff_results` 只调 evidence/verification/submission 的 `prepare_canary_*`（5 个）+ `PromotionGate.promote()`；**7 个 promotion `prepare_canary_*` facade 方法全部未触达（dead）**。
  - 逐方法调用方审计：每个 `prepare_canary_<name>` 仅被（a）controller 委托方法（将删）与（b）该封装自身契约测试（将删）调用，无第三方引用。
  - **RealPromotion 簇的 adapter vs executor 为真差异（非重复）**：`RealPromotionExecutionAdapter.evaluate()→Result` 只判就绪；`RealPromotionExecutionExecutor.execute()→Receipt` 真调 `gate.promote()`。二者均保留。
- **决策**：**删除** 7 个封装模块 + 7 个契约测试；从 `canary_runtime_boundary` 移除 7 import / 7 字段声明 / 7 构造参数 / 7 字段赋值 / 7 `prepare_canary_*` 方法 + 7 `_canary_*_block` 助手；从 `canary_controller` 移除 7 `prepare_canary_*` 委托方法。
  - 保留 plain core 模块（仍被 plain `prepare_*` 方法引用）；保留 human/authorized canary_ 簇（未在本次范围）。
- **验证**：
  - 全仓无 `_integration` 封装残留引用（grep）。
  - `pytest -q --ignore-glob='*aimy*'` → **1195 passed，0 failed**（较 C-02 基线 1309 减少的 **114** 个测试全部来自被删 7 个封装自身契约测试：16+16+16+16+16+18+16 = 114，精确吻合）。
  - 生产入口冒烟：5 个生产 `prepare_canary_*` + 全部 plain 方法 + core 模块均可导入；7 个 promotion `prepare_canary_*`（facade）与 7 个 controller 委托方法全部 Gone；`build_submission_handoff_results`/`run_pipeline` 仍在 ✓。
  - `git diff --check` 干净。

## 待办（P2，需深度语义分析后收敛）
- 平行重复簇（经 `canary_runtime_boundary` 接线）：
  - `execution` / `runtime_execution` 簇多模块：`canary_execution_integration` / `canary_runtime_execution_integration`、`canary_execution` / `canary_runtime_execution`、`canary_execution_plan` / `canary_runtime_execution_receipt` 等（plain vs canary_ 成对，需逐簇审计调用链）。
  - `evidence_commit` / `finding_projection` / `execution_plan` 簇的 canary_ 封装（疑似薄封装，需确认生产是否触达）。
- 判定标准：同一能力是否被 `canary_runtime_boundary` 用于不同子步骤（真差异）还是纯重复（合并/删除）。
- 注意：RealPromotion 簇的 `canary_real_promotion_execution`（adapter）与 `canary_real_promotion_executor`（executor）为真差异，**不**收敛。
