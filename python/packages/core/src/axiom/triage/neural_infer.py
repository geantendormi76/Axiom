# -*- coding: utf-8 -*-
"""
Axiom 纯 ONNX 原生双正交推演引擎 (Neural Triage Inference Engine)
100% 契合 Invar 原装模型因果偏序与 Tree-sitter FastAstExtractor 语法切片算法。
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional
import numpy as np
import onnxruntime as ort
import tree_sitter_javascript as tsjavascript
from tokenizers import Tokenizer
from tree_sitter import Language, Parser

from axiom.ast.models import EndpointIR
from axiom.triage.models import NeuralPrediction

CAND_ANCHOR_TOKEN: str = "<|cand_anchor|>"
QUERY_ANCHOR_TOKEN: str = "<|query_anchor|>"

_JS_LANGUAGE = Language(tsjavascript.language())


class FastAstExtractor:
    """Invar 原装 Tree-sitter AST 语法切片提取器"""

    def __init__(self, window_chars: int = 250) -> None:
        self.window_chars = window_chars
        try:
            self.parser = Parser(_JS_LANGUAGE)
        except (TypeError, ValueError):
            self.parser = Parser()
            self.parser.language = _JS_LANGUAGE
        self._cache: Dict[str, Any] = {}

    def _get_tree(self, physical_file: Path, source_bytes: bytes) -> Any:
        file_key = str(physical_file.resolve())
        if file_key not in self._cache:
            self._cache[file_key] = self.parser.parse(source_bytes)
        return self._cache[file_key]

    def extract_slice(self, file_p: Optional[Path], path_str: str, call_sig: str = "") -> str:
        safe_path = path_str[:150]
        fallback = call_sig if (call_sig and len(call_sig) >= 6) else safe_path
        if not file_p or not file_p.is_file():
            return fallback

        try:
            content = file_p.read_text(encoding="utf-8", errors="ignore")
            source_bytes = content.encode("utf-8", errors="ignore")
            tree = self._get_tree(file_p, source_bytes)
            root = tree.root_node
            stack = [root]
            while stack:
                curr = stack.pop()
                if curr.type == "call_expression":
                    node_text = curr.text.decode("utf-8", errors="ignore")
                    if safe_path in node_text or (call_sig and call_sig in node_text):
                        enclosing = curr
                        parent = curr.parent
                        while parent and parent.type in (
                            "expression_statement",
                            "lexical_declaration",
                            "variable_declaration",
                        ):
                            enclosing = parent
                            parent = parent.parent
                        enc_text = enclosing.text.decode("utf-8", errors="ignore")
                        clean = " ".join(enc_text.split())
                        return clean[: self.window_chars]
                stack.extend(curr.children)

            idx = content.find(f'"{safe_path}"')
            if idx == -1:
                idx = content.find(f"'{safe_path}'")
            if idx == -1:
                idx = content.find(safe_path)
            if idx != -1:
                start = max(0, idx - 80)
                end = min(len(content), idx + len(safe_path) + 120)
                return " ".join(content[start:end].split())[: self.window_chars]
        except Exception:
            pass
        return fallback


def build_decision_prompt(
    host: str,
    method: str,
    path: str,
    params: str,
    code_slice: str,
    endpoint_id: str,
) -> str:
    """构建与 base-jev 训练因果偏序绝对同构的 Prompt 模板"""
    state_lines = [
        "[STATE_CONTEXT]",
        "Module: router",
        "AST_Node: CallExpression",
        f"Scope: {path}",
        f"host: {host}",
        f"method: {method}",
        f"params: {params}",
        f"code: {code_slice}",
    ]
    prompt = "\n".join(state_lines) + "\n\n"
    prompt += f"[SCORE_QUESTION: {endpoint_id}_impact]\n"
    prompt += f"{QUERY_ANCHOR_TOKEN} Query: 评估接口状态变更破坏力: {method} {path[:60]} (MaxLevels: 5)\n\n"
    prompt += f"[SCORE_QUESTION: {endpoint_id}_sensitivity]\n"
    prompt += f"{QUERY_ANCHOR_TOKEN} Query: 评估接口资产敏感度: {method} {path[:60]} (MaxLevels: 5)\n\n"
    return prompt


class NeuralTriageEngine:
    """
    纯 ONNX 神经分流推演引擎
    """

    def __init__(
        self,
        model_dir: Path | str,
        prefer_gpu: bool = True,
        window_chars: int = 250,
    ) -> None:
        self.model_dir = Path(model_dir).resolve()
        onnx_path = self.model_dir / "system_one_unified.onnx"
        tok_path = self.model_dir / "tokenizer.json"

        if not onnx_path.is_file():
            raise FileNotFoundError(f"ONNX model file not found: {onnx_path}")
        if not tok_path.is_file():
            raise FileNotFoundError(f"Tokenizer file not found: {tok_path}")

        # 1. 加载 Tokenizer
        self.tokenizer = Tokenizer.from_file(str(tok_path))
        self.query_anchor_id = self.tokenizer.token_to_id(QUERY_ANCHOR_TOKEN)
        if self.query_anchor_id is None:
            raise ValueError(f"Special anchor {QUERY_ANCHOR_TOKEN} not found in tokenizer vocabulary")

        # 2. 装配 ONNX 会话
        sess_options = ort.SessionOptions()
        sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        available_providers = ort.get_available_providers()
        providers = []
        if prefer_gpu and "CUDAExecutionProvider" in available_providers:
            providers.append("CUDAExecutionProvider")
        if prefer_gpu and "DmlExecutionProvider" in available_providers:
            providers.append("DmlExecutionProvider")
        providers.append("CPUExecutionProvider")

        try:
            self.session = ort.InferenceSession(str(onnx_path), sess_options, providers=providers)
        except Exception:
            self.session = ort.InferenceSession(str(onnx_path), sess_options, providers=["CPUExecutionProvider"])

        self.active_provider = self.session.get_providers()[0]
        self.ast_extractor = FastAstExtractor(window_chars=window_chars)

    def predict_endpoint(
        self,
        endpoint: EndpointIR,
        host: str = "api.target.local",
        source_root: Optional[Path] = None,
        code_slice: Optional[str] = None,
    ) -> NeuralPrediction:
        """针对单端点执行因果推演"""
        t_start = time.perf_counter()

        params_str = ",".join(endpoint.extracted_params[:8])
        safe_path = endpoint.path[:200]

        # 若未显式传入切片，通过原装 FastAstExtractor 自动提炼语法切片
        if code_slice is not None:
            effective_slice = code_slice
        else:
            target_file = None
            if endpoint.source_file and source_root:
                cand = source_root / endpoint.source_file
                if cand.is_file():
                    target_file = cand
                else:
                    found = list(source_root.rglob(Path(endpoint.source_file).name))
                    target_file = found[0] if found else None
            effective_slice = self.ast_extractor.extract_slice(target_file, safe_path, endpoint.call_signature)

        prompt = build_decision_prompt(
            host=host,
            method=endpoint.method,
            path=safe_path,
            params=params_str,
            code_slice=effective_slice,
            endpoint_id=endpoint.endpoint_id,
        )

        encoded = self.tokenizer.encode(prompt, add_special_tokens=True)
        input_ids = encoded.ids
        seq_len = len(input_ids)

        # 序列超长保护 (> 1800 tokens 时安全平滑降级)
        if seq_len > 1800:
            elapsed = (time.perf_counter() - t_start) * 1000.0
            return NeuralPrediction.create(
                endpoint_id=endpoint.endpoint_id,
                impact_score=3.0,
                sensitivity_score=3.0,
                impact_probs=[0.2] * 5,
                sensitivity_probs=[0.2] * 5,
                elapsed_ms=elapsed,
                provenance="oversize_fallback_uniform",
            )

        # 定位两个 query_anchor 索引位置
        query_positions = [i for i, t_id in enumerate(input_ids) if t_id == self.query_anchor_id]
        if len(query_positions) < 2:
            imp_pos = min(seq_len - 1, 30)
            sens_pos = min(seq_len - 1, 30)
        else:
            imp_pos = query_positions[0]
            sens_pos = query_positions[1]

        # 组装纯 NumPy 张量
        inputs = {
            "input_ids": np.array([input_ids], dtype=np.int64),
            "attention_mask": np.ones((1, seq_len), dtype=np.int64),
            "choice_q_pos": np.array([0], dtype=np.int64),
            "choice_cand_pos": np.array([[0]], dtype=np.int64),
            "choice_mask": np.array([[0.0]], dtype=np.float16),
            "bool_q_pos": np.array([0], dtype=np.int64),
            "impact_q_pos": np.array([imp_pos], dtype=np.int64),
            "sensitivity_q_pos": np.array([sens_pos], dtype=np.int64),
        }

        outputs = self.session.run(
            [
                "impact_dist",
                "impact_expected",
                "sensitivity_dist",
                "sensitivity_expected",
            ],
            inputs,
        )

        imp_dist = [round(float(p), 4) for p in outputs[0][0]]
        imp_exp = float(outputs[1][0][0])
        sens_dist = [round(float(p), 4) for p in outputs[2][0]]
        sens_exp = float(outputs[3][0][0])
        elapsed = (time.perf_counter() - t_start) * 1000.0

        return NeuralPrediction.create(
            endpoint_id=endpoint.endpoint_id,
            impact_score=imp_exp,
            sensitivity_score=sens_exp,
            impact_probs=imp_dist,
            sensitivity_probs=sens_dist,
            elapsed_ms=elapsed,
            provenance=f"axiom-onnx-{self.active_provider.lower()}",
        )

    def predict_batch(
        self,
        endpoints: List[EndpointIR],
        host: str = "api.target.local",
        source_root: Optional[Path] = None,
    ) -> List[NeuralPrediction]:
        """批量端点前向推演"""
        return [self.predict_endpoint(ep, host=host, source_root=source_root) for ep in endpoints]
