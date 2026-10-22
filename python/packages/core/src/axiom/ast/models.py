# -*- coding: utf-8 -*-
"""
Axiom 核心 API 契约中间表示模型 (Intermediate Representation)
确立不可变、自解释、具备物理血统追溯的端点表示。
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


class EndpointNotFoundError(KeyError):
    """当引用的 endpoint_id 在注册表中不存在时抛出"""


@dataclass
class EndpointIR:
    """
    Axiom 标准 API 契约中间表示模型
    """
    method: str
    path: str
    endpoint_id: str = ""
    source_file: str = ""
    line: int = 0
    is_dynamic: bool = False
    extracted_params: List[str] = field(default_factory=list)
    param_locations: Dict[str, str] = field(default_factory=dict)
    header_params: List[str] = field(default_factory=list)
    cookie_params: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    confidence: float = 1.0
    call_signature: str = ""
    call_contexts: List[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.method = self.method.upper().strip()
        self.path = self.path.strip()
        if not self.endpoint_id:
            self.endpoint_id = f"{self.method}:{self.path}"

    def to_dict(self) -> Dict[str, Any]:
        """无损序列化字典，排除纯 Python 运行期内部上下文以兼容跨进程 IPC"""
        data = asdict(self)
        data.pop("call_contexts", None)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EndpointIR:
        valid_keys = set(cls.__dataclass_fields__.keys())
        filtered = {k: v for k, v in data.items() if k in valid_keys and k != "call_contexts"}
        return cls(**filtered)


class EndpointRegistry:
    """
    Axiom 权威端点契约注册表 (Canonical Endpoint Registry)
    保证全局生命周期内端点元数据唯一、零损耗且可确定性索引解析。
    """

    def __init__(self) -> None:
        self._endpoints: Dict[str, EndpointIR] = {}

    def register(self, endpoint: EndpointIR) -> str:
        epid = endpoint.endpoint_id
        if epid in self._endpoints:
            # 存在同名端点时合并参数与特征标签
            existing = self._endpoints[epid]
            combined_params = sorted(list(set(existing.extracted_params + endpoint.extracted_params)))
            combined_tags = sorted(list(set(existing.tags + endpoint.tags)))
            merged = copy.copy(existing)
            merged.extracted_params = combined_params
            merged.tags = combined_tags
            self._endpoints[epid] = merged
        else:
            self._endpoints[epid] = copy.copy(endpoint)
        return epid

    def register_all(self, endpoints: List[EndpointIR]) -> List[str]:
        return [self.register(e) for e in endpoints]

    def get(self, endpoint_id: str) -> EndpointIR:
        if endpoint_id not in self._endpoints:
            raise EndpointNotFoundError(f"Endpoint not registered: {endpoint_id}")
        return copy.copy(self._endpoints[endpoint_id])

    def contains(self, endpoint_id: str) -> bool:
        return endpoint_id in self._endpoints

    def to_list(self) -> List[EndpointIR]:
        return [copy.copy(e) for e in self._endpoints.values()]

    def __len__(self) -> int:
        return len(self._endpoints)
