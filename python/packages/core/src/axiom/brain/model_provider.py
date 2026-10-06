# -*- coding: utf-8 -*-
class OpenAICompatibleProvider:
    """轻量级 LLM Provider 存根 (满足类型签名)"""
    model: str = "stub-model"
    def generate_structured_json(self, prompt: list) -> dict:
        return {}
