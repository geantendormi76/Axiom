# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "fastapi>=0.115.0",
#   "uvicorn>=0.30.0",
#   "httpx[socks]>=0.27.0",
#   "pydantic>=2.8.0",
# ]
# ///
import asyncio
import json
import os
from pathlib import Path
import random
import sys
import time
from typing import Any, AsyncGenerator, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
import httpx
from pydantic import BaseModel, Field

# 规整系统代理
for var in ["all_proxy", "ALL_PROXY", "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"]:
    val = os.environ.get(var)
    if val and val.startswith("socks://"):
        os.environ[var] = val.replace("socks://", "socks5://", 1)

CONFIG_PATH = Path("configs/keys/gemini_pool.json").resolve()
if not CONFIG_PATH.is_file():
    raise RuntimeError(f"Config not found: {CONFIG_PATH}")

with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    cfg = json.load(f)

KEYS: List[str] = [k["key"] for k in cfg.get("keys", [])]
if not KEYS:
    raise RuntimeError("No keys configured in gemini_pool.json")

class KeyRotator:
    def __init__(self, keys: List[str]):
        self.keys = keys
        self.index = 0
        self.cooldowns: Dict[str, float] = {k: 0.0 for k in keys}
        self.lock = asyncio.Lock()

    async def get_next_key(self) -> str:
        async with self.lock:
            now = time.time()
            available = [k for k in self.keys if self.cooldowns[k] <= now]
            if not available:
                # 若全部被限频，选择冷却剩余时间最短的
                best_k = min(self.keys, key=lambda k: self.cooldowns[k])
                wait_sec = max(0.5, self.cooldowns[best_k] - now)
                await asyncio.sleep(min(wait_sec, 5.0))
                return best_k
            
            self.index = (self.index + 1) % len(available)
            return available[self.index]

    def mark_cooldown(self, key: str, duration: float = 35.0):
        self.cooldowns[key] = time.time() + duration

rotator = KeyRotator(KEYS)
app = FastAPI(title="Gemini-to-OpenAI Gateway for Pi Agent")

def translate_messages_to_gemini(messages: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    system_instruction = None
    gemini_contents = []
    
    for msg in messages:
        role = msg.get("role")
        content = msg.get("content") or ""
        
        if role == "system":
            system_instruction = {"parts": [{"text": content}]}
        elif role == "user":
            gemini_contents.append({"role": "user", "parts": [{"text": content}]})
        elif role == "assistant":
            parts = []
            if content:
                parts.append({"text": content})
            tool_calls = msg.get("tool_calls")
            if tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {})
                    fn_name = fn.get("name")
                    try:
                        args = json.loads(fn.get("arguments", "{}"))
                    except Exception:
                        args = {}
                    parts.append({"functionCall": {"name": fn_name, "args": args}})
            if parts:
                gemini_contents.append({"role": "model", "parts": parts})
        elif role == "tool":
            tool_id = msg.get("tool_call_id") or "call_unknown"
            tool_name = msg.get("name") or "unknown_func"
            try:
                res_obj = json.loads(content)
            except Exception:
                res_obj = {"response": content}
            gemini_contents.append({
                "role": "user",
                "parts": [{
                    "functionResponse": {
                        "name": tool_name,
                        "response": res_obj if isinstance(res_obj, dict) else {"output": res_obj}
                    }
                }]
            })
            
    return system_instruction, gemini_contents

def translate_tools_to_gemini(tools: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
    if not tools:
        return None
    declarations = []
    for t in tools:
        if t.get("type") == "function":
            fn = t.get("function", {})
            declarations.append({
                "name": fn.get("name"),
                "description": fn.get("description", ""),
                "parameters": fn.get("parameters", {"type": "object", "properties": {}})
            })
    return [{"functionDeclarations": declarations}] if declarations else None

@app.get("/v1/models")
async def list_models():
    return {
        "object": "list",
        "data": [
            {"id": "gemini-3.8-flash", "object": "model", "owned_by": "google"},
            {"id": "gemini-3.5-flash", "object": "model", "owned_by": "google"}
        ]
    }

@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.json()
    model_req = body.get("model", "gemini-3.8-flash")
    # 自动标准化模型名称
    target_model = "gemini-3.8-flash" if "3.8" in model_req else "gemini-3.5-flash"
    fallback_model = "gemini-3.5-flash"

    messages = body.get("messages", [])
    stream = body.get("stream", False)
    tools = body.get("tools")
    temp = body.get("temperature", 0.7)

    sys_inst, contents = translate_messages_to_gemini(messages)
    gemini_tools = translate_tools_to_gemini(tools)

    gemini_payload: Dict[str, Any] = {
        "contents": contents,
        "generationConfig": {
            "temperature": temp,
            "maxOutputTokens": body.get("max_tokens", 8192),
        }
    }
    if sys_inst:
        gemini_payload["systemInstruction"] = sys_inst
    if gemini_tools:
        gemini_payload["tools"] = gemini_tools

    async def generate_upstream():
        models_to_try = [target_model, fallback_model] if target_model != fallback_model else [target_model]
        for m in models_to_try:
            for _ in range(len(KEYS) + 1):
                key = await rotator.get_next_key()
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{m}:{'streamGenerateContent?alt=sse' if stream else 'generateContent'}"
                headers = {"Content-Type": "application/json", "x-goog-api-key": key, "Api-Revision": "2026-05-20"}
                
                try:
                    client = httpx.AsyncClient(timeout=60.0, trust_env=True)
                    if not stream:
                        resp = await client.post(url, json=gemini_payload, headers=headers)
                        if resp.status_code == 200:
                            data = resp.json()
                            await client.aclose()
                            return data, m
                        elif resp.status_code in [429, 503]:
                            rotator.mark_cooldown(key, duration=30.0)
                            await client.aclose()
                            continue
                        else:
                            await client.aclose()
                            break
                    else:
                        req = client.build_request("POST", url, json=gemini_payload, headers=headers)
                        resp = await client.send(req, stream=True)
                        if resp.status_code == 200:
                            return resp, client, m
                        elif resp.status_code in [429, 503]:
                            rotator.mark_cooldown(key, duration=30.0)
                            await resp.aclose()
                            await client.aclose()
                            continue
                        else:
                            await resp.aclose()
                            await client.aclose()
                            break
                except Exception:
                    rotator.mark_cooldown(key, duration=15.0)
                    continue
        raise HTTPException(status_code=502, detail="All Gemini API keys and models exhausted or rate-limited.")

    created_ts = int(time.time())

    # 1. 流式响应处理 (SSE)
    if stream:
        resp, client, active_model = await generate_upstream()

        async def sse_event_stream() -> AsyncGenerator[str, None]:
            call_id = f"call_{int(time.time()*1000)}"
            try:
                buffer = ""
                async for chunk in resp.aiter_text():
                    buffer += chunk
                    while "\n\n" in buffer:
                        event_block, buffer = buffer.split("\n\n", 1)
                        for line in event_block.splitlines():
                            if line.startswith("data: "):
                                raw_json = line[6:].strip()
                                if not raw_json:
                                    continue
                                try:
                                    g_chunk = json.loads(raw_json)
                                except Exception:
                                    continue
                                candidate = g_chunk.get("candidates", [{}])[0]
                                parts = candidate.get("content", {}).get("parts", [])
                                
                                for p in parts:
                                    # 处理正文文本增量
                                    if "text" in p:
                                        chunk_payload = {
                                            "id": f"chatcmpl-{created_ts}",
                                            "object": "chat.completion.chunk",
                                            "created": created_ts,
                                            "model": active_model,
                                            "choices": [{
                                                "index": 0,
                                                "delta": {"content": p["text"]},
                                                "finish_reason": None
                                            }]
                                        }
                                        yield f"data: {json.dumps(chunk_payload)}\n\n"
                                    
                                    # 处理工具调用
                                    elif "functionCall" in p:
                                        fc = p["functionCall"]
                                        chunk_payload = {
                                            "id": f"chatcmpl-{created_ts}",
                                            "object": "chat.completion.chunk",
                                            "created": created_ts,
                                            "model": active_model,
                                            "choices": [{
                                                "index": 0,
                                                "delta": {
                                                    "tool_calls": [{
                                                        "index": 0,
                                                        "id": call_id,
                                                        "type": "function",
                                                        "function": {
                                                            "name": fc.get("name"),
                                                            "arguments": json.dumps(fc.get("args", {}))
                                                        }
                                                    }]
                                                },
                                                "finish_reason": "tool_calls"
                                            }]
                                        }
                                        yield f"data: {json.dumps(chunk_payload)}\n\n"

                finish_payload = {
                    "id": f"chatcmpl-{created_ts}",
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": active_model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                }
                yield f"data: {json.dumps(finish_payload)}\n\n"
                yield "data: [DONE]\n\n"
            finally:
                await resp.aclose()
                await client.aclose()

        return StreamingResponse(sse_event_stream(), media_type="text/event-stream")

    # 2. 非流式响应处理
    data, active_model = await generate_upstream()
    candidate = data.get("candidates", [{}])[0]
    parts = candidate.get("content", {}).get("parts", [])
    
    text_content = ""
    tool_calls = []
    for idx, p in enumerate(parts):
        if "text" in p:
            text_content += p["text"]
        elif "functionCall" in p:
            fc = p["functionCall"]
            tool_calls.append({
                "id": f"call_{int(time.time()*1000)}_{idx}",
                "type": "function",
                "function": {
                    "name": fc.get("name"),
                    "arguments": json.dumps(fc.get("args", {}))
                }
            })

    message_dict: Dict[str, Any] = {"role": "assistant"}
    if text_content:
        message_dict["content"] = text_content
    if tool_calls:
        message_dict["tool_calls"] = tool_calls

    return {
        "id": f"chatcmpl-{created_ts}",
        "object": "chat.completion",
        "created": created_ts,
        "model": active_model,
        "choices": [{
            "index": 0,
            "message": message_dict,
            "finish_reason": "tool_calls" if tool_calls else "stop"
        }],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    }

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8085, log_level="warning")
