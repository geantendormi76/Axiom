#!/usr/bin/env python3
"""
Production Gemini Dynamic Key Pool + Local Ornith-1.5 Dual Fallback Gateway
Reads credentials dynamically from /home/zhz/.env
"""
import os
import sys
import itertools
import json
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse, JSONResponse
import uvicorn

app = FastAPI(title="Gemini-to-Local Failover Gateway")

# 从 /home/zhz/.env 动态加载凭证池
def load_gemini_keys_from_env():
    env_file = "/home/zhz/.env"
    keys = []
    if os.path.exists(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("GEMINI_KEY_") or line.startswith("GEMINI_API_KEY"):
                    _, _, val = line.partition("=")
                    val = val.strip().strip("'\"")
                    if val:
                        keys.append(val)
    if not keys:
        raise RuntimeError("未在 /home/zhz/.env 中找到任何 GEMINI_KEY_ 凭证配置！")
    return keys

GEMINI_KEYS = load_gemini_keys_from_env()
key_cycle = itertools.cycle(GEMINI_KEYS)

GEMINI_OPENAI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
LOCAL_LLAMA_URL = "http://127.0.0.1:8080/v1/chat/completions"
LOCAL_MODEL_ID = "/home/zhz/models/Ornith-1.5-35B-A3B-Abliterated-CyberTiel_Calibrated-MTPv2-23G-ICE.gguf"

CLOUD_MODELS = [
    "models/gemini-flash-latest",
    "models/gemini-flash-lite-latest"
]

def get_outbound_proxy():
    proxy = os.getenv("HTTPS_PROXY") or os.getenv("https_proxy") or os.getenv("ALL_PROXY") or os.getenv("all_proxy")
    if proxy:
        if proxy.startswith("socks://") or proxy.startswith("socks5://"):
            return "http://127.0.0.1:7897"
        return proxy
    return "http://127.0.0.1:7897"

OUTBOUND_PROXY = get_outbound_proxy()

@app.get("/v1/models")
async def list_models():
    return {
        "object": "list",
        "data": [
            {"id": "models/gemini-flash-latest", "object": "model", "created": 1700000000, "owned_by": "smart-gateway"},
            {"id": LOCAL_MODEL_ID, "object": "model", "created": 1700000000, "owned_by": "local-llama-cpp"}
        ]
    }

@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.json()
    is_stream = body.get("stream", False)
    
    # 策略 1: 轮询 .env 凭证池并向 Google 发送请求
    last_gemini_error = None
    for model_name in CLOUD_MODELS:
        for _ in range(len(GEMINI_KEYS)):
            current_key = next(key_cycle)
            headers = {
                "Authorization": f"Bearer {current_key}",
                "Content-Type": "application/json"
            }
            gemini_payload = dict(body)
            gemini_payload["model"] = model_name
            
            try:
                client = httpx.AsyncClient(proxy=OUTBOUND_PROXY, trust_env=False, timeout=30.0)
                if is_stream:
                    req = client.build_request("POST", GEMINI_OPENAI_URL, headers=headers, json=gemini_payload)
                    resp = await client.send(req, stream=True)
                    if resp.status_code == 200:
                        async def stream_generator():
                            async for chunk in resp.aiter_bytes():
                                yield chunk
                            await client.aclose()
                        return StreamingResponse(stream_generator(), media_type="text/event-stream")
                    await resp.aclose()
                    await client.aclose()
                    if resp.status_code in (429, 503):
                        continue
                else:
                    resp = await client.post(GEMINI_OPENAI_URL, headers=headers, json=gemini_payload)
                    await client.aclose()
                    if resp.status_code == 200:
                        return JSONResponse(status_code=200, content=resp.json())
                    if resp.status_code in (429, 503):
                        continue
                    last_gemini_error = resp.text
            except Exception as e:
                last_gemini_error = str(e)
                continue

    # 策略 2: 云端受阻时透明切本地
    local_payload = dict(body)
    local_payload["model"] = LOCAL_MODEL_ID
    
    try:
        local_client = httpx.AsyncClient(trust_env=False, timeout=180.0)
        if is_stream:
            req = local_client.build_request("POST", LOCAL_LLAMA_URL, json=local_payload)
            resp = await local_client.send(req, stream=True)
            if resp.status_code == 200:
                async def local_stream_generator():
                    async for chunk in resp.aiter_bytes():
                        yield chunk
                    await local_client.aclose()
                return StreamingResponse(local_stream_generator(), media_type="text/event-stream")
            await resp.aclose()
            await local_client.aclose()
        else:
            resp = await local_client.post(LOCAL_LLAMA_URL, json=local_payload)
            await local_client.aclose()
            return JSONResponse(status_code=resp.status_code, content=resp.json())
    except Exception as local_err:
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": f"Gemini 配额耗尽且本地无法连接: {local_err}. 云端最终响应: {last_gemini_error}",
                    "type": "failover_exhaustion_error"
                }
            }
        )

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8088, ws="none", log_level="info")
