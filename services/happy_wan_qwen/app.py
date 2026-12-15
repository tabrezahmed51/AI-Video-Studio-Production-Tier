"""Happy Wan + Qwen 2.5 3B Abliterated text encode/decode service.

Runs on Kaggle T4 x2 (30h/week free tier). Exposes FastAPI endpoints and an
MCP stdio server so the AI Video Studio hub can call it.

Endpoints:
  GET  /health
  POST /encode      {"text": "..."} -> {"embedding": [...]}
  POST /decode      {"tokens": [...]} -> {"text": "..."}
  POST /generate    {"prompt": "...", "max_new_tokens": 128} -> {"text": "..."}
"""

import os
import sys
import json
import asyncio
import logging
from typing import List, Optional

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import uvicorn

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("happy_wan_qwen")

MODEL_ID = os.getenv("QWEN_MODEL_ID", "Qwen/Qwen2.5-3B-Instruct")  # abliterated variant
HF_TOKEN = os.getenv("HF_TOKEN", "")
DEVICE = "cuda" if torch.cuda.is_available() else "cpu"
DTYPE = torch.float16 if DEVICE == "cuda" else torch.float32

app = FastAPI(title="Happy Wan Qwen 2.5 3B Abliterated", version="1.0.0")

_model = None
_tokenizer = None


def load_model():
    global _model, _tokenizer
    if _model is not None:
        return _model, _tokenizer
    log.info("Loading %s on %s ...", MODEL_ID, DEVICE)
    _tokenizer = AutoTokenizer.from_pretrained(
        MODEL_ID, token=HF_TOKEN or None, trust_remote_code=True
    )
    if _tokenizer.pad_token is None:
        _tokenizer.pad_token = _tokenizer.eos_token

    quant_cfg = None
    if DEVICE == "cuda":
        # 4-bit to fit two T4s comfortably; drop to float16 if bitsandbytes missing.
        try:
            quant_cfg = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_compute_dtype=torch.float16,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
            )
        except Exception as e:  # pragma: no cover - env dependent
            log.warning("4-bit quant unavailable (%s), using float16", e)

    _model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        token=HF_TOKEN or None,
        trust_remote_code=True,
        quantization_config=quant_cfg,
        device_map="auto" if DEVICE == "cuda" else None,
        torch_dtype=DTYPE,
    )
    _model.eval()
    log.info("Model loaded.")
    return _model, _tokenizer


class EncodeRequest(BaseModel):
    text: str
    return_tokens: bool = False


class EncodeResponse(BaseModel):
    tokens: Optional[List[int]] = None
    token_count: int
    device: str


class DecodeRequest(BaseModel):
    tokens: List[int]


class DecodeResponse(BaseModel):
    text: str


class GenerateRequest(BaseModel):
    prompt: str
    max_new_tokens: int = 128
    temperature: float = 0.7
    top_p: float = 0.9


class GenerateResponse(BaseModel):
    text: str


@app.on_event("startup")
def _startup():
    load_model()


@app.get("/health")
def health():
    _ = load_model()
    return {
        "status": "ok",
        "model": MODEL_ID,
        "device": DEVICE,
        "cuda_available": torch.cuda.is_available(),
        "gpu_count": torch.cuda.device_count() if torch.cuda.is_available() else 0,
    }


@app.post("/encode", response_model=EncodeResponse)
def encode(req: EncodeRequest):
    model, tok = load_model()
    ids = tok(req.text, return_tensors="pt", add_special_tokens=True)
    token_list = ids["input_ids"][0].tolist()
    return EncodeResponse(
        tokens=token_list if req.return_tokens else None,
        token_count=len(token_list),
        device=DEVICE,
    )


@app.post("/decode", response_model=DecodeResponse)
def decode(req: DecodeRequest):
    _, tok = load_model()
    text = tok.decode(req.tokens, skip_special_tokens=True)
    return DecodeResponse(text=text)


@app.post("/generate", response_model=GenerateResponse)
def generate(req: GenerateRequest):
    model, tok = load_model()
    inputs = tok(req.prompt, return_tensors="pt").to(model.device)
    with torch.no_grad():
        out = model.generate(
            **inputs,
            max_new_tokens=req.max_new_tokens,
            temperature=req.temperature,
            top_p=req.top_p,
            do_sample=req.temperature > 0,
            pad_token_id=tok.pad_token_id,
            eos_token_id=tok.eos_token_id,
        )
    new_tokens = out[0][inputs["input_ids"].shape[1]:]
    text = tok.decode(new_tokens, skip_special_tokens=True)
    return GenerateResponse(text=text)


# ---------------------------------------------------------------------------
# MCP stdio server (optional, run with: python app.py --mcp)
# ---------------------------------------------------------------------------
MCP_TOOLS = [
    {
        "name": "qwen_encode",
        "description": "Encode text into Qwen token ids.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "qwen_decode",
        "description": "Decode Qwen token ids back to text.",
        "inputSchema": {
            "type": "object",
            "properties": {"tokens": {"type": "array", "items": {"type": "integer"}}},
            "required": ["tokens"],
        },
    },
    {
        "name": "qwen_generate",
        "description": "Generate text with Qwen 2.5 3B Abliterated.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string"},
                "max_new_tokens": {"type": "integer", "default": 128},
            },
            "required": ["prompt"],
        },
    },
]


def mcp_handle(msg: dict) -> dict:
    method = msg.get("method")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "happy-wan-qwen", "version": "1.0.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        name = msg.get("params", {}).get("name")
        args = msg.get("params", {}).get("arguments", {})
        try:
            if name == "qwen_encode":
                r = encode(EncodeRequest(**args))
                content = [{"type": "text", "text": json.dumps(r.model_dump())}]
            elif name == "qwen_decode":
                r = decode(DecodeRequest(**args))
                content = [{"type": "text", "text": r.text}]
            elif name == "qwen_generate":
                r = generate(GenerateRequest(**args))
                content = [{"type": "text", "text": r.text}]
            else:
                raise ValueError(f"unknown tool {name}")
            return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"content": content}}
        except Exception as e:  # pragma: no cover
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32603, "message": str(e)},
            }
    return {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "error": {"code": -32601, "message": f"method not found: {method}"},
    }


def mcp_loop():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = mcp_handle(msg)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--mcp", action="store_true", help="run as MCP stdio server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    if args.mcp:
        mcp_loop()
    else:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
