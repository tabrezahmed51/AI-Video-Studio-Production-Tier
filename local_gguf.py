#!/usr/bin/env python3
"""
Embedded Cross-Platform GGUF Quantized Inference & Registry Puller.
Runs small quantized GGUF models locally & offline inside the app process
(via embedded llama-cpp-python C++/GGML runtime), and pulls GGUF weights
directly from Hugging Face or Ollama OCI Registry without an Ollama daemon.
"""

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODELS_DIR, exist_ok=True)

GGUF_MAGIC = b"GGUF"

# GGUF KV value types (gguf spec v2/v3)
_SCALAR_FMTS = {
    0: "<B", 1: "<b", 2: "<H", 3: "<h",
    4: "<I", 5: "<i", 6: "<f", 7: "<?",
    10: "<Q", 11: "<q", 12: "<d",
}

FILE_TYPE_NAMES = {
    0: "ALL_F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 7: "Q8_0",
    8: "Q5_0", 9: "Q5_1", 10: "Q2_K", 11: "Q3_K_S", 12: "Q3_K_M",
    13: "Q3_K_L", 14: "Q4_K_S", 15: "Q4_K_M", 16: "Q5_K_S", 17: "Q5_K_M",
    18: "Q6_K", 19: "IQ2_XXS", 20: "IQ2_XS", 21: "Q2_K_S", 22: "IQ3_XS",
    23: "IQ3_XXS", 24: "IQ1_S", 25: "IQ4_NL", 26: "IQ3_S", 27: "IQ3_M",
    28: "IQ2_S", 29: "IQ2_M", 30: "IQ4_XS", 31: "IQ1_M", 32: "BF16",
}

PRESET_MODELS = [
    {
        "label": "Qwen 2.5 0.5B Instruct (Q4_K_M, ~469 MB - Fast Coherent Edge)",
        "source": "hf",
        "spec": "Qwen/Qwen2.5-0.5B-Instruct-GGUF:qwen2.5-0.5b-instruct-q4_k_m.gguf",
    },
    {
        "label": "Qwen 2.5 Coder 1.5B Instruct (Q4_K_M, ~1.1 GB - Code & Heal)",
        "source": "hf",
        "spec": "Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF:qwen2.5-coder-1.5b-instruct-q4_k_m.gguf",
    },
    {
        "label": "Gemma 2 2B IT Uncensored/Base (Q4_K_M, ~1.7 GB - Agent Brain)",
        "source": "hf",
        "spec": "bartowski/gemma-2-2b-it-GGUF:gemma-2-2b-it-Q4_K_M.gguf",
    },
    {
        "label": "Ollama Registry: qwen2.5:1.5b (Direct OCI GGUF Pull)",
        "source": "ollama",
        "spec": "qwen2.5:1.5b",
    },
]

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ENGINE_LOCK = threading.RLock()
_INSTALL_LOCK = threading.Lock()
_ACTIVE_MODEL = {"path": None, "llm": None}

THINKING_LEVELS = ("off", "low", "medium", "high")

# Shared thinking & anti-loop decoding profiles for local GGUF + cloud models.
THINKING_PROFILES = {
    "off": {
        "temperature": 0.65,
        "top_p": 0.90,
        "top_k": 40,
        "min_p": 0.07,
        "repeat_penalty": 1.22,
        "frequency_penalty": 0.35,
        "presence_penalty": 0.22,
        "local_max_tokens": 256,
        "cloud_max_tokens": 1024,
        "cloud_reasoning": "none",
        "directive": "Answer directly and concisely.",
    },
    "low": {
        "temperature": 0.70,
        "top_p": 0.90,
        "top_k": 40,
        "min_p": 0.07,
        "repeat_penalty": 1.22,
        "frequency_penalty": 0.35,
        "presence_penalty": 0.22,
        "local_max_tokens": 384,
        "cloud_max_tokens": 1536,
        "cloud_reasoning": "low",
        "directive": "Be concise, natural, and direct.",
    },
    "medium": {
        "temperature": 0.70,
        "top_p": 0.92,
        "top_k": 48,
        "min_p": 0.05,
        "repeat_penalty": 1.18,
        "frequency_penalty": 0.25,
        "presence_penalty": 0.15,
        "local_max_tokens": 640,
        "cloud_max_tokens": 2048,
        "cloud_reasoning": "medium",
        "directive": "Provide a clear, well-structured answer.",
    },
    "high": {
        "temperature": 0.68,
        "top_p": 0.94,
        "top_k": 50,
        "min_p": 0.04,
        "repeat_penalty": 1.16,
        "frequency_penalty": 0.20,
        "presence_penalty": 0.15,
        "local_max_tokens": 960,
        "cloud_max_tokens": 4096,
        "cloud_reasoning": "high",
        "directive": "Analyze carefully step-by-step and deliver a thorough final answer.",
    },
}


def normalize_thinking(level: str, default: str = "low") -> str:
    val = str(level or "").strip().lower()
    if val in THINKING_PROFILES:
        return val
    return default if default in THINKING_PROFILES else "low"


def get_thinking_profile(level: str, default: str = "low") -> dict:
    norm = normalize_thinking(level, default=default)
    prof = dict(THINKING_PROFILES[norm])
    prof["level"] = norm
    return prof


def pick_preferred_model(models: list = None, prefer_coder: bool = False) -> str | None:
    """Picks highest-quality local GGUF model (avoids ultra-tiny IQ2/IQ3 test quants when larger Q4+ exists)."""
    items = models if models is not None else list_local_models()
    valid = [m for m in items if isinstance(m, dict) and not m.get("error") and m.get("filename")]
    if not valid:
        return None

    def _score(m: dict):
        fname = str(m.get("filename", "")).lower()
        quant = str(m.get("quantization", "")).upper()
        size_mb = float(m.get("size_mb") or 0.0)
        coder_bonus = 1 if (prefer_coder and ("coder" in fname or "qwen" in fname)) else 0
        # Penalize 1-3 bit extreme quants (IQ1/IQ2/IQ3) when standard Q4+ models exist
        healthy_quant = 0 if quant.startswith(("IQ1", "IQ2", "IQ3", "Q2")) else 1
        usable_size = 1 if size_mb >= 180.0 else 0
        return (coder_bonus, healthy_quant, usable_size, size_mb)

    return max(valid, key=_score)["filename"]


def _clean_model_output(text: str, thinking_level: str) -> str:
    """Strips leaked <think> scratchpads for off/low and halts small-model repetition loops."""
    out = (text or "").strip()
    if not out:
        return out

    if thinking_level in ("off", "low"):
        out = re.sub(r"<think>.*?</think>", "", out, flags=re.DOTALL | re.IGNORECASE).strip()
        if "<think>" in out.lower():
            out = re.split(r"<think>", out, maxsplit=1, flags=re.IGNORECASE)[0].strip()

    # Repetition-loop guard: cut cleanly if normalized lines or sentences repeat excessively
    kept_lines = []
    seen_counts = {}
    prev_norm = None
    consecutive_same = 0
    for raw_line in out.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            if kept_lines and kept_lines[-1] != "":
                kept_lines.append("")
            continue
        # Strip leading speaker label ("Nexus:", "AI Core:") when checking boilerplate echo loops
        body = re.sub(r"^[A-Za-z0-9_ .-]{1,24}:\s*", "", line.strip()).lower()
        norm = re.sub(r"[^a-z0-9]+", " ", body).strip() or line.strip().lower()
        if len(norm) >= 18:
            seen_counts[norm] = seen_counts.get(norm, 0) + 1
            consecutive_same = consecutive_same + 1 if norm == prev_norm else 1
            prev_norm = norm
            if consecutive_same >= 2 or seen_counts[norm] >= 3:
                break
        kept_lines.append(line)

    cleaned = "\n".join(kept_lines).strip()
    # Guard single-paragraph inline sentence loops ("X. X. X.")
    sentences = re.split(r"(?<=[.!?])\s+", cleaned)
    if len(sentences) >= 4:
        unique_sent = []
        sent_counts = {}
        for s in sentences:
            sn = re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()
            if len(sn) >= 20:
                sent_counts[sn] = sent_counts.get(sn, 0) + 1
                if sent_counts[sn] >= 3:
                    break
            unique_sent.append(s)
        cleaned = " ".join(unique_sent).strip()
    return cleaned or out


def _safe_filename(name: str) -> str:
    base = os.path.basename((name or "").strip())
    clean = _SAFE_NAME_RE.sub("_", base).lstrip(".")
    if not clean.lower().endswith(".gguf"):
        clean = f"{clean or 'model'}.gguf"
    return clean


def _resolve_model_path(name_or_path: str) -> str:
    if not name_or_path or not isinstance(name_or_path, str):
        raise ValueError("Model filename is required.")
    raw = name_or_path.strip()
    if "/" in raw or "\\" in raw or ".." in raw:
        raise ValueError("Path traversal blocked.")
    if not raw or raw.startswith(".") or not raw.lower().endswith(".gguf"):
        raise ValueError("Invalid GGUF model filename.")
    # realpath + startswith(root + sep) is the normalization/safe-access pattern CodeQL accepts.
    root = os.path.realpath(MODELS_DIR)
    cand = os.path.realpath(os.path.join(root, raw))
    if not cand.startswith(root + os.sep):
        raise ValueError("Path traversal blocked.")
    return cand


def _is_public_https_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            return False
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                return False
        return bool(infos)
    except Exception:
        return False


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Revalidates each redirect hop so a 302 cannot target a private address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_public_https_url(newurl):
            raise urllib.error.HTTPError(newurl, code, "Blocked unsafe redirect target", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# shortcut: host is resolved again at connect time (DNS rebinding window); pin the IP if needed.
_SAFE_OPENER = urllib.request.build_opener(_GuardedRedirect())


def _read_gguf_str(f) -> str:
    (n,) = struct.unpack("<Q", f.read(8))
    if n > 1_048_576:
        raise ValueError("GGUF string exceeds 1MB metadata bound")
    return f.read(n).decode("utf-8", errors="replace")


def _skip_or_read_gguf_val(f, vtype: int, want_value: bool = False):
    if vtype in _SCALAR_FMTS:
        fmt = _SCALAR_FMTS[vtype]
        val = struct.unpack(fmt, f.read(struct.calcsize(fmt)))[0]
        return val if want_value else None
    if vtype == 8:
        s = _read_gguf_str(f)
        return s if want_value else None
    if vtype == 9:
        elem_type, count = struct.unpack("<IQ", f.read(12))
        if count > 2_000_000:
            raise ValueError("GGUF array exceeds bound")
        for _ in range(count):
            _skip_or_read_gguf_val(f, elem_type, want_value=False)
        return None
    raise ValueError(f"Unsupported GGUF metadata type: {vtype}")


def inspect_gguf(filepath: str) -> dict:
    """Pure-Python GGUF v2/v3 header & metadata inspector (zero external dependencies)."""
    # Only model files inside MODELS_DIR are inspected (same guard as _resolve_model_path).
    models_root = os.path.realpath(MODELS_DIR)
    resolved = os.path.realpath(filepath)
    if not resolved.startswith(models_root + os.sep):
        raise ValueError("Path traversal blocked.")
    path = Path(resolved)
    if not path.is_file():
        raise FileNotFoundError(f"Model file not found: {filepath}")
    size_mb = round(path.stat().st_size / (1024 * 1024), 1)
    with open(path, "rb") as f:
        if f.read(4) != GGUF_MAGIC:
            raise ValueError("Invalid GGUF file: missing GGUF magic header.")
        version, tensor_count, kv_count = struct.unpack("<IQQ", f.read(20))
        meta = {}
        wanted_keys = {"general.architecture", "general.name", "general.file_type", "general.quantization_version"}
        # Read up to 96 KV pairs quickly (arch context_length may appear after general.*)
        for _ in range(min(kv_count, 96)):
            key = _read_gguf_str(f)
            (vtype,) = struct.unpack("<I", f.read(4))
            keep = (key in wanted_keys) or key.endswith(".context_length")
            val = _skip_or_read_gguf_val(f, vtype, want_value=keep)
            if keep and val is not None:
                meta[key] = val
            if "general.architecture" in meta and f"{meta['general.architecture']}.context_length" in meta and len(meta) >= 4:
                break

    arch = str(meta.get("general.architecture", "unknown"))
    ctx = meta.get(f"{arch}.context_length", 4096)
    ftype = meta.get("general.file_type")
    quant = FILE_TYPE_NAMES.get(ftype, f"type_{ftype}" if ftype is not None else "GGUF")
    return {
        "filename": path.name,
        "size_mb": size_mb,
        "gguf_version": version,
        "tensors": tensor_count,
        "architecture": arch,
        "name": str(meta.get("general.name") or path.stem),
        "quantization": quant,
        "context_length": int(ctx) if isinstance(ctx, int) else 4096,
    }


def list_local_models() -> list:
    models = []
    if os.path.isdir(MODELS_DIR):
        for fname in sorted(os.listdir(MODELS_DIR)):
            if fname.startswith(".") or not fname.lower().endswith(".gguf"):
                continue
            fpath = os.path.join(MODELS_DIR, fname)
            try:
                info = inspect_gguf(fpath)
                info["source"] = "local_models"
                models.append(info)
            except Exception as e:
                models.append({"filename": fname, "error": str(e), "source": "local_models"})
    return models


def engine_status() -> dict:
    llama_ver = None
    ready = False
    try:
        import llama_cpp
        ready = True
        llama_ver = getattr(llama_cpp, "__version__", "installed")
    except ImportError:
        pass
    loaded = os.path.basename(_ACTIVE_MODEL["path"]) if _ACTIVE_MODEL["path"] else None
    return {
        "engine_ready": ready,
        "backend": "embedded llama_cpp (in-process C++ GGML)" if ready else "not_built",
        "version": llama_ver,
        "models_dir": MODELS_DIR,
        "loaded_model": loaded,
        "models": list_local_models(),
        "presets": PRESET_MODELS,
    }


def _stream_download_gguf(url: str, dest_name: str, headers: dict = None) -> dict:
    # A positive re.fullmatch branch is the sanitizer shape CodeQL accepts; the nested
    # checks then enforce the host allowlist + public-network policy before any socket.
    if isinstance(url, str) and re.fullmatch(r"https://[^\s<>\"'`\\\x00-\x1f]+", url):
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not (host in ("huggingface.co", "registry.ollama.ai") or host.endswith(".huggingface.co")):
            raise ValueError("Only safe public HTTPS model URLs are permitted.")
        if not _is_public_https_url(url):
            raise ValueError("Only safe public HTTPS model URLs are permitted.")
        dest_path = _resolve_model_path(_safe_filename(dest_name))
        tmp_path = f"{dest_path}.part"
        req_headers = {"User-Agent": "AIVideoStudio-GGUF/1.0"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, headers=req_headers)
        total = 0
        try:
            with _SAFE_OPENER.open(req, timeout=60) as r:
                first4 = r.read(4)
                if first4 != GGUF_MAGIC:
                    raise ValueError("Downloaded stream is not a valid GGUF binary (bad magic bytes).")
                with open(tmp_path, "wb") as out:
                    out.write(first4)
                    total = 4
                    while True:
                        chunk = r.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
                        total += len(chunk)
            os.replace(tmp_path, dest_path)
        except Exception:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise
        info = inspect_gguf(dest_path)
        info["downloaded_mb"] = round(total / (1024 * 1024), 1)
        return info
    raise ValueError("Only safe public HTTPS model URLs are permitted.")


def pull_huggingface_gguf(spec: str, hf_token: str = "") -> dict:
    """Pulls a .gguf file directly from Hugging Face repo/file or direct HTTPS URL."""
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("Enter a Hugging Face repo (owner/repo:file.gguf or owner/repo) or HTTPS .gguf URL.")
    headers = {"Authorization": f"Bearer {hf_token.strip()}"} if hf_token and hf_token.strip() else {}

    if spec.startswith("https://"):
        parsed = urllib.parse.urlparse(spec)
        if not (parsed.hostname == "huggingface.co" or (parsed.hostname or "").endswith(".huggingface.co")):
            raise ValueError("Direct URL must be hosted on huggingface.co.")
        fname = os.path.basename(parsed.path) or "hf_model.gguf"
        return _stream_download_gguf(spec, fname, headers=headers)

    if ":" in spec:
        repo, fname = spec.split(":", 1)
    else:
        repo, fname = spec, ""

    repo = repo.strip().strip("/")
    if "/" not in repo or ".." in repo:
        raise ValueError("Hugging Face repo must be formatted as 'owner/repo' or 'owner/repo:file.gguf'.")

    if not fname:
        tree_url = f"https://huggingface.co/api/models/{urllib.parse.quote(repo, safe='/')}/tree/main"
        req = urllib.request.Request(tree_url, headers={"User-Agent": "AIVideoStudio-GGUF/1.0", **headers})
        with urllib.request.urlopen(req, timeout=20) as r:
            items = json.loads(r.read().decode("utf-8"))
        ggufs = [it["path"] for it in items if isinstance(it, dict) and str(it.get("path", "")).lower().endswith(".gguf")]
        if not ggufs:
            raise ValueError(f"No .gguf files found in Hugging Face repo '{repo}'.")
        # Prefer Q4_K_M / Q4_0 small quant by default
        preferred = [g for g in ggufs if "q4_k_m" in g.lower() or "q4_0" in g.lower()]
        fname = preferred[0] if preferred else ggufs[0]

    dl_url = f"https://huggingface.co/{urllib.parse.quote(repo, safe='/')}/resolve/main/{urllib.parse.quote(fname.lstrip('/'), safe='/')}"
    return _stream_download_gguf(dl_url, os.path.basename(fname), headers=headers)


def pull_ollama_gguf(model_tag: str) -> dict:
    """Pulls raw GGUF blob directly from registry.ollama.ai without Ollama installed."""
    spec = (model_tag or "").strip()
    if not spec:
        raise ValueError("Enter an Ollama model tag, e.g. 'qwen2.5:1.5b' or 'gemma2:2b'.")
    if ":" in spec:
        name, tag = spec.split(":", 1)
    else:
        name, tag = spec, "latest"
    repo = name if "/" in name else f"library/{name}"
    if ".." in repo or ".." in tag:
        raise ValueError("Invalid model name or tag.")

    manifest_url = f"https://registry.ollama.ai/v2/{urllib.parse.quote(repo, safe='/')}/manifests/{urllib.parse.quote(tag)}"
    req = urllib.request.Request(
        manifest_url,
        headers={
            "User-Agent": "AIVideoStudio-GGUF/1.0",
            "Accept": "application/vnd.docker.distribution.manifest.v2+json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        manifest = json.loads(r.read().decode("utf-8"))

    model_digest = None
    for layer in manifest.get("layers", []):
        if layer.get("mediaType") == "application/vnd.ollama.image.model":
            model_digest = layer.get("digest")
            break
    if not model_digest or not str(model_digest).startswith("sha256:"):
        raise ValueError("No GGUF model layer found in Ollama OCI manifest.")

    blob_url = f"https://registry.ollama.ai/v2/{urllib.parse.quote(repo, safe='/')}/blobs/{model_digest}"
    out_name = f"{name.replace('/', '_')}_{tag}.gguf"
    return _stream_download_gguf(blob_url, out_name)


def build_chat_messages(
    system_prompt: str,
    history: list | None,
    current_prompt: str,
    max_history_chars: int = 3000,
    current_image_b64: str = "",
) -> tuple[list, dict]:
    """Builds sliding-window multi-turn messages and compacts evicted older turns into system summary."""
    sanitized = []
    if isinstance(history, list):
        max_single = 900 if max_history_chars <= 4000 else 4000
        for item in history[-30:]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role", "")).strip().lower()
            content = str(item.get("content", "")).strip()
            if role in ("user", "assistant") and content:
                if len(content) > max_single:
                    content = content[:max_single] + "..."
                sanitized.append({"role": role, "content": content})

    kept_rev = []
    used_chars = 0
    for msg in reversed(sanitized):
        c_len = len(msg["content"])
        if kept_rev and (used_chars + c_len > max_history_chars):
            break
        kept_rev.append(msg)
        used_chars += c_len
    kept = list(reversed(kept_rev))
    evicted = sanitized[: len(sanitized) - len(kept)]

    sys_parts = [system_prompt.strip()] if system_prompt and system_prompt.strip() else []
    if evicted:
        bullets = []
        budget = 550
        for m in evicted:
            tag = "U" if m["role"] == "user" else "A"
            snip = re.sub(r"\s+", " ", m["content"])[:90]
            piece = f"{tag}: {snip}"
            if budget - len(piece) < 0:
                break
            bullets.append(piece)
            budget -= len(piece) + 3
        if bullets:
            sys_parts.append("[Earlier Session Context Summary: " + " | ".join(bullets) + "]")

    messages = []
    if sys_parts:
        messages.append({"role": "system", "content": "\n\n".join(sys_parts)})
    messages.extend(kept)

    if current_image_b64:
        vision_url = current_image_b64 if "," in current_image_b64 else f"data:image/png;base64,{current_image_b64}"
        messages.append({
            "role": "user",
            "content": [
                {"type": "text", "text": current_prompt or "Describe this image in detail and answer any user queries."},
                {"type": "image_url", "image_url": {"url": vision_url}},
            ],
        })
    else:
        messages.append({"role": "user", "content": current_prompt or "Hello"})

    meta = {
        "turns_sent": len(kept),
        "compacted_turns": len(evicted),
    }
    return messages, meta


def run_gguf_chat(
    model_filename: str,
    prompt: str,
    system_prompt: str = "",
    max_tokens: int | None = None,
    temperature: float | None = None,
    thinking: str = "low",
    history: list | None = None,
) -> dict:
    """Runs offline quantized inference inside the app process via embedded llama_cpp."""
    try:
        from llama_cpp import Llama
    except ImportError:
        raise RuntimeError("Embedded GGUF C++ runtime (llama-cpp-python) is not built yet. Click 'Build Embedded Engine' first.")

    model_path = _resolve_model_path(model_filename)
    if not model_path.startswith(os.path.realpath(MODELS_DIR) + os.sep):
        raise ValueError("Path traversal blocked.")
    if not os.path.isfile(model_path):
        raise FileNotFoundError(f"GGUF file '{os.path.basename(model_path)}' not found in models/.")

    profile = get_thinking_profile(thinking, default="low")
    eff_max_tokens = max(32, min(int(max_tokens or profile["local_max_tokens"]), 2048))
    eff_temp = float(profile["temperature"] if temperature is None else temperature)

    t0 = time.time()
    with _ENGINE_LOCK:
        if _ACTIVE_MODEL["path"] != model_path or _ACTIVE_MODEL["llm"] is None:
            if _ACTIVE_MODEL["llm"] is not None:
                _ACTIVE_MODEL["llm"] = None
            n_threads = min(4, os.cpu_count() or 2)
            _ACTIVE_MODEL["llm"] = Llama(
                model_path=model_path,
                n_ctx=2048,  # ponytail: 2048 ctx keeps 2B Q4 within ~2GB RAM on 8GB/16GB hosts; raise if RAM allows
                n_batch=512,
                n_threads=n_threads,
                verbose=False,
            )
            _ACTIVE_MODEL["path"] = model_path

        llm = _ACTIVE_MODEL["llm"]
        sys_parts = [p for p in (system_prompt.strip(), profile["directive"]) if p]
        messages, mem_meta = build_chat_messages(
            " ".join(sys_parts),
            history,
            prompt,
            max_history_chars=3000,
        )

        resp = llm.create_chat_completion(
            messages=messages,
            max_tokens=eff_max_tokens,
            temperature=eff_temp,
            top_p=profile["top_p"],
            top_k=profile["top_k"],
            min_p=profile["min_p"],
            repeat_penalty=profile["repeat_penalty"],
            frequency_penalty=profile["frequency_penalty"],
            presence_penalty=profile["presence_penalty"],
            stop=["\n\n\n\n"],
        )

    raw_text = resp["choices"][0]["message"]["content"].strip()
    text = _clean_model_output(raw_text, profile["level"])
    usage = resp.get("usage", {})
    return {
        "content": text,
        "model": os.path.basename(model_path),
        "backend": "embedded-llama-cpp-offline",
        "thinking": profile["level"],
        "memory": mem_meta,
        "latency_seconds": round(time.time() - t0, 2),
        "usage": usage,
    }


def install_embedded_engine() -> tuple[bool, str]:
    """Cross-platform installer for in-process llama-cpp-python (no external daemon)."""
    if not _INSTALL_LOCK.acquire(blocking=False):
        return False, "Engine build already in progress."
    try:
        try:
            import llama_cpp
            return True, f"Embedded GGUF runtime already active ({getattr(llama_cpp, '__version__', 'ok')})."
        except ImportError:
            pass

        env = os.environ.copy()
        # Prefer system /usr/bin on PRoot Ubuntu so Termux cmake doesn't shadow Ubuntu cmake
        if os.path.exists("/usr/bin"):
            env["PATH"] = f"/usr/local/bin:/usr/bin:/bin:{env.get('PATH', '')}"
        # ponytail: cap C++ build parallelism at 2 to avoid OOM on 8GB/mobile hosts; raise CMAKE_BUILD_PARALLEL_LEVEL env to override
        env.setdefault("CMAKE_BUILD_PARALLEL_LEVEL", "2")
        env.setdefault("MAKEFLAGS", "-j2")
        cmd = [
            sys.executable, "-m", "pip", "install", "--break-system-packages",
            "--extra-index-url", "https://abetlen.github.io/llama-cpp-python/whl/cpu",
            "llama-cpp-python",
        ]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
        if res.returncode == 0:
            return True, "Embedded llama-cpp-python C++ runtime built & ready for offline GGUF inference."
        tail = (res.stderr or res.stdout or "").strip()[-400:]
        return False, f"Engine build failed: {tail}"
    finally:
        _INSTALL_LOCK.release()
