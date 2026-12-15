# Happy Wan + Qwen 2.5 3B Abliterated — Text Encode/Decode Service

FastAPI service that runs on **Kaggle T4 × 2 (30 h/week free tier)** and exposes:
- `POST /encode` — text → Qwen token ids
- `POST /decode` — token ids → text
- `POST /generate` — prompt → generated text
- `GET /health` — model + GPU status
- `--mcp` stdio mode — Model Context Protocol server

## 1. Kaggle API setup (one time)

On your local machine:

```bash
pip install kaggle
# Get your Kaggle API token from https://www.kaggle.com/settings -> "Create New API Token"
# Save to ~/.kaggle/kaggle.json  (chmod 600)
kaggle auth list   # verify it works
```

## 2. Provision / connect to the T4 instance named `taab`

```bash
# List your Kaggle GPU instances
kaggle instances list

# If "taab" doesn't exist yet, create it from the Kaggle console (T4 x2, 30h/week)
# Then get its connection info:
kaggle instances describe taab
```

SSH into the instance (or use the Kaggle notebook/terminal). You need Docker:

```bash
# On the Kaggle instance (Ubuntu)
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
# Log out and back in, or: newgrp docker
```

Verify GPU is visible inside Docker:

```bash
docker run --rm --gpus all nvidia/cuda:12.1-base-ubuntu22.04 nvidia-smi
```

## 3. Build & run the container on `taab`

```bash
# Clone the repo onto the instance
git clone <your-repo-url>
cd AI-Video-Studio-Production-Tier/services/happy_wan_qwen

# Build
docker build -t happy-wan-qwen .

# Run (pass your HF token so it can pull the gated Qwen model)
docker run --gpus all -d \
  -p 8000:8000 \
  -e QWEN_MODEL_ID=Qwen/Qwen2.5-3B-Instruct \
  -e HF_TOKEN=hf_your_token_here \
  --name happy-wan-qwen \
  happy-wan-qwen
```

> If Qwen 2.5 3B Abliterated is a specific HF repo you have access to, set `QWEN_MODEL_ID` to that repo id instead.

Test it:

```bash
curl http://localhost:8000/health
curl -X POST http://localhost:8000/encode -H 'Content-Type: application/json' \
  -d '{"text":"Hello from Happy Wan","return_tokens":true}'
curl -X POST http://localhost:8000/generate -H 'Content-Type: application/json' \
  -d '{"prompt":"Explain quantum computing in one sentence","max_new_tokens":60}'
```

## 4. Public URL via Cloudflare Tunnel

Install `cloudflared` on the Kaggle instance:

```bash
# Ubuntu/Debian
wget https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
sudo dpkg -i cloudflared-linux-amd64.deb
```

Create a public URL (no login needed for quick test):

```bash
cloudflared tunnel --url http://localhost:8000
```

It prints a URL like `https://xxxxxx.trycloudflare.com`. Share that — it's your public endpoint.

For a stable URL, authenticate and create a named tunnel:

```bash
cloudflared tunnel login
cloudflared tunnel create happy-wan
cloudflared tunnel route dns happy-wan happywan.yourdomain.com
cloudflared tunnel --url http://localhost:8000  # or run as a service
```

## 5. MCP client example (connects your hub to this service)

`mcp_client.py` shows a stdio client that launches `app.py --mcp` and calls `qwen_generate`:

```bash
python mcp_client.py
```

## 6. Connect to the AI Video Studio hub

From `main.py` on port 7860, add an HTTP client that POSTs to your Cloudflare URL:

```python
import httpx
QWEN_URL = "https://xxxxxx.trycloudflare.com"  # from cloudflared

async def qwen_generate(prompt: str) -> str:
    async with httpx.AsyncClient(timeout=120) as c:
        r = await c.post(f"{QWEN_URL}/generate", json={"prompt": prompt, "max_new_tokens": 128})
        r.raise_for_status()
        return r.json()["text"]
```

## Notes

- Two T4s (16 GB VRAM each) easily fit Qwen 2.5 3B in float16 (~6 GB). Use 4-bit (`bitsandbytes`) if you add other models side by side.
- The 30 h/week Kaggle limit means the instance stops when the budget runs out; restart it next week.
- First model pull downloads ~6–13 GB depending on quantization; do it once while the instance is up.
