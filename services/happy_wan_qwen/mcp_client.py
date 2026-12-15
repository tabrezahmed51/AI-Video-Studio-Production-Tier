"""MCP stdio client for the Happy Wan Qwen service.

Runs `app.py --mcp` as a subprocess and demonstrates the three tools:
qwen_encode, qwen_decode, qwen_generate.
"""

import json
import subprocess
import sys
import os


def mcp_request(proc, msg: dict) -> dict:
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    return json.loads(line)


def main():
    app_path = os.path.join(os.path.dirname(__file__), "app.py")
    proc = subprocess.Popen(
        [sys.executable, app_path, "--mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )

    # initialize
    init = mcp_request(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    print("initialized:", init.get("result", {}).get("serverInfo"))

    # list tools
    tools = mcp_request(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    print("tools:", [t["name"] for t in tools["result"]["tools"]])

    # encode
    enc = mcp_request(
        proc,
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "qwen_encode", "arguments": {"text": "Hello Happy Wan"}}},
    )
    print("encode:", enc["result"]["content"][0]["text"][:120])

    # decode back
    tokens = json.loads(enc["result"]["content"][0]["text"])["tokens"]
    dec = mcp_request(
        proc,
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "qwen_decode", "arguments": {"tokens": tokens}}},
    )
    print("decode:", dec["result"]["content"][0]["text"])

    # generate
    gen = mcp_request(
        proc,
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "qwen_generate", "arguments": {
             "prompt": "The capital of France is", "max_new_tokens": 10}}},
    )
    print("generate:", gen["result"]["content"][0]["text"])

    proc.stdin.close()
    proc.terminate()
    proc.wait()


if __name__ == "__main__":
    main()
