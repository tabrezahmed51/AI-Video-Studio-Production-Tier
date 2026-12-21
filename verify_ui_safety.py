#!/usr/bin/env python3
"""
Verification & CSS/DOM Safety Suite for AI Video Studio UI
Ensures all tabs, markup, styles, scripts, and layout elements remain bulletproof.
"""

import sys
import re
import py_compile
import struct
import subprocess
import tempfile
import os
import urllib.error
import urllib.request
from pathlib import Path
from html.parser import HTMLParser

MAIN_PATH = Path(__file__).parent / "main.py"

def test_python_syntax():
    print("[1/5] Testing Python syntax...")
    for pyf in ("main.py", "ai_capital.py", "local_gguf.py"):
        p = MAIN_PATH.parent / pyf
        if p.exists():
            py_compile.compile(str(p), doraise=True)
    print("      -> Python syntax: PASSED")

def test_html_tag_balance():
    print("[2/5] Testing HTML tag balance and div nesting...")
    text = MAIN_PATH.read_text(encoding="utf-8")
    m = re.search(r'HTML_PAGE\s*=\s*\"\"\"(.*?)\"\"\"', text, re.DOTALL)
    assert m, "HTML_PAGE variable not found in main.py"
    html = m.group(1)

    class TagChecker(HTMLParser):
        def __init__(self):
            super().__init__()
            self.stack = []
            self.errors = []
            self.self_closing = {
                'br', 'hr', 'img', 'input', 'link', 'meta',
                'source', 'track', 'wbr', 'area', 'base', 'col', 'embed', 'param'
            }

        def handle_starttag(self, tag, attrs):
            if tag.lower() not in self.self_closing:
                line, _ = self.getpos()
                self.stack.append((tag.lower(), line, dict(attrs).get('id', '')))

        def handle_endtag(self, tag):
            tag = tag.lower()
            if tag in self.self_closing:
                return
            if not self.stack:
                line, _ = self.getpos()
                self.errors.append(f"Unexpected closing </{tag}> at line {line}")
                return
            last_tag, last_line, last_id = self.stack.pop()
            if last_tag != tag:
                line, _ = self.getpos()
                self.errors.append(
                    f"Mismatched </{tag}> at line {line}; expected </{last_tag}> from line {last_line} (id={last_id})"
                )

    checker = TagChecker()
    checker.feed(html)
    assert not checker.errors, f"HTML tag errors encountered: {checker.errors}"
    assert not checker.stack, f"Unclosed HTML tags in DOM: {checker.stack}"
    print("      -> HTML tag balance: PASSED (Zero unclosed/mismatched tags)")

def test_tab_architecture():
    print("[3/5] Testing Tab Architecture & ID mapping...")
    text = MAIN_PATH.read_text(encoding="utf-8")
    expected_tabs = ['capital', 'pollinations', 'i2v', 'avatar', 'cheaper', 'groq', 'spaces', 'i2t2v', 'keys']
    
    for tid in expected_tabs:
        assert f'id="tab-{tid}"' in text, f"Missing tab container id='tab-{tid}'"
        assert f'data-tab="{tid}"' in text, f"Missing navbar button data-tab='{tid}'"

    # Image -> Text -> Video tab: caption + animate pipeline hooks.
    for hook in ("id=\"tab-i2t2v\"", "data-tab=\"i2t2v\"",
                 "function i2t2vCaption(", "function i2t2vVideo(",
                 '"/api/i2t2v/caption"', '"/api/i2t2v/video"'):
        assert hook in text, f"Missing I2T2V hook: {hook}"

    # Hugging Face Spaces studio: token intake + per-Space tabs + 3D dashboard renderer.
    for hook in ("id=\"spaces_token_input\"", "id=\"spaces_strip\"", "id=\"spaces_pane\"",
                 "id=\"spaces_integration_row\"", "id=\"spaces_token_form\"",
                 "function loadSpaces(", "function openSpacePane(", "function renderSpacesTokenCard(",
                 "class=\"spaces-grid\"",
                 '"/api/hf/spaces"', '"/api/hf/token"'):
        assert hook in text, f"Missing Spaces studio hook: {hook}"
    
    # Alternate horizontal shell: sidebar nav + branding header, stacked stays the default.
    for rule in ("body.layout-horizontal .container", "body.layout-horizontal .tabs",
                 "body.layout-horizontal .tab-content", "body.layout-horizontal .nav-heading"):
        assert rule in text, f"Missing horizontal layout rule: {rule}"
    assert text.count('<div class="nav-heading">Navigation</div>') == 1
    assert 'id="btn_layout_mode"' in text and 'onclick="toggleLayout()"' in text
    assert "function toggleLayout()" in text and "function applyLayout(mode)" in text
    assert "localStorage.getItem('avs_layout') || 'vertical'" in text, "Stacked layout must stay the default"

    print(f"      -> All {len(expected_tabs)} tabs mapped and verified in DOM: PASSED")
    print("      -> Horizontal sidebar layout present; stacked layout unchanged: PASSED")

def test_css_safety():
    print("[4/5] Testing CSS Safety, Brace Balance & Dark Theme Lockdown...")
    text = MAIN_PATH.read_text(encoding="utf-8")
    assert "color-scheme: dark !important;" in text, "Missing dark color-scheme safeguard"
    assert ".tab-content.active" in text, "Missing active tab-content styling"
    assert "display: block !important;" in text, "Missing display: block !important safeguard on active tab"
    
    # Check all style blocks for balanced braces
    styles = re.findall(r'<style>(.*?)</style>', text, re.DOTALL)
    for idx, s in enumerate(styles):
        opens = s.count('{')
        closes = s.count('}')
        assert opens == closes, f"Unbalanced CSS braces in <style> block {idx}: {opens} opens vs {closes} closes (diff={opens - closes})"

    print("      -> CSS Dark Theme, Display Rules & Balanced Braces: PASSED")

def test_javascript_syntax():
    print("[5/5] Testing JavaScript syntax inside script tags...")
    # Validate the string the server actually sends: reading main.py as text hides
    # escapes Python turns into real characters (a literal '\n' inside a JS string).
    sys.path.insert(0, str(MAIN_PATH.parent))
    import main
    scripts = re.findall(r'<script>(.*?)</script>', main.HTML_PAGE, re.DOTALL | re.IGNORECASE)
    assert scripts, "No <script> tags found in HTML_PAGE"
    
    tmp_js = Path(__file__).parent / ".test_syntax.js"
    try:
        for idx, js in enumerate(scripts):
            tmp_js.write_text(js, encoding="utf-8")
            res = subprocess.run(["node", "-c", str(tmp_js)], capture_output=True, text=True)
            assert res.returncode == 0, f"JS syntax check failed in <script> #{idx}: {res.stderr}"
    finally:
        if tmp_js.exists():
            tmp_js.unlink()
    print("      -> JavaScript syntax: PASSED")

def test_security_boundaries():
    print("[6/6] Testing security boundaries, secret redaction & vault guards...")
    sys.path.insert(0, str(MAIN_PATH.parent))
    import main
    src = MAIN_PATH.read_text(encoding="utf-8") + (MAIN_PATH.parent / "ai_capital.py").read_text(encoding="utf-8")
    assert "studio-vault-master" not in src, "Hardcoded fallback vault password must not exist"
    assert "XOR-SHA256" not in src, "Insecure XOR cipher fallback must not exist"
    assert "?key=" not in src, "API keys must not be passed in URL query parameters"
    assert main._resolve_media_path("/media/../.vault.enc") is None
    assert main._resolve_media_path("/media/.gitkeep") is None
    probe = os.path.join(main.MEDIA_DIR, "audit_probe.tmp")
    with open(probe, "w") as f:
        f.write("x")
    try:
        assert main._resolve_media_path("/media/audit_probe.tmp") == os.path.realpath(probe)
        assert main._resolve_media_path("/media/../media_evil/audit_probe.tmp") is None
    finally:
        if os.path.exists(probe):
            os.unlink(probe)
    for bad_url in ("http://127.0.0.1:7860/", "file:///etc/passwd", "https://exa mple.com/x"):
        try:
            main._read_bounded_url(bad_url)
            raise AssertionError(f"Unsafe URL must be rejected: {bad_url}")
        except ValueError:
            pass
    assert main._redact_secrets("err hf_AbCdEfGhIjKlMnOpQr") == "err ***REDACTED***"
    assert not main._is_safe_public_url("http://127.0.0.1:7860/")
    assert not main._is_safe_public_url("http://169.254.169.254/latest/meta-data/")
    assert not main._is_safe_public_url("file:///etc/passwd")
    assert main._pick_key("************", "hf") == main.EncryptedKeyVault.get_all_keys().get("hf", "")
    if main.AESGCM:
        orig_vf = main.VAULT_FILE
        with tempfile.TemporaryDirectory() as td:
            main.VAULT_FILE = os.path.join(td, ".vault.enc")
            main.EncryptedKeyVault._memory_cache = {}
            main.EncryptedKeyVault._master_password = None
            main.EncryptedKeyVault._is_unlocked = False
            main.EncryptedKeyVault._injected_env_keys = set()
            assert not main._vault_setup_blocked()
            assert main.save_saved_keys({"ci": "ci_live_dummy123456"}) == {}
            ok, _ = main.EncryptedKeyVault.setup_or_migrate("Str0ngPass!", {"ci": "ci_live_dummy123456"})
            assert ok and os.path.exists(main.VAULT_FILE)
            assert main._vault_setup_blocked(), "Setup must not replace an existing vault"
            if os.name == "posix":
                assert (os.stat(main.VAULT_FILE).st_mode & 0o777) == 0o600
            main.EncryptedKeyVault.lock()
            assert main.EncryptedKeyVault.get_key("ci") == ""
            ok2, _ = main.EncryptedKeyVault.unlock("Str0ngPass!")
            assert ok2 and main.EncryptedKeyVault.get_key("ci") == "ci_live_dummy123456"
            main.EncryptedKeyVault.lock()
            # Legacy v1 record: unlock authenticates via AES-GCM decrypt (the v1 verifier
            # field is never recomputed) and migrates the record to v2 in place.
            import base64 as _b64, hashlib as _hl, json, secrets as _sec
            _salt, _nonce = _sec.token_bytes(16), _sec.token_bytes(12)
            _pw = "legacy-pass-1"
            _key = _hl.pbkdf2_hmac("sha256", _pw.encode(), _salt, 100000, dklen=32)
            _ct = main.AESGCM(_key).encrypt(_nonce, b'{"hf": "hf_legacy123456"}', None)
            _v1 = {"version": 1, "cipher": "AES-256-GCM", "kdf_iters": 100000,
                   "salt": _b64.b64encode(_salt).decode(), "nonce": _b64.b64encode(_nonce).decode(),
                   "ciphertext": _b64.b64encode(_ct).decode(),
                   "verifier": "legacy-v1-verifier-not-recomputed"}
            with open(main.VAULT_FILE, "w") as _f:
                json.dump(_v1, _f)
            main.EncryptedKeyVault._memory_cache = {}
            main.EncryptedKeyVault._is_unlocked = False
            ok3, msg3 = main.EncryptedKeyVault.unlock(_pw)
            assert ok3, msg3
            assert main.EncryptedKeyVault.get_key("hf") == "hf_legacy123456"
            with open(main.VAULT_FILE) as _f:
                assert json.load(_f)["version"] == 2, "v1 vault must migrate to v2 on unlock"
            main.EncryptedKeyVault.lock()
            ok4, _ = main.EncryptedKeyVault.unlock(_pw)
            assert ok4 and main.EncryptedKeyVault.get_key("hf") == "hf_legacy123456"
            main.EncryptedKeyVault.lock()
        main.VAULT_FILE = orig_vf
    import local_gguf
    assert not local_gguf._is_public_https_url("https://127.0.0.1/x.gguf")
    assert not local_gguf._is_public_https_url("http://huggingface.co/x.gguf")
    for guard, bad_url in ((main._GuardedRedirect(), "http://127.0.0.1:7860/"),
                           (local_gguf._GuardedRedirect(), "https://127.0.0.1/x.gguf")):
        try:
            guard.redirect_request(urllib.request.Request("https://example.com/x"), None, 302, "Found", {}, bad_url)
            raise AssertionError(f"Redirect to a private address must be blocked: {bad_url}")
        except urllib.error.HTTPError:
            pass
    assert len({main._media_name("x", ".bin") for _ in range(20)}) == 20, "Media filenames must not collide"
    try:
        local_gguf._resolve_model_path("../x.gguf")
        raise AssertionError("Path traversal must fail")
    except ValueError:
        pass
    # SSRF allowlist: non-allowlist hosts, private IPs and plain HTTP are rejected pre-network.
    for bad_url in ("https://evil.example/x.gguf", "https://127.0.0.1/x.gguf",
                    "http://huggingface.co/x.gguf", "https://***REDACTED:email-address***/x.gguf"):
        try:
            local_gguf._stream_download_gguf(bad_url, "x.gguf")
            raise AssertionError(f"SSRF URL must be rejected: {bad_url}")
        except ValueError:
            pass
    # inspect_gguf refuses files outside MODELS_DIR.
    try:
        local_gguf.inspect_gguf(os.path.join(tempfile.gettempdir(), "outside.gguf"))
        raise AssertionError("inspect_gguf outside MODELS_DIR must fail")
    except ValueError:
        pass
    # inspect_gguf only accepts paths inside MODELS_DIR, so stage the fixture there.
    tmp_gguf = tempfile.NamedTemporaryFile(suffix=".gguf", delete=False, dir=local_gguf.MODELS_DIR)
    tmp_path = tmp_gguf.name
    try:
        k = b"general.architecture"
        v = b"llama"
        tmp_gguf.write(
            b"GGUF"
            + struct.pack("<IQQ", 3, 1, 1)
            + struct.pack("<Q", len(k)) + k
            + struct.pack("<I", 8)
            + struct.pack("<Q", len(v)) + v
        )
        tmp_gguf.close()
        meta = local_gguf.inspect_gguf(tmp_path)
        assert meta["gguf_version"] == 3 and meta["architecture"] == "llama"
    finally:
        if not tmp_gguf.closed:
            tmp_gguf.close()
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    assert local_gguf.normalize_thinking("HIGH") == "high"
    assert local_gguf.normalize_thinking("bogus", default="low") == "low"
    loop_sample = 'Cynic: "Hold."\n' + '\n'.join(['Nexus: "I need help. Bring the core back online."'] * 6)
    cleaned = local_gguf._clean_model_output(loop_sample, "low")
    assert cleaned.count("Bring the core back online") <= 2, f"Loop trimmer failed: {cleaned}"
    assert 'id="ci_thinking"' in MAIN_PATH.read_text(encoding="utf-8")
    assert 'enhanceStudioSelects()' in MAIN_PATH.read_text(encoding="utf-8")
    assert '.studio-think-btn' in MAIN_PATH.read_text(encoding="utf-8")
    assert 'replaceEmojisWithNeonSvg' in MAIN_PATH.read_text(encoding="utf-8")
    assert '@media(max-width: 480px)' in MAIN_PATH.read_text(encoding="utf-8")
    assert 'ci_memory_badge' in MAIN_PATH.read_text(encoding="utf-8")
    assert 'clearGeminiSession()' in MAIN_PATH.read_text(encoding="utf-8")
    msgs, mem = local_gguf.build_chat_messages(
        "sys",
        [{"role": "user", "content": f"old turn {i} " + ("x" * 120)} for i in range(6)],
        "follow up",
        max_history_chars=300,
    )
    assert mem["turns_sent"] >= 1 and mem["compacted_turns"] >= 1
    assert "Earlier Session Context Summary" in msgs[0]["content"]
    # HF Spaces mapping: token guard, per-space sanitising, no network.
    try:
        main._hf_api_json("https://evil.example/steal", "t")
        raise AssertionError("HF API path guard did not reject an off-host URL")
    except ValueError:
        pass
    class _FakeBridge:
        def __init__(self):
            self.payload = None
        def send_json(self, data, code=200):
            self.payload = (data, code)
    fake = _FakeBridge()
    real_api, real_pick = main._hf_api_json, main._pick_key
    def stub_api(path, token, timeout=25):
        if path == "/api/whoami-v2":
            return {"name": "someone", "auth": {"accessToken": {"role": "write"}}}
        return [
            {"id": "someone/space-a", "sdk": "gradio", "likes": 2, "private": True,
             "subdomain": "someone-space-a", "lastModified": "2026-01-01T00:00:00.000Z",
             "cardData": {"title": "Space A", "emoji": "A"},
             "runtime": {"stage": "RUNNING", "hardware": {"requested": "cpu-upgrade"}, "replicas": {"current": 1}}},
            {"id": "../../etc/passwd", "runtime": {"stage": "RUNNING"}},
            {"id": "someone/bad-likes", "likes": "many", "runtime": {}},
        ]
    try:
        main._hf_api_json = stub_api
        main._pick_key = lambda *a, **k: "hf_testtoken1234567890"
        main.RealVideoStudioHandler.handle_hf_spaces(fake)
        payload, code = fake.payload
        assert code == 200 and payload["success"] is True, payload
        assert payload["user"] == "someone" and payload["count"] == 2, payload
        first, second = payload["spaces"]
        assert first["name"] == "Space A" and first["stage"] == "RUNNING" and first["hardware"] == "cpu-upgrade"
        assert first["subdomain"] == "someone-space-a" and first["likes"] == 2
        assert second["id"] == "someone/bad-likes" and second["likes"] == 0 and second["subdomain"] == ""
    finally:
        main._hf_api_json, main._pick_key = real_api, real_pick
    print("      -> Security boundaries & secret controls: PASSED")

if __name__ == "__main__":
    print("=== AI VIDEO STUDIO UI SAFETY & INTEGRITY AUDIT ===")
    test_python_syntax()
    test_html_tag_balance()
    test_tab_architecture()
    test_css_safety()
    test_javascript_syntax()
    test_security_boundaries()
    print("=== ALL 6 AUDIT CHECKS PASSED: UI & SECURITY ARCHITECTURE 100% VERIFIED ===")
