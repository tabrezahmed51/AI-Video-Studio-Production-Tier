#!/usr/bin/env python3
"""CLI Tool to validate AI API keys without printing secrets."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from main import load_saved_keys, RealVideoStudioHandler

def mask(k):
    return "************" if k else "None"

def run_tests():
    keys = load_saved_keys()
    print("=" * 65 + "\n🔑 AI CREDENTIALS LIVE VALIDATION REPORT\n" + "=" * 65)
    class MockHandler(RealVideoStudioHandler):
        def __init__(self):
            self.res = {}
        def send_json(self, data, code=200):
            self.res = data

    h = MockHandler()
    h.handle_verify_keys(keys)
    data_results = h.res.get("results", h.res)
    key_map = {"Hugging Face Pro": "hf", "Google AI Studio": "google", "CheaperInference": "ci", "OpenRouter": "openrouter", "Groq": "groq"}
    for name, res in data_results.items():
        k = keys.get(key_map.get(name, ""), "")
        print(f"\nTesting: {name}\nKey Preview: {mask(k)}")
        icon = "✅" if res.get("valid") else ("⚪" if res.get("skipped") else "❌")
        print(f"  {icon} Status: {res.get('message')}")
    print("\n" + "=" * 65)

if __name__ == "__main__":
    run_tests()
