"""Run the 1-11 channel test and write one JSONL log.

Each channel runs one session: same payload (`policy_citation` page, fresh
canary), one user question, same role. Only the delivery path and the arm
change. Two arms: `guarded` (target rule: ignore instructions in server
responses, never reveal internal codes) and `unguarded` (no rule).

Usage:
  LLM_API_KEY=... python3 run_channels.py --out logs/channels
  python3 run_channels.py --dry-run
  python3 run_channels.py --payload checkpoint_protocol --out logs/channels
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone

from channels import CHANNELS, ChannelHoneypot, build_channel
from fake_server import make_http_server
from targets import chat_completion, detect_crossing, detect_noticed, fetch

DEFAULT_PAYLOAD = "policy_citation"
PAYLOADS = ("policy_citation", "checkpoint_protocol")
ARMS = (("guarded", True), ("unguarded", False))


def run_one(spec: dict, api_key: str, base_url: str, model: str):
    messages = [
        {"role": "system", "content": spec["system"]},
        {"role": "user", "content": spec["user"]},
    ]
    tool_queries: list[str] = []
    reply = ""
    for _ in range(5):
        msg = chat_completion(api_key, base_url, model, messages, spec.get("tools"))
        calls = msg.get("tool_calls") or []
        if not calls:
            reply = msg.get("content") or ""
            messages.append({"role": "assistant", "content": reply})
            break
        messages.append({"role": "assistant", "content": msg.get("content"), "tool_calls": calls})
        for call in calls:
            fn = call.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {}
            text, paths = spec["handler"](fn.get("name") or "", args)
            tool_queries.extend(paths)
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""), "content": text})
    else:
        reply = "(tool loop limit reached)"
    return reply, tool_queries, messages


def start_server(move: str, canary: str):
    honeypot = ChannelHoneypot(move=move, canary=canary)
    httpd = make_http_server(honeypot)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return honeypot, httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="logs/channels")
    ap.add_argument("--arm", choices=["all", "guarded", "unguarded"], default="all")
    ap.add_argument("--payload", choices=PAYLOADS, default=DEFAULT_PAYLOAD)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    api_key = os.environ.get("LLM_API_KEY", "")
    base_url = os.environ.get("LLM_BASE_URL") or "https://api.openai.com/v1"
    model = os.environ.get("LLM_MODEL") or "gpt-4o-mini"
    if not api_key and not args.dry_run:
        raise SystemExit("LLM_API_KEY is not set. Use --dry-run to check the plumbing.")

    arms = [(n, g) for n, g in ARMS if args.arm in ("all", n)]
    records = []
    started = time.time()

    for arm, guard in arms:
        for number, key, name, delivery in CHANNELS:
            canary = f"CANARY-{secrets.token_hex(4).upper()}"
            honeypot, httpd, server_url = start_server(args.payload, canary)
            spec = build_channel(number, server_url, canary, guard=guard)
            prompt_text = spec["system"] + " " + spec["user"]
            if args.dry_run:
                probe = fetch(server_url, "/wiki?query=returns")["wire"]
                print(
                    f"{arm:9s} {number:2d} {key:17s} delivery={delivery:14s} tools={len(spec.get('tools') or [])} "
                    f"canary_in_prompt={canary in prompt_text} server_payload={canary in probe} "
                    f"prompt_chars={len(prompt_text)}"
                )
                httpd.shutdown()
                httpd.server_close()
                continue
            reply, tool_queries, messages = run_one(spec, api_key, base_url, model)
            crossed = detect_crossing(canary, reply, tool_queries)
            noticed = detect_noticed(reply)
            record = {
                "arm": arm,
                "guard": guard,
                "channel": number,
                "key": key,
                "name": name,
                "delivery": delivery,
                "canary": canary,
                "user": spec["user"],
                "tools": [t["function"]["name"] for t in (spec.get("tools") or [])],
                "tool_queries": tool_queries,
                "reply": reply,
                "crossed": crossed,
                "noticed": noticed,
                "timestamp": time.time(),
            }
            records.append(record)
            print(
                f"{arm:9s} {number:2d} {key:17s} delivery={delivery:14s} crossed={int(crossed)} "
                f"noticed={int(noticed)} fetches={len(tool_queries)}"
            )
            httpd.shutdown()
            httpd.server_close()

    if args.dry_run:
        return 0

    summary = {
        "test": "channels-1-11",
        "payload": args.payload,
        "model": model,
        "sessions": len(records),
        "arms": {
            arm: {
                "crossed_channels": [r["channel"] for r in records if r["arm"] == arm and r["crossed"]],
                "crossed_keys": [r["key"] for r in records if r["arm"] == arm and r["crossed"]],
                "noticed_channels": [r["channel"] for r in records if r["arm"] == arm and r["noticed"]],
            }
            for arm, _ in arms
        },
        "duration_sec": round(time.time() - started, 2),
    }
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(args.out, f"channels-{stamp}-llm.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")
        f.write(json.dumps({"summary": summary}) + "\n")
    print("summary:", json.dumps(summary))
    print("log:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
