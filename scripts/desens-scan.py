#!/usr/bin/env python3
"""去敏扫描（2026-12-17 百炼并入，机制提炼自 404jsh 去敏自查表，自实现）。

公开仓发版前扫：真实 IP（排除文档段/私网/回环）、UUID、疑似密钥、
自家域名与账号标识。零命中才许发；命中逐条裁决，误报加豁免注释
`desens-ok: 理由` 在同行。

用法: desens-scan.py <目录> [--json]
退出码: 0=零命中; 1=有命中待裁决
"""
import argparse, json, os, re, sys

PATTERNS = [
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("secret", re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    # 作者署名 @Jonnyhlkw 是公开身份不算泄密；自家域名/邮箱才拦
    ("own-domain", re.compile(r"jonnyhlkw\.us\.ci|tom25@muse|dvj2979|hj6098438", re.I)),
    ("relay-host", re.compile(r"(?i)(onrender\.com|deplexo\.com|vexlo\.cloud|unbroker\.cloud|aclclouds\.online|cloady\.io|moonbase\.host)")),
]
SAFE_IP = re.compile(r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|255\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1$|8\.8\.8\.8$)")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
TEXT_EXT = {".md", ".py", ".js", ".json", ".yaml", ".yml", ".toml", ".txt", ".sh", ".html", ".csv", ""}

def scan(root):
    hits = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            if fn == "desens-scan.py":  # 扫描器自身含模式串，不自报
                continue
            if os.path.splitext(fn)[1] not in TEXT_EXT:
                continue
            p = os.path.join(dp, fn)
            try:
                lines = open(p, encoding="utf-8", errors="strict").read().splitlines()
            except (UnicodeDecodeError, OSError):
                continue
            for i, line in enumerate(lines, 1):
                if "desens-ok:" in line:
                    continue
                for name, rx in PATTERNS:
                    for m in rx.finditer(line):
                        if name == "ipv4" and SAFE_IP.match(m.group()):
                            continue
                        if name == "uuid" and set(m.group().replace("-", "")) <= {"0", "x"}:
                            continue
                        hits.append({"file": os.path.relpath(p, root), "line": i,
                                     "kind": name, "match": m.group()[:60]})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    hits = scan(a.root)
    if a.json:
        print(json.dumps(hits, ensure_ascii=False, indent=1))
    else:
        for h in hits:
            print(f"{h['file']}:{h['line']} [{h['kind']}] {h['match']}")
        print(f"共 {len(hits)} 处命中" + ("，零命中可发" if not hits else "，逐条裁决后才许发"))
    return 1 if hits else 0

if __name__ == "__main__":
    sys.exit(main())
