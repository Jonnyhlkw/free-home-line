#!/usr/bin/env python3
"""VPNGate volunteer-pool screening (borrow-only daily pool).

Pipeline: fetch the public VPNGate list over HTTPS -> filter by country ->
dedupe by IP -> ip-api veto (hosting/proxy) -> rank by ping/speed.
Survivors are CANDIDATES only: run them through the same reputation gates
as residential exits (IPPure / Scamalytics / IP2Location / CF coefficient,
see README four-tier table) and a liveness test through the tunnel before
publishing into a subscription. Volunteer lines are borrow-only: daily
traffic yes, account login / registration never.

Usage:
  python3 vpngate_screen.py --country JP --limit 20
  python3 vpngate_screen.py --country JP,KR --no-ip-api   # offline ranking
"""
import argparse, csv, io, json, sys, urllib.request

LIST_URL = "https://www.vpngate.net/api/iphone/"

def fetch_list():
    req = urllib.request.Request(LIST_URL, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read().decode("utf-8", "replace")
    rows = [ln for ln in text.splitlines() if ln and not ln.startswith(("*", "#"))]
    if not rows:
        return []
    # first remaining line may be the header without '#'
    if rows[0].startswith("HostName"):
        header, rows = rows[0].split(","), rows[1:]
    else:
        header = ("HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,"
                  "NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,"
                  "Operator,Message,OpenVPN_ConfigData_Base64").split(",")
    out = []
    for row in csv.reader(io.StringIO("\n".join(rows))):
        if len(row) >= 7:
            out.append(dict(zip(header, row)))
    return out

def ip_api_veto(ip):
    """True = veto (hosting/proxy), False = pass, None = unknown."""
    url = f"http://ip-api.com/json/{ip}?fields=status,proxy,hosting,countryCode,isp,org,as"
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            d = json.load(r)
    except Exception:
        return None, {}
    if d.get("status") != "success":
        return None, d
    return bool(d.get("hosting") or d.get("proxy")), d

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--country", default="JP", help="comma list, e.g. JP,KR")
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--no-ip-api", action="store_true")
    a = ap.parse_args()
    countries = {c.strip().upper() for c in a.country.split(",")}
    seen, cands = set(), []
    for row in fetch_list():
        if row.get("CountryShort", "").upper() not in countries:
            continue
        ip = row.get("IP", "")
        if not ip or ip in seen:
            continue
        seen.add(ip)
        try:
            ping, speed = int(row.get("Ping") or 9999), int(row.get("Speed") or 0)
        except ValueError:
            ping, speed = 9999, 0
        cands.append({"ip": ip, "country": row["CountryShort"].upper(),
                      "ping_ms": ping, "speed_bps": speed,
                      "operator": row.get("Operator", "")})
    cands.sort(key=lambda c: (c["ping_ms"], -c["speed_bps"]))
    kept = []
    for c in cands:
        if len(kept) >= a.limit:
            break
        if a.no_ip_api:
            c["ip_api"] = "skipped"
        else:
            veto, info = ip_api_veto(c["ip"])
            c["ip_api"] = "veto" if veto else ("pass" if veto is False else "unknown")
            c["isp"] = info.get("isp", "")
            if veto:
                continue
        c["next"] = "reputation gates (IPPure/Scam/IP2/CF) + tunnel liveness, borrow-only"
        kept.append(c)
    json.dump(kept, sys.stdout, ensure_ascii=False, indent=1)
    print(f"\n# {len(kept)} candidates (borrow-only, not account-grade)", file=sys.stderr)

if __name__ == "__main__":
    main()
