"""Rebuild attack evidence from Zeek logs. Usage: python nare.py LOG_DIR [--truth truth.csv]"""
import argparse, csv, html, ipaddress, json, math, os, yaml
from datetime import datetime, timezone

# ---------- 1. Parse: Zeek TSV or JSON lines -> list of dicts ----------
def read_log(path):
    rows, fields = [], []
    if not os.path.exists(path):
        return rows
    with open(path, errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("{"):
                rows.append(json.loads(line))
            elif line and not line.startswith("#"):
                rows.append({k: v for k, v in zip(fields, line.split("\t")) if v not in ("-", "(empty)")})
    return rows

def load(folder):
    logs = {n: read_log(os.path.join(folder, n + ".log")) for n in ("conn", "dns", "http", "ssl", "files")}
    conns = {r["uid"]: r for r in logs["conn"]}
    for name, rows in logs.items():
        for r in rows:
            uids = r.get("uid") or r.get("conn_uids")
            if isinstance(uids, list):
                uids = uids[0] if uids else None
            r["uid"] = uids.split(",")[0] if uids else ""
            c = conns.get(r["uid"], {})
            r["src"] = r.get("id.orig_h") or c.get("id.orig_h", "?")
            r["dst"] = r.get("id.resp_h") or c.get("id.resp_h", "?")
            r["ts"] = float(r.get("ts", 0))
            r["log"] = name
    return logs

# ---------- 2. Detect: apply YAML rules ----------
def matches(value, op, target):
    if value is None:
        return False
    if op == "equals":   return str(value) == str(target)
    if op == "in":       return str(value) in map(str, target)
    if op == "gt":       return float(value) > target
    if op == "longer":   return len(str(value)) > target
    if op == "contains": return any(t in str(value) for t in target)
    if op == "is_ip":
        try:
            return bool(ipaddress.ip_address(str(value).rsplit(":", 1)[0]))
        except ValueError:
            return False
    raise ValueError("unknown op: " + op)

def detect(logs, rules):
    alerts = []
    for rule in rules:
        rows = logs[rule["log"]]
        if "distinct" in rule:  # threshold rule, e.g. one host probing many ports
            groups = {}
            for r in rows:
                groups.setdefault((r["src"], r["dst"]), []).append(r)
            hits = [g[0] for g in groups.values()
                    if len({x.get(rule["distinct"]) for x in g}) >= rule["min"]]
        else:
            hits = [r for r in rows if matches(r.get(rule["field"]), rule["op"], rule["value"])]
        for r in hits:
            detail = r.get(rule.get("show", "id.resp_p"), "")
            alerts.append({**{k: rule[k] for k in ("id", "name", "mitre")},
                           **{k: r[k] for k in ("ts", "uid", "src", "dst", "log")},
                           "detail": str(detail)})
    return sorted(alerts, key=lambda a: a["ts"])

# ---------- 3. Correlate: Hard, Strong, Uncertain ----------
def correlate(alerts, dns, window):
    links = []
    for i, a in enumerate(alerts):
        for j in range(i + 1, len(alerts)):
            b = alerts[j]
            if a["uid"] and a["uid"] == b["uid"]:
                links.append((i, j, "Hard", "same connection uid " + a["uid"]))
                continue
            if a["src"] != b["src"]:
                continue
            answer = None
            for d in dns:  # this client looked up an IP, then b contacted it
                ips = d.get("answers", [])
                if isinstance(ips, str):
                    ips = ips.split(",")
                if d["uid"] == a["uid"] and d["src"] == b["src"] and b["dst"] in ips and d["ts"] <= b["ts"]:
                    answer = d
            if answer:
                links.append((i, j, "Strong", f"DNS {answer.get('query')} -> {b['dst']}"))
            elif j == i + 1 and b["ts"] - a["ts"] <= window:
                links.append((i, j, "Uncertain", "same host, close in time"))
    return links

# ---------- 4. Report: one self-contained HTML page ----------
def graph(alerts):
    edges = sorted({(a["src"], a["dst"]) for a in alerts})
    hosts = sorted({h for e in edges for h in e})
    pos = {h: (350 + 230 * math.cos(2 * math.pi * i / len(hosts)),
               200 + 150 * math.sin(2 * math.pi * i / len(hosts))) for i, h in enumerate(hosts)}
    out = ['<svg viewBox="0 0 700 400" width="100%">']
    for s, d in edges:
        (x1, y1), (x2, y2) = pos[s], pos[d]
        out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="gray"/>')
    for h, (x, y) in pos.items():
        out.append(f'<circle cx="{x}" cy="{y}" r="8" fill="steelblue"/>'
                   f'<text x="{x}" y="{y-14}" text-anchor="middle" fill="currentColor">{html.escape(h)}</text>')
    return "".join(out) + "</svg>"

def table(head, rows):
    cells = lambda tag, r: "<tr>" + "".join(f"<{tag}>{html.escape(str(c))}</{tag}>" for c in r) + "</tr>"
    return "<table>" + cells("th", head) + "".join(cells("td", r) for r in rows) + "</table>"

def report(alerts, links, path):
    when = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    timeline = [(f"E{i+1}", when(a["ts"]), a["name"], a["mitre"], a["src"], a["dst"], a["detail"], f'{a["log"]}.log {a["uid"]}')
                for i, a in enumerate(alerts)]
    rel = [(f"E{i+1}", f"E{j+1}", tier, why) for i, j, tier, why in links]
    page = ('<meta charset="utf-8"><title>Evidence report</title><style>:root{color-scheme:light dark}'
            'body{font:14px system-ui;margin:2em}table{border-collapse:collapse;display:block;overflow-x:auto}'
            'td,th{border:1px solid gray;padding:4px 8px;text-align:left}</style>'
            '<h1>Evidence report</h1><p>Alerts mean suspicious behaviour, not proof of compromise.</p>'
            '<h2>Network graph</h2>' + graph(alerts) +
            '<h2>Timeline (UTC)</h2>' + table(["ID", "Time", "Alert", "MITRE", "Source", "Destination", "Detail", "Evidence"], timeline) +
            '<h2>Relationships</h2>' + table(["From", "To", "Tier", "Reason"], rel))
    open(path, "w", encoding="utf-8").write(page)

# ---------- 5. Evaluate against your ground truth ----------
def evaluate(alerts, truth_file):
    with open(truth_file) as f:
        truth = {(r["rule_id"], r["uid"]) for r in csv.DictReader(f)}
    found = {(a["id"], a["uid"]) for a in alerts}
    tp = len(found & truth)
    print(f"TP={tp} FP={len(found-truth)} FN={len(truth-found)}")
    print(f"precision={tp/len(found) if found else 0:.2f} recall={tp/len(truth) if truth else 0:.2f}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("logs")
    p.add_argument("--truth")
    p.add_argument("--rules", default=os.path.join(os.path.dirname(__file__) or ".", "rules.yaml"))
    p.add_argument("--window", type=float, default=60)
    args = p.parse_args()
    logs = load(args.logs)
    with open(args.rules) as f:
        alerts = detect(logs, yaml.safe_load(f))
    links = correlate(alerts, logs["dns"], args.window)
    report(alerts, links, "report.html")
    print(f"{len(alerts)} alerts, {len(links)} links -> report.html")
    if args.truth:
        evaluate(alerts, args.truth)
