#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Minimal block explorer for the Stratum Local signet lab.

Python standard library only. Reads everything from Bitcoin Core's JSON-RPC
(txindex enabled) and keeps a small in-memory index of coinbase data so it can
show who found which block: the payout address (with the lab wallet label,
e.g. cpu-01) and the printable tags of the coinbase scriptSig (/NerdMiner/,
/sl-swarm/, ...).
"""

import base64
import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

RPC_URL = os.environ.get("RPC_URL", "http://bitcoind:38332")
RPC_USER = os.environ.get("RPC_USER", "lab")
RPC_PASSWORD = os.environ.get("RPC_PASSWORD", "lab")
WALLET = os.environ.get("WALLET_NAME", "lab")
LISTEN_PORT = int(os.environ.get("EXPLORER_PORT", "3002"))
TITLE = os.environ.get("EXPLORER_TITLE", "Stratum Local signet lab")
RETARGET = 2016

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
ADDRESS = re.compile(r"^[a-zA-HJ-NP-Z0-9]{25,90}$")


class RPCError(Exception):
    pass


def rpc(method, *params, wallet=None):
    url = RPC_URL + (f"/wallet/{quote(wallet)}" if wallet else "")
    body = json.dumps({"jsonrpc": "1.0", "id": "explorer", "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    token = base64.b64encode(f"{RPC_USER}:{RPC_PASSWORD}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:  # Bitcoin Core returns 404/500 with a JSON error body
        try:
            data = json.loads(e.read())
        except ValueError:
            raise RPCError(f"HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise RPCError(str(e)) from None
    if data.get("error"):
        raise RPCError(data["error"].get("message", "rpc error"))
    return data["result"]


# ---------------------------------------------------------------------------
# Coinbase index
# ---------------------------------------------------------------------------
def printable_tags(script_hex):
    """Printable ASCII runs (>= 3 chars) of a coinbase scriptSig, after the
    BIP 34 height push (heights 1..16 are OP_1..OP_16, i.e. 'Q'..'`')."""
    raw = bytes.fromhex(script_hex)
    if raw and 1 <= raw[0] <= 75:
        raw = raw[1 + raw[0]:]
    elif raw and (raw[0] == 0 or 0x51 <= raw[0] <= 0x60):
        raw = raw[1:]
    tags = [m.decode() for m in re.findall(rb"[\x20-\x7e]{3,}", raw)]
    # sl-server prefixes miner data with "SL\xff" (a push header that keeps it sigop-free)
    return [t[2:] if t.startswith("SL") and len(t) > 2 else t for t in tags if t != "SL"]


def summarize(block):
    cb = block["tx"][0]
    payouts = []
    for out in cb["vout"]:
        if out["value"] > 0:
            spk = out["scriptPubKey"]
            payouts.append((spk.get("address") or spk.get("type", "?"), out["value"]))
    tags = printable_tags(cb["vin"][0].get("coinbase", ""))
    return {
        "height": block["height"],
        "hash": block["hash"],
        "time": block["time"],
        "ntx": block["nTx"],
        "size": block["size"],
        "difficulty": block["difficulty"],
        "tags": tags,
        "payouts": payouts,
        "reward": sum(v for _, v in payouts),
    }


class Index:
    def __init__(self):
        self.lock = threading.Lock()
        self.blocks = {}   # height -> summary
        self.labels = {}   # address -> wallet label ("" if none)
        self.error = None

    def label(self, address):
        with self.lock:
            if address in self.labels:
                return self.labels[address]
        label = ""
        try:
            info = rpc("getaddressinfo", address, wallet=WALLET)
            if info.get("labels"):
                label = info["labels"][0] if isinstance(info["labels"][0], str) else info["labels"][0].get("name", "")
        except RPCError:
            pass
        with self.lock:
            self.labels[address] = label
        return label

    def sync(self):
        tip = rpc("getblockcount")
        with self.lock:
            heights = sorted(self.blocks)
        # Reorg check: drop indexed blocks no longer on the active chain.
        while heights:
            h = heights[-1]
            if h <= tip and rpc("getblockhash", h) == self.blocks[h]["hash"]:
                break
            with self.lock:
                self.blocks.pop(h, None)
            heights.pop()
        start = heights[-1] + 1 if heights else 0
        for h in range(start, tip + 1):
            summary = summarize(rpc("getblock", rpc("getblockhash", h), 2))
            with self.lock:
                self.blocks[h] = summary

    def run(self):
        while True:
            try:
                self.sync()
                self.error = None
            except Exception as e:  # keep serving pages while the node restarts
                self.error = str(e)
            time.sleep(2)

    def latest(self, n, mined_only=False):
        with self.lock:
            heights = [h for h in sorted(self.blocks, reverse=True) if h > 0 or not mined_only][:n]
            return [self.blocks[h] for h in heights]

    def all(self):
        with self.lock:
            return [self.blocks[h] for h in sorted(self.blocks)]


INDEX = Index()


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------
def esc(v):
    return html.escape(str(v), quote=True)


def age(ts):
    d = max(0, int(time.time()) - int(ts))
    if d < 60:
        return f"{d} s"
    if d < 3600:
        return f"{d // 60} min"
    if d < 86400:
        return f"{d // 3600} h {d % 3600 // 60} min"
    return f"{d // 86400} d"


def fmt_hashrate(h):
    for unit, div in (("EH/s", 1e18), ("PH/s", 1e15), ("TH/s", 1e12), ("GH/s", 1e9), ("MH/s", 1e6), ("kH/s", 1e3)):
        if h >= div:
            return f"{h / div:.2f} {unit}"
    return f"{h:.0f} H/s"


def btc(v):
    return f"{v:.8f}".rstrip("0").rstrip(".") + " BTC"


def short(h, n=10):
    return f"{h[:n]}…{h[-6:]}"


def addr_link(address):
    if not ADDRESS.match(address):
        return esc(address)
    label = INDEX.label(address)
    lab = f' <span class="label">{esc(label)}</span>' if label else ""
    return f'<a href="/address/{esc(address)}" class="mono">{esc(short(address, 12))}</a>{lab}'


def miner_name(b):
    """Best human name for the finder of block b."""
    for address, _ in b["payouts"]:
        if ADDRESS.match(address):
            label = INDEX.label(address)
            if label:
                return label
    return " ".join(b["tags"]) or (b["payouts"][0][0] if b["payouts"] else "?")


CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d232b}
header{background:#1d232b;color:#fff;padding:12px 24px;display:flex;gap:24px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none;font-weight:600}
header form{margin-left:auto}
input{padding:6px 10px;border-radius:6px;border:1px solid #888;width:340px;max-width:60vw}
main{padding:20px 24px;max-width:1200px;margin:auto}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.card{background:#fff;border-radius:10px;padding:12px 16px;box-shadow:0 1px 3px rgba(0,0,0,.08);min-width:150px}
.card .k{font-size:12px;color:#5b6570;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:20px;font-weight:600;margin-top:4px}
table{border-collapse:collapse;width:100%;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08);margin-bottom:24px}
th,td{padding:7px 10px;border-bottom:1px solid #eceef1;text-align:left;font-size:14px;vertical-align:top}
th{background:#eef0f3;font-weight:600}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.label{background:#e3f2e8;color:#1b6b3a;border-radius:4px;padding:1px 6px;font-size:12px}
.tag{background:#e8eefc;color:#2546a0;border-radius:4px;padding:1px 6px;font-size:12px;margin-right:4px}
.bar{background:#3b6fd4;height:10px;border-radius:5px}
.err{background:#fdecea;color:#8a1c12;padding:10px;border-radius:8px;margin-bottom:16px}
h2{margin:8px 0 12px}
a{color:#2546a0}
.muted{color:#5b6570}
"""


def page(title, body, refresh=None):
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    err = f'<div class="err">Bitcoin Core unreachable: {esc(INDEX.error)}</div>' if INDEX.error else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}
<title>{esc(title)} · {esc(TITLE)}</title><style>{CSS}</style></head><body>
<header><a href="/">{esc(TITLE)}</a><a href="/miners">Miners</a>
<form action="/search"><input name="q" placeholder="height, block hash, txid or address"></form></header>
<main>{err}{body}</main></body></html>"""


def tags_html(tags):
    return "".join(f'<span class="tag">{esc(t)}</span>' for t in tags)


def blocks_table(blocks):
    rows = []
    for b in blocks:
        payout = "<br>".join(f"{addr_link(a)} {esc(btc(v))}" for a, v in b["payouts"]) or '<span class="muted">none</span>'
        rows.append(
            f'<tr><td><a href="/block/{b["height"]}">{b["height"]}</a></td><td>{age(b["time"])}</td>'
            f'<td>{b["ntx"]}</td><td>{b["size"]}</td><td>{b["difficulty"]:.6g}</td>'
            f"<td>{tags_html(b['tags'])}</td><td>{payout}</td></tr>"
        )
    return ("<table><tr><th>Height</th><th>Age</th><th>Txs</th><th>Size</th><th>Difficulty</th>"
            "<th>Coinbase tags</th><th>Paid to</th></tr>" + "".join(rows) + "</table>")


def leaderboard(blocks):
    counts = {}
    for b in blocks:
        name = miner_name(b)
        counts[name] = counts.get(name, 0) + 1
    total = sum(counts.values()) or 1
    rows = []
    for name, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        pct = 100.0 * n / total
        rows.append(f"<tr><td>{esc(name)}</td><td>{n}</td><td>{pct:.1f} %</td>"
                    f'<td style="width:40%"><div class="bar" style="width:{pct:.1f}%"></div></td></tr>')
    return "<table><tr><th>Miner</th><th>Blocks</th><th>Share</th><th></th></tr>" + "".join(rows) + "</table>"


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
def dashboard():
    info = rpc("getblockchaininfo")
    height = info["blocks"]
    mempool = rpc("getmempoolinfo")
    latest = INDEX.latest(30)
    # Block time and hashrate from mined blocks only: the signet genesis block
    # is from 2020 and would swamp any average that includes it.
    mined = INDEX.latest(30, mined_only=True)
    spacing, hashrate = "–", "–"
    if len(mined) >= 2:
        span = max(1, mined[0]["time"] - mined[-1]["time"])
        spacing = f"{span / (len(mined) - 1):.0f} s"
        work = sum(b["difficulty"] * 2 ** 32 for b in mined[:-1])
        hashrate = fmt_hashrate(work / span)
    next_retarget = (height // RETARGET + 1) * RETARGET
    cards = [
        ("Height", height),
        ("Difficulty", f"{info['difficulty']:.6g}"),
        ("Network hashrate", hashrate),
        ("Avg block time (30)", spacing),
        ("Next retarget", f"in {next_retarget - height} blocks"),
        ("Mempool", f"{mempool['size']} tx"),
    ]
    cards_html = "".join(f'<div class="card"><div class="k">{esc(k)}</div><div class="v">{esc(v)}</div></div>'
                         for k, v in cards)
    recent = INDEX.latest(500, mined_only=True)
    body = (f'<div class="cards">{cards_html}</div>'
            f"<h2>Who found the last {len(recent)} blocks</h2>{leaderboard(recent)}"
            f"<h2>Latest blocks</h2>{blocks_table(latest)}")
    return page("Dashboard", body, refresh=10)


def block_page(ref):
    block_hash = rpc("getblockhash", int(ref)) if ref.isdigit() else ref
    b = rpc("getblock", block_hash, 2)
    cb = b["tx"][0]
    script = cb["vin"][0].get("coinbase", "")
    fields = [
        ("Hash", b["hash"]), ("Previous", b.get("previousblockhash", "")),
        ("Time", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(b["time"])) + f" ({age(b['time'])} ago)"),
        ("Difficulty", f"{b['difficulty']:.8g}"), ("Bits", b["bits"]), ("Nonce", b["nonce"]),
        ("Version", hex(b["version"])), ("Merkle root", b["merkleroot"]),
        ("Size / weight", f"{b['size']} B / {b['weight']} WU"), ("Transactions", b["nTx"]),
        ("Confirmations", b["confirmations"]),
    ]
    nav = []
    if b["height"] > 0:
        nav.append(f'<a href="/block/{b["height"] - 1}">← {b["height"] - 1}</a>')
    if b.get("nextblockhash"):
        nav.append(f'<a href="/block/{b["height"] + 1}">{b["height"] + 1} →</a>')
    rows = "".join(f'<tr><th>{esc(k)}</th><td class="mono">{esc(v)}</td></tr>' for k, v in fields)
    outs = "".join(
        f"<tr><td>{o['n']}</td><td>{esc(btc(o['value']))}</td>"
        f"<td>{addr_link(o['scriptPubKey'].get('address', '')) if o['scriptPubKey'].get('address') else esc(o['scriptPubKey']['type'])}</td>"
        f"<td class=\"mono\">{esc(o['scriptPubKey']['hex'][:80])}</td></tr>"
        for o in cb["vout"])
    txs = "".join(f'<tr><td>{i}</td><td><a class="mono" href="/tx/{esc(t["txid"])}">{esc(t["txid"])}</a></td></tr>'
                  for i, t in enumerate(b["tx"]))
    body = (f"<h2>Block {b['height']}</h2><p>{' · '.join(nav)}</p><table>{rows}</table>"
            f"<h2>Coinbase</h2><table><tr><th>scriptSig</th><td class=\"mono\">{esc(script)}</td></tr>"
            f"<tr><th>Tags</th><td>{tags_html(printable_tags(script))}</td></tr></table>"
            f"<table><tr><th>#</th><th>Value</th><th>To</th><th>scriptPubKey</th></tr>{outs}</table>"
            f"<h2>Transactions</h2><table><tr><th>#</th><th>txid</th></tr>{txs}</table>")
    return page(f"Block {b['height']}", body)


def tx_page(txid):
    tx = rpc("getrawtransaction", txid, True)
    ins = []
    for i in tx["vin"]:
        if "coinbase" in i:
            ins.append(f'<tr><td colspan="2">coinbase <span class="mono">{esc(i["coinbase"])}</span></td></tr>')
        else:
            ins.append(f'<tr><td><a class="mono" href="/tx/{esc(i["txid"])}">{esc(short(i["txid"], 16))}</a>:{i["vout"]}</td><td></td></tr>')
    outs = "".join(
        f"<tr><td>{o['n']}</td><td>{esc(btc(o['value']))}</td>"
        f"<td>{addr_link(o['scriptPubKey']['address']) if o['scriptPubKey'].get('address') else esc(o['scriptPubKey']['type'])}</td></tr>"
        for o in tx["vout"])
    where = f'<a href="/block/{esc(tx["blockhash"])}">{esc(tx["blockhash"])}</a>' if tx.get("blockhash") else "mempool"
    body = (f"<h2>Transaction</h2><p class=\"mono\">{esc(txid)}</p><p>Block: {where} · "
            f"{tx.get('confirmations', 0)} confirmations · {tx['vsize']} vB</p>"
            f"<table><tr><th colspan=\"2\">Inputs</th></tr>{''.join(ins)}</table>"
            f"<table><tr><th>#</th><th>Value</th><th>To</th></tr>{outs}</table>")
    return page("Transaction", body)


def address_page(address):
    label = INDEX.label(address)
    found = [b for b in INDEX.all() if any(a == address for a, _ in b["payouts"])]
    mined = sum(v for b in found for a, v in b["payouts"] if a == address)
    head = f"<h2>Address</h2><p class=\"mono\">{esc(address)}</p>"
    if label:
        head += f'<p>Lab wallet label: <span class="label">{esc(label)}</span></p>'
    head += f"<p>{len(found)} block(s) found, {esc(btc(mined))} mined (coinbase outputs mature after 100 blocks).</p>"
    return page("Address", head + blocks_table(list(reversed(found))[:200]))


def miners_page():
    blocks = [b for b in INDEX.all() if b["height"] > 0]
    return page("Miners", f"<h2>All {len(blocks)} blocks by miner</h2>{leaderboard(blocks)}"
                          f"<h2>Last 1000 blocks</h2>{leaderboard(blocks[-1000:])}")


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "lab-explorer/0.1"

    def log_message(self, fmt, *args):
        pass

    def send(self, status, body, ctype="text/html; charset=utf-8", location=None):
        data = body.encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        parts = [p for p in url.path.split("/") if p]
        try:
            if not parts:
                return self.send(200, dashboard())
            if parts[0] == "block" and len(parts) == 2 and (parts[1].isdigit() or HEX64.match(parts[1])):
                return self.send(200, block_page(parts[1]))
            if parts[0] == "tx" and len(parts) == 2 and HEX64.match(parts[1]):
                return self.send(200, tx_page(parts[1]))
            if parts[0] == "address" and len(parts) == 2 and ADDRESS.match(parts[1]):
                return self.send(200, address_page(parts[1]))
            if parts == ["miners"]:
                return self.send(200, miners_page())
            if parts == ["search"]:
                q = (parse_qs(url.query).get("q") or [""])[0].strip()
                return self.send(302, "", location=self.resolve(q))
            if parts[:1] == ["api"] and len(parts) == 2:
                return self.api(parts[1], parse_qs(url.query))
            return self.send(404, page("Not found", "<h2>Not found</h2>"))
        except RPCError as e:
            return self.send(404, page("Error", f"<h2>Not found</h2><p>{esc(e)}</p>"))

    def resolve(self, q):
        if q.isdigit():
            return f"/block/{int(q)}"
        if HEX64.match(q):
            try:
                rpc("getblockheader", q)
                return f"/block/{q.lower()}"
            except RPCError:
                return f"/tx/{q.lower()}"
        if ADDRESS.match(q):
            return f"/address/{q}"
        return "/"

    def api(self, name, query):
        if name == "blocks":
            raw = (query.get("limit") or ["30"])[0]
            limit = max(1, min(1000, int(raw))) if raw.isdigit() else 30
            out = [dict(b, miner=miner_name(b)) for b in INDEX.latest(limit)]
        elif name == "miners":
            counts = {}
            for b in INDEX.all():
                if b["height"] > 0:
                    counts[miner_name(b)] = counts.get(miner_name(b), 0) + 1
            out = counts
        elif name == "summary":
            out = rpc("getblockchaininfo")
        else:
            return self.send(404, '{"error":"unknown endpoint"}', "application/json")
        return self.send(200, json.dumps(out, indent=1), "application/json")


def main():
    threading.Thread(target=INDEX.run, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    print(f"lab explorer on :{LISTEN_PORT}, Bitcoin Core at {RPC_URL}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
