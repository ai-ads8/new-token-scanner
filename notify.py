"""Telegram: per chat een wachtrij, zodat we binnen de rate limits blijven
(groepen ~20 berichten/min). Loopt de wachtrij vol, dan vallen de oudste weg."""
import asyncio
import html
import logging
import os

import config as C

log = logging.getLogger("telegram")
INTERVAL = float(os.getenv("TELEGRAM_MIN_INTERVAL", "3.1"))  # seconden tussen berichten per chat
MAX_QUEUE = 300
_queues = {}
_session = None
DROPPED = {"n": 0}


def start(session):
    global _session
    _session = session


def send(text, chat_id=None):
    chat_id = chat_id or C.TELEGRAM_CHAT_ID
    if not C.TELEGRAM_BOT_TOKEN or not chat_id:
        log.info("[geen Telegram ingesteld]\n%s", text)
        return
    q = _queues.get(chat_id)
    if q is None:
        q = _queues[chat_id] = asyncio.Queue()
        asyncio.create_task(_worker(chat_id, q))
    if q.qsize() >= MAX_QUEUE:
        q.get_nowait()
        DROPPED["n"] += 1
    q.put_nowait(text)


def queue_sizes():
    return {k[-4:]: q.qsize() for k, q in _queues.items()}


async def _worker(chat_id, q):
    while True:
        text = await q.get()
        for _ in range(3):
            try:
                async with _session.post(
                    f"https://api.telegram.org/bot{C.TELEGRAM_BOT_TOKEN}/sendMessage",
                    json={"chat_id": chat_id, "text": text[:4096], "parse_mode": "HTML",
                          "disable_web_page_preview": True},
                ) as r:
                    if r.status == 429:
                        wait = (await r.json()).get("parameters", {}).get("retry_after", 10)
                        await asyncio.sleep(wait + 1)
                        continue
                    if r.status != 200:
                        log.warning("Telegram %s: %s", r.status, await r.text())
                    break
            except Exception as e:
                log.warning("Telegram faalde: %s", e)
                await asyncio.sleep(5)
        await asyncio.sleep(INTERVAL)


def _usd(x):
    if x >= 1_000_000:
        return f"${x / 1_000_000:.2f}M"
    if x >= 1_000:
        return f"${x / 1_000:.1f}K"
    return f"${x:.0f}"


def verdict(score, hard_fail):
    if hard_fail:
        return "🔴", f"SCAM / ONVEILIG: {hard_fail}"
    if score >= 80:
        return "🟢", "geen grote rode vlaggen"
    if score >= 60:
        return "🟡", "let op"
    if score >= 40:
        return "🟠", "risicovol"
    return "🔴", "hoog risico"


def _code_line(src):
    if not src or not src.get("available"):
        return None
    if not src.get("verified"):
        return "📄 contract NIET geverifieerd (geen broncode)"
    pct = src.get("custom_pct")
    libs = ", ".join(src.get("libs") or []) or "geen bekende library"
    pct_txt = f"{pct:.0f}% eigen code" if pct is not None else "eigen code onbekend"
    line = f"📄 {pct_txt} · {libs}"
    if src.get("flags"):
        line += "\n🧩 " + " · ".join(src["flags"])
    return line


def format_alert(chain_name, token, source, market, score, reasons, warn, explorer, hard_fail=None, src=None, tvl=0):
    e = html.escape
    emoji, label = verdict(score, hard_fail)
    head = f"{e(market['symbol'])}</b> · {e(market['name'])}" if market else f"onbekend</b>"
    lines = [
        f"{emoji} <b>{head} · <b>{chain_name}</b>",
        f"<b>{e(label)}</b> · score {score:.0f}/100 · {e(source)}",
        "",
    ]
    if tvl:
        lines.append(f"🏦 geld/liquiditeit erin: {_usd(tvl)}")
    code = _code_line(src)
    if code:
        lines.append(e(code).replace("&#x27;", "'"))
    if market:
        lines += [
            f"💧 Liq {_usd(market['liq'])} · MC {_usd(market['mcap'])}",
            f"📊 5m: {market['buys_m5']} buys / {market['sells_m5']} sells · {market['chg_m5']:+.0f}%",
            f"📈 Vol 5m {_usd(market['vol_m5'])} · 1u {_usd(market['vol_h1'])}",
        ]
    else:
        lines.append("💧 nog geen markt-data (nog geen liquiditeit of nog niet geïndexeerd)")
    if reasons:
        lines.append("✅ " + e(" · ".join(reasons)))
    if warn:
        lines.append("⚠️ " + e(" · ".join(warn)))
    links = [f"<a href=\"{e(explorer + token)}\">Explorer</a>"]
    if market and market.get("url"):
        links.insert(0, f"<a href=\"{e(market['url'])}\">DexScreener</a>")
    # directe link naar de geverifieerde code (#code-tab) als die er is
    if src and src.get("verified") and "/token/" in explorer:
        code_url = explorer.replace("/token/", "/address/") + token + "#code"
        links.append(f"<a href=\"{e(code_url)}\">Code</a>")
    lines += ["", f"<code>{e(token)}</code>", " · ".join(links)]
    return "\n".join(lines)


def format_pumpfun_digest(items):
    """items: lijst dicts met name, symbol, mint, mcap_sol. Splitst in berichten < 4096 tekens."""
    e = html.escape
    msgs, cur = [], f"🆕 <b>{len(items)} nieuwe pump.fun-tokens</b>\n"
    for it in items:
        line = (f"\n<b>{e(it['symbol'][:12])}</b> {e(it['name'][:28])} · {it['mcap_sol']:.0f} SOL"
                f"\n<a href=\"https://pump.fun/coin/{e(it['mint'])}\">pump.fun</a> · <code>{e(it['mint'])}</code>\n")
        if len(cur) + len(line) > 3900:
            msgs.append(cur)
            cur = ""
        cur += line
    if cur:
        msgs.append(cur)
    return msgs


def format_momentum(chain_name, token, first, now, explorer):
    e = html.escape
    up = (now["price"] / first["price"] - 1) * 100 if first["price"] else 0
    return "\n".join([
        f"🔥 <b>Momentum: {e(now['symbol'])}</b> · {chain_name}",
        f"Prijs {up:+.0f}% sinds alert · Liq {_usd(first['liq'])} → {_usd(now['liq'])}",
        f"1u: {now['buys_h1']} buys / {now['sells_h1']} sells · Vol {_usd(now['vol_h1'])}",
        f"<code>{e(token)}</code>",
        f"<a href=\"{e(now['url'])}\">DexScreener</a> · <a href=\"{e(explorer + token)}\">Explorer</a>",
    ])
