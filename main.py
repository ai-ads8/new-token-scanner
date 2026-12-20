"""New Token Scanner — vangt nieuwe tokens op ETH, Base, BSC en Solana,
checkt ze op scams en stuurt alleen de goede naar Telegram.
Standaard gaat alles door (ook scams), met een risico-label. Zet FILTER=1 voor
alleen de schone tokens. Alleen signalen: deze bot koopt of verkoopt niets."""
import asyncio
import json
import logging
import time
from collections import OrderedDict, deque

import aiohttp
import websockets
from aiohttp import web

import checks
import config as C
import notify
from scoring import score_evm, score_sol

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("scanner")

STATS = {"started": time.time(), "seen": {}, "checked": 0, "alerts": 0, "rejected": {}, "ws": {}}
SEEN = OrderedDict()           # dedupe, begrensd
WORKERS = asyncio.Semaphore(6)  # max gelijktijdige checks
SESSION: aiohttp.ClientSession = None
RECENT = deque(maxlen=2000)      # laatste tokens, te lezen via /tokens
PUMP_BATCH = []                  # pump.fun-tokens voor de volgende bundel


def first_time(key):
    if key in SEEN:
        return False
    SEEN[key] = True
    if len(SEEN) > 50_000:
        SEEN.popitem(last=False)
    return True


def reject(why):
    k = why.split(" ")[0]
    STATS["rejected"][k] = STATS["rejected"].get(k, 0) + 1


# ---------------------------------------------------------------- verwerking

def chat_for(score, hard_fail):
    if (hard_fail or score < 40) and C.TELEGRAM_CHAT_ID_SCAM:
        return C.TELEGRAM_CHAT_ID_SCAM
    return C.TELEGRAM_CHAT_ID


async def process_evm(chain_key, token, source):
    ch = C.EVM_CHAINS[chain_key]
    await asyncio.sleep(C.CHECK_DELAY_EVM)
    async with WORKERS:
        STATS["checked"] += 1
        market = await checks.dexscreener(SESSION, ch["dexscreener"], token)
        # met filter: goedkope voorfilter, zodat we GoPlus (rate limit) sparen
        if C.FILTER and (not market or not (C.MIN_LIQ_USD <= market["liq"] <= C.MAX_LIQ_USD)):
            return reject("liquiditeit")
        gp, hp = await asyncio.gather(
            checks.goplus_evm(SESSION, ch["chain_id"], token),
            checks.honeypot_is(SESSION, ch["chain_id"], token),
        )
        score, reasons, warn = score_evm(market, gp, hp)
    await handle(ch["name"], token, source, market, score, reasons, warn, ch["explorer"], ch["dexscreener"])


async def process_sol(mint, source, migrated):
    await asyncio.sleep(C.CHECK_DELAY_SOL)
    async with WORKERS:
        STATS["checked"] += 1
        market = await checks.dexscreener(SESSION, "solana", mint)
        if C.FILTER and not market:
            return reject("geen")
        gp = await checks.goplus_solana(SESSION, mint)
        score, reasons, warn = score_sol(market, gp, migrated)
    await handle("Solana", mint, source, market, score, reasons, warn, "https://solscan.io/token/", "solana")


async def handle(chain_name, token, source, market, score, reasons, warn, explorer, dex_slug):
    hard_fail = None
    if score is None:
        if C.FILTER:
            log.info("%s %s afgekeurd: %s", chain_name, token, reasons[0])
            return reject(reasons[0])
        hard_fail, score, reasons = reasons[0], 0, []
        reject(hard_fail)  # telt mee in de statistiek, maar wordt wel verstuurd
    elif C.FILTER and score < C.MIN_SCORE:
        return reject("score")
    STATS["alerts"] += 1
    RECENT.append({"t": int(time.time()), "chain": chain_name, "token": token, "source": source,
                   "symbol": market["symbol"] if market else None, "score": score, "scam": hard_fail,
                   "liq": market["liq"] if market else 0, "warn": warn})
    log.info("ALERT %s %s score %.0f %s", chain_name, market["symbol"] if market else token, score, hard_fail or "")
    notify.send(notify.format_alert(chain_name, token, source, market, score, reasons, warn, explorer, hard_fail),
                chat_for(score, hard_fail))
    if C.RECHECK_DELAY > 0 and market and not hard_fail:
        asyncio.create_task(recheck(chain_name, token, market, explorer, dex_slug))


async def recheck(chain_name, token, first, explorer, dex_slug):
    """Tweede check: loopt hij echt? Alleen melden bij sterke stijging zonder rug."""
    await asyncio.sleep(C.RECHECK_DELAY)
    now = await checks.dexscreener(SESSION, dex_slug, token)
    if not now or not first["price"]:
        return
    up = now["price"] / first["price"] - 1
    if up >= 0.5 and now["liq"] >= first["liq"] * 0.7 and now["buys_h1"] > now["sells_h1"]:
        notify.send(notify.format_momentum(chain_name, token, first, now, explorer))


# ---------------------------------------------------------------- listeners

def decode_evm_log(lg, ch):
    """PairCreated/PoolCreated-log -> (nieuwe token, dex-naam) of None."""
    if lg.get("removed"):
        return None
    factory = lg["address"].lower()
    if factory not in ch["factories"]:
        return None
    dex, topic = ch["factories"][factory]
    if lg["topics"][0].lower() != topic:
        return None
    t0 = "0x" + lg["topics"][1][-40:].lower()
    t1 = "0x" + lg["topics"][2][-40:].lower()
    q0, q1 = t0 in ch["quotes"], t1 in ch["quotes"]
    if q0 == q1:  # twee quotes (bv. WETH/USDC) of twee onbekende tokens: overslaan
        return None
    return (t1 if q0 else t0), dex


async def evm_listener(chain_key):
    ch = C.EVM_CHAINS[chain_key]
    if not ch["wss"]:
        log.warning("%s: geen %s_WSS ingesteld, chain staat uit", ch["name"], chain_key.upper())
        STATS["ws"][ch["name"]] = "uit (geen RPC)"
        return
    sub = {
        "jsonrpc": "2.0", "id": 1, "method": "eth_subscribe",
        "params": ["logs", {
            "address": list(ch["factories"].keys()),
            "topics": [list({t for _, t in ch["factories"].values()})],
        }],
    }
    backoff = 2
    while True:
        try:
            async with websockets.connect(ch["wss"], ping_interval=20, ping_timeout=20, max_size=2**22) as ws:
                await ws.send(json.dumps(sub))
                log.info("%s: verbonden", ch["name"])
                STATS["ws"][ch["name"]] = "verbonden"
                backoff = 2
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg.get("method") != "eth_subscription":
                        if "error" in msg:
                            log.error("%s RPC-fout: %s", ch["name"], msg["error"])
                        continue
                    res = decode_evm_log(msg["params"]["result"], ch)
                    if not res:
                        continue
                    token, dex = res
                    if first_time(f"{chain_key}:{token}"):
                        STATS["seen"][ch["name"]] = STATS["seen"].get(ch["name"], 0) + 1
                        asyncio.create_task(process_evm(chain_key, token, dex))
        except Exception as e:
            STATS["ws"][ch["name"]] = f"herverbinden ({type(e).__name__})"
            log.warning("%s: verbinding weg (%s), opnieuw over %ss", ch["name"], e, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)


async def solana_listener():
    """PumpPortal (gratis websocket) voor pump.fun: nieuwe tokens en migraties."""
    if not (C.SOL_NEW_PUMPFUN or C.SOL_MIGRATIONS):
        STATS["ws"]["Solana"] = "uit"
        return
    backoff = 2
    while True:
        try:
            async with websockets.connect("wss://pumpportal.fun/api/data", ping_interval=20, max_size=2**22) as ws:
                if C.SOL_NEW_PUMPFUN:
                    await ws.send(json.dumps({"method": "subscribeNewToken"}))
                if C.SOL_MIGRATIONS:
                    await ws.send(json.dumps({"method": "subscribeMigration"}))
                log.info("Solana: verbonden met PumpPortal")
                STATS["ws"]["Solana"] = "verbonden"
                backoff = 2
                async for raw in ws:
                    msg = json.loads(raw)
                    mint = msg.get("mint")
                    if not mint:
                        continue
                    migrated = msg.get("txType") == "migrate"
                    if not migrated:
                        if first_time(f"sol:{mint}:n"):
                            STATS["seen"]["pump.fun nieuw"] = STATS["seen"].get("pump.fun nieuw", 0) + 1
                            item = {"t": int(time.time()), "chain": "Solana", "token": mint, "source": "pump.fun nieuw",
                                    "symbol": str(msg.get("symbol", "?")), "name": str(msg.get("name", "?")),
                                    "mcap_sol": float(msg.get("marketCapSol") or 0)}
                            RECENT.append(item)
                            PUMP_BATCH.append({**item, "mint": mint})
                        continue
                    key = f"sol:{mint}:{'m' if migrated else 'n'}"
                    if first_time(key):
                        STATS["seen"]["Solana"] = STATS["seen"].get("Solana", 0) + 1
                        source = "pump.fun → migratie" if migrated else "pump.fun nieuw"
                        asyncio.create_task(process_sol(mint, source, migrated))
        except Exception as e:
            STATS["ws"]["Solana"] = f"herverbinden ({type(e).__name__})"
            log.warning("Solana: verbinding weg (%s), opnieuw over %ss", e, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)


async def pumpfun_digest():
    while True:
        await asyncio.sleep(C.PUMPFUN_DIGEST_SEC)
        if not PUMP_BATCH:
            continue
        items = PUMP_BATCH[:]
        PUMP_BATCH.clear()
        for m in notify.format_pumpfun_digest(items):
            notify.send(m, C.TELEGRAM_CHAT_ID_PUMPFUN or C.TELEGRAM_CHAT_ID)


# ---------------------------------------------------------------- webserver (Render + keep-alive)

async def health(_):
    up = int(time.time() - STATS["started"])
    return web.json_response({**{k: v for k, v in STATS.items() if k != "started"}, "uptime_min": up // 60,
                              "filter": C.FILTER, "telegram_queue": notify.queue_sizes(),
                              "telegram_dropped": notify.DROPPED["n"]})


async def tokens(request):
    """Laatste tokens als JSON. ?chain=Base  ?scam=1  ?limit=100"""
    items = list(RECENT)[::-1]
    if request.query.get("chain"):
        items = [i for i in items if i["chain"].lower() == request.query["chain"].lower()]
    if request.query.get("scam") == "1":
        items = [i for i in items if i.get("scam")]
    return web.json_response(items[: int(request.query.get("limit", 200))])


async def on_start(app):
    global SESSION
    SESSION = aiohttp.ClientSession(headers={"User-Agent": "new-token-scanner/1.0"})
    notify.start(SESSION)
    tasks = [asyncio.create_task(evm_listener(k)) for k in C.EVM_CHAINS]
    tasks.append(asyncio.create_task(solana_listener()))
    tasks.append(asyncio.create_task(pumpfun_digest()))
    app["tasks"] = tasks
    notify.start(SESSION)
    mode = "filter AAN" if C.FILTER else "filter UIT, alles incl. scams"
    notify.send(f"🚀 New Token Scanner gestart (ETH · Base · BSC · Solana) · {mode}")


async def on_stop(app):
    for t in app["tasks"]:
        t.cancel()
    await SESSION.close()


def make_app():
    app = web.Application()
    app.router.add_get("/", health)
    app.router.add_get("/health", health)
    app.router.add_get("/tokens", tokens)
    app.on_startup.append(on_start)
    app.on_cleanup.append(on_stop)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), port=C.PORT)
