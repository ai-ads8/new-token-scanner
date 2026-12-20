"""Data ophalen over een nieuwe token: markt (DexScreener) en veiligheid (GoPlus, honeypot.is).
Alle API's zijn gratis en hebben geen key nodig."""
import asyncio
import logging

import aiohttp

log = logging.getLogger("checks")

DEAD = {
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
}

# Rate limits: GoPlus gratis ~30/min, DexScreener 300/min.
_goplus_lock = asyncio.Semaphore(2)
_dex_lock = asyncio.Semaphore(4)


async def _get_json(session, url, params=None, sem=None, retries=2):
    for attempt in range(retries + 1):
        try:
            if sem:
                async with sem:
                    async with session.get(url, params=params, timeout=aiohttp.ClientTimeout(total=15)) as r:
                        if r.status == 429:
                            raise RuntimeError("rate limited")
                        return await r.json(content_type=None)
            async with session.get(url, params=params, timeout=aiohttp.ClientTimeout(total=15)) as r:
                if r.status == 429:
                    raise RuntimeError("rate limited")
                return await r.json(content_type=None)
        except Exception as e:  # netwerkfout, timeout, rate limit
            if attempt == retries:
                log.debug("GET %s faalde: %s", url, e)
                return None
            await asyncio.sleep(2 * (attempt + 1))


def _f(x, default=0.0):
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


async def dexscreener(session, chain_slug, token):
    """Beste pair (meeste liquiditeit) voor deze token."""
    data = await _get_json(session, f"https://api.dexscreener.com/tokens/v1/{chain_slug}/{token}", sem=_dex_lock)
    if not isinstance(data, list) or not data:
        return None
    pair = max(data, key=lambda p: _f((p.get("liquidity") or {}).get("usd")))
    txns5 = (pair.get("txns") or {}).get("m5") or {}
    txns1h = (pair.get("txns") or {}).get("h1") or {}
    return {
        "name": (pair.get("baseToken") or {}).get("name", "?"),
        "symbol": (pair.get("baseToken") or {}).get("symbol", "?"),
        "liq": _f((pair.get("liquidity") or {}).get("usd")),
        "mcap": _f(pair.get("marketCap") or pair.get("fdv")),
        "vol_m5": _f((pair.get("volume") or {}).get("m5")),
        "vol_h1": _f((pair.get("volume") or {}).get("h1")),
        "buys_m5": int(txns5.get("buys") or 0),
        "sells_m5": int(txns5.get("sells") or 0),
        "buys_h1": int(txns1h.get("buys") or 0),
        "sells_h1": int(txns1h.get("sells") or 0),
        "chg_m5": _f((pair.get("priceChange") or {}).get("m5")),
        "chg_h1": _f((pair.get("priceChange") or {}).get("h1")),
        "price": _f(pair.get("priceUsd")),
        "dex": pair.get("dexId", "?"),
        "url": pair.get("url", ""),
        "pair": (pair.get("pairAddress") or "").lower(),
        "socials": bool((pair.get("info") or {}).get("socials") or (pair.get("info") or {}).get("websites")),
    }


async def goplus_evm(session, chain_id, token):
    data = await _get_json(
        session,
        f"https://api.gopluslabs.io/api/v1/token_security/{chain_id}",
        params={"contract_addresses": token},
        sem=_goplus_lock,
    )
    if not data or not isinstance(data.get("result"), dict):
        return None
    r = data["result"].get(token.lower())
    if not r:
        return None
    flag = lambda k: str(r.get(k, "0")) == "1"
    lp_holders = r.get("lp_holders") or []
    lp_locked = sum(
        _f(h.get("percent")) for h in lp_holders
        if str(h.get("is_locked")) == "1" or (h.get("address") or "").lower() in DEAD
    ) * 100
    lp_addrs = {(h.get("address") or "").lower() for h in lp_holders}
    holders = r.get("holders") or []
    top10 = sum(
        _f(h.get("percent")) for h in holders[:12]
        if (h.get("address") or "").lower() not in DEAD | lp_addrs and str(h.get("is_locked")) != "1"
    ) * 100
    owner = (r.get("owner_address") or "").lower()
    return {
        "honeypot": flag("is_honeypot"),
        "open_source": flag("is_open_source"),
        "proxy": flag("is_proxy"),
        "mintable": flag("is_mintable"),
        "take_back_ownership": flag("can_take_back_ownership"),
        "owner_change_balance": flag("owner_change_balance"),
        "hidden_owner": flag("hidden_owner"),
        "cannot_sell_all": flag("cannot_sell_all"),
        "slippage_modifiable": flag("slippage_modifiable"),
        "blacklist": flag("is_blacklisted"),
        "pausable": flag("transfer_pausable"),
        "trading_cooldown": flag("trading_cooldown"),
        "buy_tax": _f(r.get("buy_tax")) * 100,
        "sell_tax": _f(r.get("sell_tax")) * 100,
        "renounced": owner in DEAD or owner == "",
        "holders": int(_f(r.get("holder_count"))),
        "lp_locked_pct": min(lp_locked, 100),
        "top10_pct": top10,
        "creator_pct": _f(r.get("creator_percent")) * 100,
    }


async def honeypot_is(session, chain_id, token):
    """Simuleert echt een koop + verkoop. Tweede mening naast GoPlus."""
    data = await _get_json(
        session, "https://api.honeypot.is/v2/IsHoneypot", params={"address": token, "chainID": chain_id}
    )
    if not data:
        return None
    hp = data.get("honeypotResult") or {}
    sim = data.get("simulationResult") or {}
    return {
        "honeypot": bool(hp.get("isHoneypot")),
        "sim_ok": bool(data.get("simulationSuccess")),
        "buy_tax": _f(sim.get("buyTax")),
        "sell_tax": _f(sim.get("sellTax")),
    }


async def goplus_solana(session, mint):
    data = await _get_json(
        session,
        "https://api.gopluslabs.io/api/v1/solana/token_security",
        params={"contract_addresses": mint},
        sem=_goplus_lock,
    )
    if not data or not isinstance(data.get("result"), dict):
        return None
    r = data["result"].get(mint) or next(iter(data["result"].values()), None)
    if not r:
        return None
    status = lambda k: str((r.get(k) or {}).get("status", "0")) == "1"
    holders = r.get("holders") or []
    top10 = sum(_f(h.get("percent")) for h in holders[1:11]) * 100  # [0] is meestal de pool
    return {
        "mintable": status("mintable"),
        "freezable": status("freezable"),
        "closable": status("closable"),
        "balance_mutable": status("balance_mutable_authority"),
        "transfer_fee": bool((r.get("transfer_fee") or {}).get("current_fee_rate")),
        "holders": int(_f(r.get("holder_count"))),
        "top10_pct": top10,
    }


_price_cache = {}


def wss_to_http(wss):
    if not wss:
        return ""
    return wss.replace("wss://", "https://").replace("ws://", "http://")


async def native_balance_usd(session, http_rpc, address, native_price):
    """ETH/BNB-saldo dat dit contract vasthoudt, in USD. 0 bij geen RPC of fout."""
    if not http_rpc or not native_price:
        return 0.0
    try:
        async with session.post(http_rpc, json={
            "jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [address, "latest"],
        }, timeout=aiohttp.ClientTimeout(total=12)) as r:
            data = await r.json(content_type=None)
        wei = int(data.get("result", "0x0"), 16)
        return wei / 1e18 * native_price
    except Exception as e:
        log.debug("balance faalde: %s", e)
        return 0.0


async def native_price_usd(session, chain_slug, wrapped):
    """Prijs van de wrapped native token (WETH/WBNB), 10 min gecached."""
    import time
    hit = _price_cache.get(chain_slug)
    if hit and time.time() - hit[1] < 600:
        return hit[0]
    m = await dexscreener(session, chain_slug, wrapped)
    price = m["price"] if m else 0.0
    if price:
        _price_cache[chain_slug] = (price, time.time())
    return price
