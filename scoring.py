"""Beslist of een token een alert waard is. Harde rode vlaggen = direct afgekeurd,
de rest kost punten. Geeft (score 0-100, lijst redenen) terug, of score None bij afkeur."""
import config as C


def score_evm(market, gp, hp):
    reasons, warn = [], []
    if C.FILTER:
        if not market:
            return None, ["geen markt-data"], warn
        if not (C.MIN_LIQ_USD <= market["liq"] <= C.MAX_LIQ_USD):
            return None, [f"liquiditeit ${market['liq']:,.0f} buiten bereik"], warn
    if not gp:
        if C.FILTER:
            return None, ["geen GoPlus-data (nog niet geïndexeerd)"], warn
        warn.append("geen securitydata (GoPlus nog niet geïndexeerd)")
        gp = {k: False for k in ("honeypot", "cannot_sell_all", "hidden_owner", "take_back_ownership",
              "owner_change_balance", "open_source", "proxy", "mintable", "slippage_modifiable", "pausable",
              "blacklist", "trading_cooldown")}
        gp.update(open_source=True, renounced=True, lp_locked_pct=100, top10_pct=0, creator_pct=0,
                  holders=999, buy_tax=0, sell_tax=0)
        unknown = True
    else:
        unknown = False

    # Harde afkeur
    if gp["honeypot"] or (hp and hp["honeypot"]):
        return None, ["HONEYPOT"], warn
    if hp and not hp["sim_ok"]:
        return None, ["koop/verkoop-simulatie mislukt"], warn
    for key, label in [
        ("cannot_sell_all", "kan niet alles verkopen"),
        ("hidden_owner", "verborgen owner"),
        ("take_back_ownership", "owner kan terugnemen"),
        ("owner_change_balance", "owner kan saldo's wijzigen"),
    ]:
        if gp[key]:
            return None, [label], warn
    buy_tax = max(gp["buy_tax"], hp["buy_tax"] if hp else 0)
    sell_tax = max(gp["sell_tax"], hp["sell_tax"] if hp else 0)
    if buy_tax > C.MAX_TAX or sell_tax > C.MAX_TAX:
        return None, [f"tax {buy_tax:.0f}/{sell_tax:.0f}%"], warn

    s = 100
    def minus(pts, why):
        nonlocal s
        s -= pts
        warn.append(why)

    if not gp["open_source"]: minus(25, "contract niet geverifieerd")
    if gp["proxy"]: minus(15, "proxy (code kan veranderen)")
    if gp["mintable"]: minus(15, "mintable")
    if gp["slippage_modifiable"]: minus(15, "tax aanpasbaar")
    if gp["pausable"]: minus(15, "transfers pauzeerbaar")
    if gp["blacklist"]: minus(10, "blacklist-functie")
    if gp["trading_cooldown"]: minus(5, "trading cooldown")
    if not gp["renounced"]: minus(10, "ownership niet renounced")
    if gp["lp_locked_pct"] < 80: minus(25, f"LP maar {gp['lp_locked_pct']:.0f}% gelockt/burned")
    if gp["top10_pct"] > C.MAX_TOP10_PCT: minus(20, f"top-10 houdt {gp['top10_pct']:.0f}%")
    if gp["creator_pct"] > 5: minus(10, f"dev houdt {gp['creator_pct']:.0f}%")
    if gp["holders"] < 30: minus(10, f"maar {gp['holders']} holders")
    if buy_tax + sell_tax > 0: minus(min(10, buy_tax + sell_tax), f"tax {buy_tax:.0f}/{sell_tax:.0f}%")

    if unknown:
        s = min(s, 50)
    if market:
        s += _momentum(market, reasons)
    elif not C.FILTER:
        s -= 10
    return max(0, min(100, s)), reasons, warn


def score_sol(market, gp, migrated):
    reasons, warn = [], []
    if not market and C.FILTER:
        return None, ["geen markt-data"], warn
    if not market:
        market = {"liq": 0, "mcap": 0, "socials": False, "buys_m5": 0, "sells_m5": 0, "chg_m5": 0, "vol_m5": 0}
        warn.append("nog geen markt-data")
    if not C.FILTER:
        pass
    elif migrated:
        if not (C.MIN_LIQ_USD <= market["liq"] <= C.MAX_LIQ_USD):
            return None, [f"liquiditeit ${market['liq']:,.0f} buiten bereik"], warn
    elif market["mcap"] < C.MIN_LIQ_USD:
        # nog op de bonding curve: geen echte pool, dus kijk naar market cap
        return None, [f"market cap ${market['mcap']:,.0f} te laag"], warn
    s = 100
    if gp:
        if gp["mintable"] or gp["freezable"] or gp["balance_mutable"]:
            return None, ["mint/freeze-authority nog actief"], warn
        if gp["transfer_fee"]:
            s -= 15; warn.append("transfer fee")
        if gp["closable"]:
            s -= 10; warn.append("closable")
        if gp["top10_pct"] > C.MAX_TOP10_PCT:
            s -= 20; warn.append(f"top-10 houdt {gp['top10_pct']:.0f}%")
        if gp["holders"] and gp["holders"] < 50:
            s -= 10; warn.append(f"maar {gp['holders']} holders")
    else:
        s -= 15; warn.append("geen GoPlus-data")
    if migrated:
        s += 5; reasons.append("graduated van pump.fun")
    if not market["socials"]:
        s -= 10; warn.append("geen socials/website")
    s += _momentum(market, reasons)
    if not gp or not market["liq"] and migrated:
        s = min(s, 50)  # te weinig data om "veilig" te zeggen
    return max(0, min(100, s)), reasons, warn


def _momentum(m, reasons):
    pts = 0
    if m["buys_m5"] + m["sells_m5"] >= 20:
        pts += 5; reasons.append(f"{m['buys_m5'] + m['sells_m5']} trades in 5 min")
    if m["sells_m5"] and m["buys_m5"] / max(1, m["sells_m5"]) >= 1.5:
        pts += 5; reasons.append(f"kopers > verkopers ({m['buys_m5']}/{m['sells_m5']})")
    if m["chg_m5"] < -30:
        pts -= 25; reasons.append(f"dump {m['chg_m5']:.0f}% in 5 min")
    if m["vol_m5"] > m["liq"] * 0.5 and m["liq"]:
        pts += 5; reasons.append("hoog volume t.o.v. liquiditeit")
    return pts
