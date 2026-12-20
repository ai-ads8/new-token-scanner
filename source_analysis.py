"""Haalt de geverifieerde broncode van een contract op (Etherscan v2, één key voor
alle EVM-chains) en bepaalt hoeveel EIGEN code een team heeft toegevoegd bovenop
standaardbibliotheken zoals OpenZeppelin. Dat is het risicosignaal: hoe meer eigen
code in gevoelige functies, hoe groter de kans op fouten én op opzet (scam)."""
import json
import logging
import re

import aiohttp

log = logging.getLogger("source")

# Paden die op een standaardbibliotheek wijzen (multi-file verified source).
LIB_MARKERS = ("openzeppelin", "solmate", "solady", "erc721a", "uniswap", "chainlink",
               "layerzero", "prb", "ensdomains", "@axelar", "@across", "hardhat/console")

# Namen van standaardcontracts/-libraries (flattened source).
STD_NAMES = {
    "context", "ownable", "ownable2step", "erc20", "erc20burnable", "erc20capped",
    "ierc20", "ierc20metadata", "ierc20permit", "erc20permit", "safeerc20", "safemath",
    "address", "reentrancyguard", "pausable", "accesscontrol", "iaccesscontrol", "erc165",
    "ierc165", "strings", "enumerableset", "enumerablemap", "math", "signedmath", "ecdsa",
    "eip712", "nonces", "erc721", "erc721enumerable", "erc721uristorage", "ierc721",
    "ierc721receiver", "ierc721metadata", "erc1155", "ierc1155", "counters", "safecast",
    "merkleproof", "clones", "create2", "erc2771context", "multicall", "draft-ierc20permit",
    "ierc20errors", "ierc721errors", "ierc1155errors", "erc20flashmint", "ierc3156flashlender",
    "ierc3156flashborrower", "vestingwallet", "timelockcontroller", "governor", "initializable",
    "uupsupgradeable", "ownableupgradeable", "erc20upgradeable", "contextupgradeable",
    "iuniswapv2router01", "iuniswapv2router02", "iuniswapv2factory", "iuniswapv2pair",
    "iuniswapv3pool", "iweth", "weth9", "safemathint", "safemathuint", "iterablemapping",
}

# Patronen in EIGEN code die extra aandacht verdienen (label, niet "scam" op zich).
RISK_PATTERNS = [
    (re.compile(r"\bdelegatecall\b"), "delegatecall"),
    (re.compile(r"\b(selfdestruct|suicide)\b"), "selfdestruct"),
    (re.compile(r"\bassembly\b"), "inline assembly"),
    (re.compile(r"\.call\s*\{[^}]*value"), "low-level call met value"),
    (re.compile(r"\b(blacklist|blocklist|_?isblacklisted|_?blocked)\b"), "blacklist-functie"),
    (re.compile(r"\b(setfee|settax|updatefee|_?taxfee|_?buytax|_?selltax)\b"), "aanpasbare fees/tax"),
    (re.compile(r"\b(maxtx|maxtransaction|maxwallet|_?maxtxamount)\b"), "max tx/wallet-limiet"),
    (re.compile(r"\b(enabletrading|tradingenabled|_?tradingactive|opentrading)\b"), "handel aan/uit"),
    (re.compile(r"\bonlyowner\b[\s\S]{0,120}\b_?mint\b"), "owner kan minten"),
    (re.compile(r"\bupgradeto\b|_authorizeupgrade"), "upgradebaar (proxy)"),
    (re.compile(r"\bexcludedfrom|_?isexcluded"), "uitzonderingen op regels"),
]

_API = {
    1: "https://api.etherscan.io/v2/api",
    8453: "https://api.etherscan.io/v2/api",
    56: "https://api.etherscan.io/v2/api",
}


def _strip_comments(src):
    src = re.sub(r"/\*[\s\S]*?\*/", "", src)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def _code_lines(text):
    return [ln for ln in text.splitlines() if ln.strip()]


def _analyze_flat(src):
    """Flattened Solidity: deel op in contract/library/interface-blokken en bepaal per blok
    of het standaard of eigen code is, op naam."""
    clean = _strip_comments(src)
    decl = re.compile(r"\b(?:abstract\s+contract|contract|library|interface)\s+([A-Za-z0-9_]+)")
    std = cust = 0
    cust_text = []
    matches = list(decl.finditer(clean))
    for i, m in enumerate(matches):
        name = m.group(1).lower()
        brace = clean.find("{", m.end())
        if brace == -1:
            continue
        depth, j = 0, brace
        while j < len(clean):
            if clean[j] == "{":
                depth += 1
            elif clean[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = clean[brace:j + 1]
        n = len(_code_lines(body))
        if name in STD_NAMES or name.startswith(("ierc", "i" + "erc")):
            std += n
        else:
            cust += n
            cust_text.append(body)
    return cust, std, "\n".join(cust_text)


def _analyze_json(blob):
    """Standard-json verified source: meerdere bestanden met paden."""
    blob = blob.strip()
    if blob.startswith("{{") and blob.endswith("}}"):
        blob = blob[1:-1]
    data = json.loads(blob)
    sources = data.get("sources", data)
    std = cust = 0
    cust_text = []
    for path, obj in sources.items():
        content = obj.get("content", "") if isinstance(obj, dict) else str(obj)
        n = len(_code_lines(_strip_comments(content)))
        if any(mk in path.lower() for mk in LIB_MARKERS):
            std += n
        else:
            cust += n
            cust_text.append(content)
    return cust, std, "\n".join(cust_text)


def summarize(source_code):
    """source_code = ruwe SourceCode uit de API. Geeft dict met custom %, libs en flags."""
    if not source_code or not source_code.strip():
        return {"verified": False}
    blob = source_code.strip()
    try:
        if blob.startswith("{"):
            cust, std, cust_text = _analyze_json(blob)
        else:
            cust, std, cust_text = _analyze_flat(blob)
    except Exception as e:  # rare/onverwachte opmaak: val terug op "verified, onbekend"
        log.debug("source parse faalde: %s", e)
        return {"verified": True, "custom_pct": None, "flags": [], "libs": []}

    total = cust + std
    libs = sorted({mk for mk in LIB_MARKERS if mk in blob.lower()})
    low = _strip_comments(cust_text).lower()
    flags = [label for pat, label in RISK_PATTERNS if pat.search(low)]
    return {
        "verified": True,
        "custom_lines": cust,
        "total_lines": total,
        "custom_pct": (cust / total * 100) if total else 0.0,
        "libs": libs,
        "flags": flags,
    }


async def fetch(session, chain_id, address, api_key):
    """Haalt de source op en vat hem samen. Zonder key of bij een fout: {available: False}."""
    api = _API.get(chain_id)
    if not api or not api_key:
        return {"available": False, "reason": "geen Etherscan-key"}
    try:
        async with session.get(api, params={
            "chainid": chain_id, "module": "contract", "action": "getsourcecode",
            "address": address, "apikey": api_key,
        }, timeout=aiohttp.ClientTimeout(total=20)) as r:
            data = await r.json(content_type=None)
    except Exception as e:
        return {"available": False, "reason": str(e)}
    res = (data.get("result") or [{}])
    if not isinstance(res, list) or not res:
        return {"available": False, "reason": "geen result"}
    item = res[0]
    out = summarize(item.get("SourceCode", ""))
    out["available"] = True
    out["name"] = item.get("ContractName") or ""
    out["compiler"] = item.get("CompilerVersion") or ""
    out["proxy"] = str(item.get("Proxy", "0")) == "1"
    return out
