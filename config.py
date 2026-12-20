"""Instellingen. Alles is aan te passen via environment variables (Render > Environment)."""
import os


def env_float(name, default):
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return float(default)


def env_bool(name, default="1"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "ja", "on")


TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
PORT = int(os.getenv("PORT", "10000"))

# Hoe lang wachten na lancering voordat we checken (seconden).
# Te vroeg = nog geen data bij GoPlus/DexScreener; te laat = je mist de start.
CHECK_DELAY_EVM = env_float("CHECK_DELAY_EVM", 180)
CHECK_DELAY_SOL = env_float("CHECK_DELAY_SOL", 120)
# Tweede check (momentum) na X seconden. 0 = uit.
RECHECK_DELAY = env_float("RECHECK_DELAY", 900)

# Filters
MIN_LIQ_USD = env_float("MIN_LIQ_USD", 10000)
MAX_LIQ_USD = env_float("MAX_LIQ_USD", 2_000_000)
MAX_TAX = env_float("MAX_TAX", 10)          # procent, buy of sell
MIN_SCORE = env_float("MIN_SCORE", 60)       # 0-100
MAX_TOP10_PCT = env_float("MAX_TOP10_PCT", 45)

# FILTER=0: alles doorsturen (ook scams), met risico-label. FILTER=1: alleen tokens
# die door de checks en MIN_SCORE komen.
FILTER = env_bool("FILTER", "0")

# --- Activiteit / geld ---------------------------------------------------
# Alleen tokens/contracts met echt gebruik of geld erop. TVL = max(liquiditeit,
# saldo in het contract). Zet op 0 om alles te zien.
MIN_TVL_USD = env_float("MIN_TVL_USD", 15000)
MIN_TXNS_H1 = env_float("MIN_TXNS_H1", 0)   # of: minstens zoveel trades in 1 uur

# --- Eigen code (OpenZeppelin + custom) ----------------------------------
# Etherscan v2: één gratis key werkt voor ETH, Base en BSC (etherscan.io/apis).
ETHERSCAN_API_KEY = os.getenv("ETHERSCAN_API_KEY", "")
# CUSTOM_ONLY=1: alleen contracts met genoeg eigen code bovenop de libraries.
CUSTOM_ONLY = env_bool("CUSTOM_ONLY", "0")
MIN_CUSTOM_PCT = env_float("MIN_CUSTOM_PCT", 15)

# --- Alle contract-creaties volgen (niet alleen token-pairs) -------------
# Zwaar op gratis RPC (elk blok ophalen). Per chain aan te zetten met bv.
# ETH_CONTRACT_SCAN=1. Standaard uit; de pair/pool-route blijft altijd aan.
CONTRACT_SCAN_RECHECK = env_float("CONTRACT_SCAN_RECHECK", 1800)  # na 30 min checken op activiteit

# Solana: pump.fun maakt duizenden tokens per dag. Die komen gebundeld binnen
# (één bericht per PUMPFUN_DIGEST_SEC), migraties krijgen een volledige check.
SOL_NEW_PUMPFUN = env_bool("SOL_NEW_PUMPFUN", "1")
SOL_MIGRATIONS = env_bool("SOL_MIGRATIONS", "1")
PUMPFUN_DIGEST_SEC = env_float("PUMPFUN_DIGEST_SEC", 60)

# Optioneel aparte Telegram-chats, zodat de pump.fun-stroom de rest niet wegdrukt.
TELEGRAM_CHAT_ID_PUMPFUN = os.getenv("TELEGRAM_CHAT_ID_PUMPFUN", "")
TELEGRAM_CHAT_ID_SCAM = os.getenv("TELEGRAM_CHAT_ID_SCAM", "")

PAIR_CREATED = "0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9"
POOL_CREATED_V3 = "0x783cca1c0412dd0d695e784568c96da2e9c22ff989357a2e8b1d9b2b4e6b7118"

# Per EVM-chain: websocket-RPC (env), factories en "quote"-tokens (WETH/stables),
# zodat we weten welke van de twee tokens in een pair de nieuwe is.
EVM_CHAINS = {
    "eth": {
        "name": "Ethereum",
        "chain_id": 1,
        "wss": os.getenv("ETH_WSS", ""),
        "dexscreener": "ethereum",
        "explorer": "https://etherscan.io/token/",
        "factories": {
            "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f": ("Uniswap V2", PAIR_CREATED),
            "0x1f98431c8ad98523631ae4a59f267346ea31f984": ("Uniswap V3", POOL_CREATED_V3),
        },
        "wrapped": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
        "http": os.getenv("ETH_HTTP", ""),
        "contract_scan": env_bool("ETH_CONTRACT_SCAN", "0"),
        "quotes": {
            "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",  # WETH
            "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # USDC
            "0xdac17f958d2ee523a2206206994597c13d831ec7",  # USDT
            "0x6b175474e89094c44da98b954eedeac495271d0f",  # DAI
        },
    },
    "base": {
        "name": "Base",
        "chain_id": 8453,
        "wss": os.getenv("BASE_WSS", ""),
        "dexscreener": "base",
        "explorer": "https://basescan.org/token/",
        "factories": {
            "0x8909dc15e40173ff4699343b6eb8132c65e18ec6": ("Uniswap V2", PAIR_CREATED),
            "0x33128a8fc17869897dce68ed026d694621f6fdfd": ("Uniswap V3", POOL_CREATED_V3),
        },
        "wrapped": "0x4200000000000000000000000000000000000006",
        "http": os.getenv("BASE_HTTP", ""),
        "contract_scan": env_bool("BASE_CONTRACT_SCAN", "0"),
        "quotes": {
            "0x4200000000000000000000000000000000000006",  # WETH
            "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",  # USDC
        },
    },
    "bsc": {
        "name": "BSC",
        "chain_id": 56,
        "wss": os.getenv("BSC_WSS", ""),
        "dexscreener": "bsc",
        "explorer": "https://bscscan.com/token/",
        "factories": {
            "0xca143ce32fe78f1f7019d7d551a6402fc5350c73": ("PancakeSwap V2", PAIR_CREATED),
            "0x0bfbcf9fa4f9c56b0f40a671ad40e0805a091865": ("PancakeSwap V3", POOL_CREATED_V3),
        },
        "wrapped": "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c",
        "http": os.getenv("BSC_HTTP", ""),
        "contract_scan": env_bool("BSC_CONTRACT_SCAN", "0"),
        "quotes": {
            "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c",  # WBNB
            "0x55d398326f99059ff775485246999027b3197955",  # USDT
            "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",  # USDC
            "0xe9e7cea3dedca5984780bafc599bd69add087d56",  # BUSD
        },
    },
}
