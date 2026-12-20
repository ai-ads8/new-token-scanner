# New Token Scanner

Vangt **alle** nieuwe tokens op **Ethereum, Base, BSC en Solana** en stuurt ze naar Telegram, ook scams. Elke token krijgt een risico-label:

- 🔴 **SCAM / ONVEILIG**: honeypot, kan niet verkopen, verborgen owner, enzovoort (met de reden)
- 🔴 hoog risico · 🟠 risicovol · 🟡 let op · 🟢 geen grote rode vlaggen

Wil je toch alleen de schone tokens, zet dan `FILTER=1`. Alleen signalen: de bot koopt of verkoopt niets.

**Volume**: dit zijn duizenden tokens per dag. Daarom:
- pump.fun-tokens komen **gebundeld** binnen (één bericht per minuut met alle nieuwe tokens)
- migraties en EVM-tokens krijgen elk een eigen bericht met de volledige check
- optioneel aparte chats: `TELEGRAM_CHAT_ID_PUMPFUN` (pump.fun-bundels) en `TELEGRAM_CHAT_ID_SCAM` (alles met 🔴). Maak er Telegram-kanalen van en voeg je bot toe als admin.
- alles is ook te lezen als JSON: `/tokens`, `/tokens?chain=Base`, `/tokens?scam=1`, `/tokens?limit=500` (laatste 2000, wordt gewist bij een herstart)

## Hoe het werkt

1. **Listener**
   - ETH/Base/BSC: websocket op de Uniswap V2/V3- en PancakeSwap V2/V3-factories. Elk nieuw pair komt binnen seconden binnen.
   - Solana: PumpPortal (gratis). Standaard alleen tokens die van pump.fun "graduaten" (echte liquiditeit), optioneel álle nieuwe pump.fun-tokens.
2. **Wachten** (3 min EVM, 2 min SOL), zodat er markt- en securitydata is.
3. **Markt-data** van DexScreener (liquiditeit, market cap, trades). Het liquiditeitsbereik geldt alleen met `FILTER=1`.
4. **Safety**: GoPlus + honeypot.is (simuleert echt kopen en verkopen).
   - 🔴 SCAM-label (met `FILTER=1`: afgekeurd): honeypot, niet alles kunnen verkopen, verborgen owner, owner kan saldo's aanpassen, tax > 10%, actieve mint/freeze-authority (Solana).
   - Strafpunten: niet geverifieerd, LP niet gelockt, top-10 houdt te veel, dev houdt te veel, weinig holders, tax aanpasbaar, enzovoort.
5. **Score** 0–100 plus momentum (trades, kopers vs. verkopers, volume). Met `FILTER=1` krijg je pas vanaf 60 een alert.
6. **Momentum-check** na 15 min: stijging van 50% of meer zonder dat de liquiditeit wegvalt → 🔥 tweede alert.

## Installeren (€0/maand)

1. **Telegram**: maak een bot via @BotFather (of gebruik je bestaande bot) en zoek je chat-id op via @userinfobot.
2. **RPC-keys**: gratis account bij Alchemy → app maken voor Ethereum, Base en BNB Chain → kopieer de **WSS**-URL's. QuickNode of Ankr werkt ook.
3. **GitHub**: zet deze map in een nieuwe repo.
4. **Render**: New → Blueprint → kies de repo (`render.yaml` regelt de rest) → vul de env vars in.
5. **Wakker houden**: de gratis versie van Render valt na 15 min zonder verkeer in slaap. Laat UptimeRobot (gratis) elke 5 min `https://jouw-app.onrender.com/health` pingen.

`/health` toont live hoeveel tokens er per chain gezien zijn, hoeveel er gecheckt zijn, hoeveel alerts er zijn verstuurd en waarom tokens afgekeurd worden.

## Afstellen

Alles via env vars (zie `.env.example`):

| Variabele | Standaard | Wat |
|---|---|---|
| `FILTER` | 0 | 0 = alles (ook scams), 1 = alleen schone tokens |
| `PUMPFUN_DIGEST_SEC` | 60 | hoe vaak een pump.fun-bundel |
| `TELEGRAM_CHAT_ID_PUMPFUN` / `_SCAM` | leeg | aparte chats (optioneel) |
| `MIN_LIQ_USD` / `MAX_LIQ_USD` | 10000 / 2000000 | liquiditeitsbereik (alleen met filter) |
| `MIN_SCORE` | 60 | alleen met filter: strenger = minder, betere alerts |
| `MAX_TAX` | 10 | max buy/sell-tax in % |
| `MAX_TOP10_PCT` | 45 | max % bij top-10 holders |
| `CHECK_DELAY_EVM` / `_SOL` | 180 / 120 | seconden wachten na lancering |
| `RECHECK_DELAY` | 900 | momentum-check (0 = uit) |
| `SOL_NEW_PUMPFUN` | 1 | 0 = geen pump.fun-bundels, alleen migraties |

Begin met de standaardinstellingen, bekijk na een dag `/health` → `rejected` en stel dan bij.

## Lokaal draaien

```
pip install -r requirements.txt
export TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=... ETH_WSS=...
python main.py
```

Zonder Telegram-variabelen worden de alerts in de console gelogd.

## Let op

Een score van 100 betekent alleen dat er geen bekende rode vlaggen zijn gevonden. Rugpulls via nieuwe trucs, gecoördineerde dumps en wallets van de dev die zich als gewone kopers voordoen, haalt geen enkele scanner er volledig uit.

## Pipeline (v2): eigen code + activiteit

De bot vangt nieuwe tokens/contracts op en voegt per stuk toe:

1. **Markt + veiligheid** (DexScreener, GoPlus, honeypot.is) → risico-label.
2. **Eigen code**: via de geverifieerde source (Etherscan v2, één gratis key voor ETH/Base/BSC) bepaalt hij hoeveel **eigen code** een team bovenop standaardbibliotheken (OpenZeppelin e.d.) heeft gezet, welke libraries gebruikt zijn, en markeert opvallende dingen in die eigen code (aanpasbare fees, blacklist, handel aan/uit, minten, delegatecall, assembly, upgradebaar). In het bericht: `📄 37% eigen code · openzeppelin` + `🧩 ...`.
3. **Geld/activiteit**: `🏦 geld/liquiditeit erin`. TVL = max(liquiditeit, saldo dat het contract zelf vasthoudt). Alleen tokens/contracts met `MIN_TVL_USD` of meer (of genoeg trades) komen door — zo filter je de duizenden dode contracts eruit.

**Nieuwe instellingen**

| Variabele | Standaard | Wat |
|---|---|---|
| `MIN_TVL_USD` | 15000 | minimale liquiditeit/saldo; 0 = alles |
| `MIN_TXNS_H1` | 0 | alternatief: minstens zoveel trades in 1 uur |
| `ETHERSCAN_API_KEY` | leeg | gratis key (etherscan.io/apis); zonder key geen code-analyse |
| `CUSTOM_ONLY` | 0 | 1 = alleen contracts met ≥ `MIN_CUSTOM_PCT` eigen code |
| `MIN_CUSTOM_PCT` | 15 | drempel eigen code in % |
| `ETH_HTTP` / `BASE_HTTP` / `BSC_HTTP` | leeg | HTTP-RPC voor de saldo-check (anders uit de WSS afgeleid) |
| `ETH_CONTRACT_SCAN` enz. | 0 | 1 = álle contract-creaties volgen, niet alleen token-pairs (zwaar op gratis RPC) |

Zonder `ETHERSCAN_API_KEY` werkt de rest gewoon; je mist dan alleen het eigen-code-label.
