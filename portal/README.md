# KowSu/Ty KeyGate Web Portal — By TycoOn Builds

Offline-first Ed25519 key generator & inspector for the **KowSu/Ty** (`KOWSUTY1`) key system.

## Supported Manager Apps (Isolated Keypairs)

- `com.roblox.client` — **Roblox**
- `com.king.candycrushsaga` — **Candy Crush Saga**
- `com.ludo.king` — **Ludo King**

## Protocol Overview

- **HWID format**: `KTY-XXXX-XXXX-XXXX-XXXX` (derived in native C++ with domain salt `KOWSU_TY_HWID_V1:`)
- **Master derivation**: `SHA-512("KOWSUTY_MASTER_V1:<appId>:<masterHex>")[:32]` -> Ed25519 keypair per app
- **Token format**: `KOWSUTY1.<b64url(v1|appId|hwid|exp|nonce)>.<b64url(ed25519_sig)>`

## Running Locally

```bash
python server.py --host 127.0.0.1 --port 8080
```

Then open `http://127.0.0.1:8080/` in your browser or deploy `index.html` as a static site (for example, Netlify Drop).
