# albion-market-capture

Real-time market data packet sniffer for Albion Online.

Captures auction house prices by listening to UDP traffic from the Albion game server and decoding **Photon Protocol 16** messages. No game files are modified.

## Requirements

- Windows (Npcap required — installed automatically on first run)
- Python 3.10+ (only needed if running from source)
- Run as **Administrator** (required for raw packet capture)

## Usage

```bash
pip install -r requirements.txt

# List available network interfaces
python capture.py --list-ifaces

# Capture and display market orders
python capture.py --iface "Your Network Interface"

# Save to file
python capture.py --out prices.jsonl

# Debug mode — dump all Photon messages
python capture.py --debug
```

## Build standalone .exe

```bash
pip install pyinstaller
python -m PyInstaller albion-market-capture.spec
```

Output: `dist/albion-market-capture.exe` — no Python installation required on target machine.

## Publishers

| Name | Description |
|------|-------------|
| `null` | Display only (default) |
| `file` | Append orders to a local `.jsonl` file |
| `adp` | Send to [Albion Data Project](https://www.albion-online-data.com/) via HTTP + proof-of-work |
| `own` | POST to a custom FastAPI backend (`_BACKEND_URL` in `capture.py`) |
| `dual` | Both ADP and custom backend simultaneously |

Change `_PUBLISHER` and `_BACKEND_URL` at the top of `capture.py` to switch.

## How it works

Albion Online uses Photon Protocol 16 over **UDP port 5056**. Market orders are embedded as JSON objects inside Photon messages. This tool:

1. Captures raw UDP packets via [Scapy](https://scapy.net/) + [Npcap](https://npcap.com/)
2. Reassembles fragmented Photon messages
3. Scans payloads for JSON objects containing `ItemTypeId`
4. Detects the current city from `LocationId` fields and zone-change events
5. Publishes decoded orders to the configured backend

## Community & ecosystem

This project is part of the Albion Online data community ecosystem, which has been active for over 8 years. It is compatible with and contributes data to the [Albion Data Project](https://www.albion-online-data.com/), a community-maintained market price API used by thousands of players daily across dozens of third-party tools and websites.

The protocol implementation follows the same approach as [albiondata-client](https://github.com/ao-data/albiondata-client), the reference open-source client for Albion market data capture.

Albion Online has over 1 million registered players. Market data tools are a core part of the game's ecosystem, actively discussed on [r/albiononline](https://www.reddit.com/r/albiononline/) (100k+ members) and the official Albion Online forums.

## Code signing

The distributed `.exe` is code-signed through the [SignPath Foundation](https://signpath.org/) free code signing program for open-source projects.

## Credits

- Protocol research: [albiondata-client](https://github.com/ao-data/albiondata-client)
- [Albion Online Data Project](https://www.albion-online-data.com/)
