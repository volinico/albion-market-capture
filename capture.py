#!/usr/bin/env python3
"""
Albion Online market data capture — Photon Protocol 16 packet sniffer.

Captures UDP packets from the Albion game server and decodes market
(auction house) prices in real time.  Albion encodes market orders as
JSON inside Photon messages, so this script scans raw packet bytes for
JSON objects containing "ItemTypeId".

REQUIREMENTS
  - Npcap installed  (already present on this machine)
  - scapy installed  (pip install scapy)
  - Run as Administrator  (required for raw packet capture)

USAGE
  # List available network interfaces (run this first):
  python capture.py --list-ifaces

  # Show decoded market prices:
  python capture.py --iface "Realtek Gaming 2.5GbE Family Controller"

  # Discovery mode — dump ALL Photon messages + raw JSON:
  python capture.py --debug --iface "Realtek Gaming 2.5GbE Family Controller"

  # Save captured orders to a JSON file:
  python capture.py --out prices.json

  # Filter by item substring:
  python capture.py --item MEAL --iface "Realtek Gaming 2.5GbE Family Controller"
"""
import sys
import os
import json
import struct
import argparse
import re as _re
import time
from datetime import datetime

# Backend — fixed at build time, not user-configurable
_BACKEND_URL = "http://91.98.35.200/api"
_PUBLISHER   = "own"


_NPCAP_INSTALLER_URL = "https://npcap.com/dist/npcap-1.82.exe"


def _is_npcap_installed() -> bool:
    import winreg
    for path in (r"SOFTWARE\Npcap", r"SOFTWARE\WOW6432Node\Npcap"):
        try:
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
            return True
        except FileNotFoundError:
            pass
    return False


def _check_npcap() -> None:
    if sys.platform != "win32":
        return
    if _is_npcap_installed():
        return

    print("=" * 60)
    print("  Npcap n'est pas installe sur ce PC.")
    print("  Npcap est indispensable pour capturer les paquets Albion.")
    print("=" * 60)
    print()
    answer = input("Telecharger et installer Npcap automatiquement ? (o/n) : ").strip().lower()
    if answer not in ("o", "oui", "y", "yes"):
        print()
        print("Installation annulee.")
        print("Telechargez Npcap manuellement : https://npcap.com/#download")
        input("\nAppuyez sur Entree pour quitter...")
        sys.exit(1)

    import urllib.request
    import tempfile
    import subprocess

    print()
    print(f"Telechargement de Npcap depuis {_NPCAP_INSTALLER_URL} ...")

    try:
        tmp_dir = tempfile.mkdtemp()
        installer_path = os.path.join(tmp_dir, "npcap-installer.exe")

        def _progress(count, block_size, total):
            if total > 0:
                pct = min(100, count * block_size * 100 // total)
                print(f"\r  {pct}%", end="", flush=True)

        urllib.request.urlretrieve(_NPCAP_INSTALLER_URL, installer_path, _progress)
        print("\r  100% - Telechargement termine.")
    except Exception as exc:
        print(f"\nEchec du telechargement : {exc}")
        print("Telechargez Npcap manuellement : https://npcap.com/#download")
        input("\nAppuyez sur Entree pour quitter...")
        sys.exit(1)

    print()
    print("Lancement de l'installateur Npcap...")
    print("Suivez les instructions, puis ce programme redemarrera automatiquement.")
    print()

    try:
        subprocess.run([installer_path], check=True)
    except (subprocess.CalledProcessError, OSError) as exc:
        print(f"L'installation a echoue ou a ete annulee : {exc}")
        input("\nAppuyez sur Entree pour quitter...")
        sys.exit(1)
    finally:
        try:
            os.remove(installer_path)
            os.rmdir(tmp_dir)
        except OSError:
            pass

    if _is_npcap_installed():
        print("Npcap installe avec succes ! Relance en cours...")
        time.sleep(1)
        os.execv(sys.executable, [sys.executable] + sys.argv)
    else:
        print("Npcap n'a pas ete detecte apres l'installation.")
        print("Redemarrez votre PC puis relancez ce programme.")
        input("\nAppuyez sur Entree pour quitter...")
        sys.exit(1)


_check_npcap()

try:
    from scapy.all import sniff, UDP, Raw, conf, IFACES
    conf.verb = 0
except ImportError:
    sys.exit("[ERROR] scapy not installed — run: pip install scapy")

from photon_parser import parse_packet, MSG_RESPONSE, MSG_EVENT
from albion_events import (
    CITIES, QUALITY_NAMES, EVENT_NAMES, OP_NAMES,
    CLUSTER_TO_LOCATION,
)
from publisher import make_publisher, Publisher, NullPublisher

ALBION_PORT = 5056

_seen_ids: dict[str, float] = {}
_DEDUP_TTL = 8.0


def list_interfaces() -> None:
    print("\nAvailable network interfaces:\n")
    for npf_name, iface in IFACES.items():
        desc = getattr(iface, 'description', npf_name)
        ip   = getattr(iface, 'ip', '')
        marker = "  <-- likely Albion interface" if ip and not ip.startswith("169.254") and ip != "127.0.0.1" else ""
        print(f"  [{ip or '?':>15}]  {desc}{marker}")
    print()
    print('Usage: python capture.py --iface "Interface Description"')
    print()


def resolve_iface(name: str | None) -> str | None:
    if name is None:
        return None
    name_lower = name.lower()
    for npf_name, iface in IFACES.items():
        desc = getattr(iface, 'description', '')
        if name_lower in desc.lower() or name_lower == npf_name.lower():
            return npf_name
    return name


def _order_key(o: dict) -> str:
    oid = str(o.get('Id', ''))
    if oid and oid != '0':
        return oid
    return (
        f"{o.get('ItemTypeId','')}|{o.get('UnitPriceSilver') or o.get('Price', 0)}"
        f"|{o.get('Amount') or o.get('InitialAmount', 0)}"
        f"|{o.get('QualityLevel', 1)}|{o.get('EnchantmentLevel', 0)}"
        f"|{o.get('AuctionType', '')}|{o.get('LocationId', 0)}"
    )


def _is_fragment_only(data: bytes) -> bool:
    if len(data) < 12:
        return False
    cmd_count = data[3]
    if cmd_count == 0 or cmd_count > 32:
        return False
    pos = 12
    for _ in range(cmd_count):
        if pos + 12 > len(data):
            break
        if data[pos] != 8:
            return False
        try:
            cmd_len = struct.unpack_from('>I', data, pos + 4)[0]
        except struct.error:
            break
        if cmd_len < 12:
            break
        pos += cmd_len
    return True


def _dedup_orders(orders: list[dict]) -> list[dict]:
    now = time.time()
    expired = [k for k, t in _seen_ids.items() if now - t > _DEDUP_TTL]
    for k in expired:
        del _seen_ids[k]
    result = []
    for o in orders:
        key = _order_key(o)
        if key not in _seen_ids:
            _seen_ids[key] = now
            result.append(o)
    return result


def _scan_json_orders(data: bytes, item_filter: str | None = None) -> list[dict]:
    orders = []
    i = 0
    n = len(data)
    while i < n - 1:
        if data[i] == 0x7B and data[i + 1] == 0x22:
            depth = 0
            j = i
            in_str = False
            esc = False
            while j < n:
                b = data[j]
                if esc:
                    esc = False
                elif in_str:
                    if b == 0x5C:
                        esc = True
                    elif b == 0x22:
                        in_str = False
                elif b == 0x22:
                    in_str = True
                elif b == 0x7B:
                    depth += 1
                elif b == 0x7D:
                    depth -= 1
                    if depth == 0:
                        try:
                            obj = json.loads(data[i:j + 1])
                            if isinstance(obj, dict) and 'ItemTypeId' in obj:
                                item_id = str(obj.get('ItemTypeId', ''))
                                if not item_filter or item_filter.upper() in item_id.upper():
                                    orders.append(obj)
                        except Exception:
                            pass
                        i = j
                        break
                j += 1
        i += 1
    return orders


def _int(v, default: int = 0) -> int:
    try:
        return int(v) if v is not None else default
    except (ValueError, TypeError):
        return default


def json_market_print(orders: list[dict], output: list, pub: "Publisher | None" = None,
                      forced_loc: int = 0) -> None:
    orders = _dedup_orders(orders)
    if not orders:
        return

    o0 = orders[0]
    loc  = _int(o0.get('LocationId'), 0) or forced_loc
    city = CITIES.get(loc, f"City({loc})") if loc else "?"
    at   = o0.get('AuctionType', 'offer')
    kind = "buy order" if at == 'request' else "sell order"
    ts   = datetime.now().strftime("%H:%M:%S")

    print(f"\n[{ts}] Market — {city}  ({kind}, {len(orders)} orders)")
    print(f"  {'Item':<34} {'Price':>14}  {'Qty':>8}  Q  @")
    print("  " + "-" * 67)

    batch = []
    for o in orders:
        item_id = str(o.get('ItemTypeId', '?'))
        price   = _int(o.get('UnitPriceSilver') or o.get('Price') or o.get('UnitPrice')) // 10_000
        amount  = _int(o.get('Amount') or o.get('InitialAmount') or o.get('Quantity'))
        quality = _int(o.get('QualityLevel'), 1)
        enchant = _int(o.get('EnchantmentLevel'), 0)
        suffix  = f"@{enchant}" if enchant and "@" not in item_id else ""
        disp    = f"{item_id}{suffix}"
        print(f"  {disp:<34} {price:>14,}  {amount:>8,}  {quality}  {enchant}")

        row = {
            "item_id":           item_id,
            "enchantment":       enchant,
            "price":             price,
            "quantity":          amount,
            "quality":           quality,
            "city":              city,
            "order_type":        "buy" if at == 'request' else "sell",
            "timestamp":         datetime.now().isoformat(),
            "ItemTypeId":        item_id,
            "ItemGroupTypeId":   o.get('ItemGroupTypeId', '') or item_id.split('@')[0],
            "LocationId":        loc,
            "QualityLevel":      quality,
            "EnchantmentLevel":  enchant,
            "UnitPriceSilver":   price,
            "Amount":            amount,
            "AuctionType":       at,
            "Id":                o.get('Id', 0),
            "Expires":           o.get('Expires', ''),
        }
        output.append(row)
        batch.append(row)

    if pub is not None:
        try:
            pub.publish(batch)
        except Exception as e:
            print(f"  [publisher error] {e}")


_ITEM_ID_RE = _re.compile(rb'T[1-8]_[A-Z][A-Z0-9_]{2,}')


def debug_print(msg, raw_payload: bytes | None = None) -> None:
    type_label = {0x02: "REQ", 0x03: "RES", 0x04: "EVT"}.get(msg.msg_type, f"0x{msg.msg_type:02X}")
    if msg.msg_type in (0x02, 0x03):
        code_label = OP_NAMES.get(msg.code, f"op={msg.code}")
    else:
        code_label = EVENT_NAMES.get(msg.code, f"ev={msg.code}")
    rc = f"  rc={msg.return_code}" if msg.msg_type == 0x03 else ""
    print(f"[{type_label}] {code_label}{rc}  ({len(msg.params)} params)")
    for key, value in sorted(msg.params.items()):
        v_str = repr(value)
        if len(v_str) > 120:
            v_str = v_str[:120] + "..."
        print(f"  [{key:3d}] {v_str}")
    if raw_payload:
        json_orders = _scan_json_orders(raw_payload)
        if json_orders:
            print(f"  *** {len(json_orders)} JSON market order(s):")
            for o in json_orders[:5]:
                print(f"    {json.dumps(o, ensure_ascii=False)[:300]}")
        else:
            found = list(dict.fromkeys(m.decode('ascii') for m in _ITEM_ID_RE.findall(raw_payload)))
            if found:
                print(f"  *** ITEM IDs (raw): {found[:20]}")
        if msg.code not in (1, 3):
            print(f"  raw[0:60]: {raw_payload[:60].hex(' ')}")
    print()


_CITY_BARE_RE: list[tuple[_re.Pattern, int]] = []
for _key, _loc in CLUSTER_TO_LOCATION.items():
    _bare = _key.replace(" ", "").lower().encode()
    _CITY_BARE_RE.append((_re.compile(rb'(?<![a-z])' + _bare + rb'(?![a-z])'), _loc))

_ZONE_PREFIX_RE: list[tuple[_re.Pattern, int]] = [
    (_re.compile(rb'highland_green'), 7),
    (_re.compile(rb'highland_blue'),  5),
    (_re.compile(rb'steppe_red'),     3),
    (_re.compile(rb'forest_green'),   4),
    (_re.compile(rb'swamp_red'),      6),
]

_LOC_JSON_RE = _re.compile(rb'"LocationId"\s*:\s*(\d+)')


def _city_from_json_raw(data: bytes) -> int:
    m = _LOC_JSON_RE.search(data)
    if m:
        val = int(m.group(1))
        return val if val in CITIES else 0
    return 0


def _city_from_raw(data: bytes) -> int:
    dl = data.lower()
    for pattern, loc_id in _CITY_BARE_RE:
        if pattern.search(dl):
            return loc_id
    for pattern, loc_id in _ZONE_PREFIX_RE:
        if pattern.search(dl):
            return loc_id
    return 0


def make_handler(*, debug: bool, output: list, item_filter: str | None,
                 pub: "Publisher | None" = None, forced_loc: int = 0):
    _last_loc = [forced_loc]
    _last_challenge = [b'']
    _zone_probe = [0]
    _warned_no_city = [False]

    def _set_city(loc_id: int, source: str) -> None:
        if loc_id and loc_id != _last_loc[0]:
            _last_loc[0] = loc_id
            _warned_no_city[0] = False
            print(f"\n[OK] Ville détectée ({source}) : {CITIES.get(loc_id, loc_id)}\n")

    def _warn_no_city() -> None:
        if not _warned_no_city[0]:
            _warned_no_city[0] = True
            print("\n[WARN] Ville non détectée — ordres ignorés.")
            print("       Rendez-vous dans une ville royale (Martlock, Caerleon…),")
            print("       attendez le message '[OK] Ville détectée', puis ouvrez l'AH.\n")

    def handle(pkt):
        if UDP not in pkt or Raw not in pkt:
            return
        udp = pkt[UDP]
        if udp.sport != ALBION_PORT and udp.dport != ALBION_PORT:
            return
        data = bytes(pkt[Raw])

        if len(data) >= 12:
            challenge = data[8:12]
            if challenge and challenge != _last_challenge[0]:
                prev = _last_challenge[0]
                _last_challenge[0] = challenge
                _zone_probe[0] = 60
                if prev:
                    print(f"  [ZONE] Changement de serveur détecté — scan ville en cours...")

        if not forced_loc:
            city = _city_from_json_raw(data) or _city_from_raw(data)
            if city:
                _set_city(city, "raw scan")

        if debug and _zone_probe[0] > 0:
            _zone_probe[0] -= 1
            if not (_city_from_json_raw(data) or _city_from_raw(data)):
                strings = [m.group().decode('ascii', errors='replace')
                           for m in _re.finditer(rb'[\x20-\x7E]{5,}', data)]
                if strings:
                    print(f"  [ZONE-STR] {strings[:8]}")

        reassembled: list[bytes] = []
        photon_loc = _last_loc[0]
        for msg in parse_packet(data, on_reassembly=reassembled.append):
            if debug:
                debug_print(msg, raw_payload=data)
            loc_val = msg.params.get(252)
            if isinstance(loc_val, int) and loc_val in CITIES:
                _set_city(loc_val, "param 252 parsed")
                photon_loc = _last_loc[0]

        if not debug and not _is_fragment_only(data):
            orders = _scan_json_orders(data, item_filter)
            if orders:
                if photon_loc:
                    json_market_print(orders, output, pub, photon_loc)
                else:
                    _warn_no_city()

        for payload in reassembled:
            if not forced_loc:
                city = _city_from_json_raw(payload) or _city_from_raw(payload)
                if city:
                    _set_city(city, "raw scan (fragment)")
                    photon_loc = _last_loc[0]
            orders = _scan_json_orders(payload, item_filter)
            if orders:
                if debug:
                    loc_in_json = orders[0].get('LocationId', 'absent')
                    print(f"[FRAGMENT REASSEMBLED] {len(orders)} order(s) — LocationId in JSON: {loc_in_json}")
                    for o in orders[:3]:
                        print(f"  {json.dumps(o, ensure_ascii=False)[:500]}")
                    print()
                elif photon_loc:
                    json_market_print(orders, output, pub, photon_loc)
                else:
                    _warn_no_city()

    return handle


def main():
    parser = argparse.ArgumentParser(description="Albion Online market price capture")
    parser.add_argument("--debug",        action="store_true")
    parser.add_argument("--out",          default=None, metavar="FILE")
    parser.add_argument("--item",         default=None, metavar="SUBSTRING")
    parser.add_argument("--iface",        default=None, metavar="NAME")
    parser.add_argument("--list-ifaces",  action="store_true")
    parser.add_argument("--test-capture", action="store_true")
    parser.add_argument("--port-scan",    action="store_true")
    parser.add_argument("--city",         default=None, metavar="CITY")
    parser.add_argument("--region",       default="eu", metavar="REGION")
    args = parser.parse_args()

    if args.list_ifaces:
        list_interfaces()
        return

    iface = resolve_iface(args.iface)

    if args.port_scan:
        from collections import defaultdict
        ports: dict = defaultdict(int)
        print(f"Port-scan mode: capturing ALL UDP for 60s on {iface or 'default'}...")
        print("NOW open the Auction House in Albion and browse categories.\n")
        def _ps(pkt):
            if UDP in pkt:
                udp = pkt[UDP]
                ports[f"{udp.sport}->{udp.dport}"] += 1
        sniff(filter="udp", prn=_ps, store=False, iface=iface, timeout=60)
        print("\nUDP flows seen (src_port->dst_port : packet_count):")
        for flow, count in sorted(ports.items(), key=lambda x: -x[1])[:30]:
            marker = " *** ALBION?" if "5056" in flow or "5055" in flow else ""
            print(f"  {flow:>25}  : {count:>5}{marker}")
        return

    if args.test_capture:
        print(f"Capturing 20 UDP packets on {iface or 'default interface'}...")
        pkts = sniff(filter="udp", count=20, iface=iface, timeout=10)
        print(f"Captured {len(pkts)} UDP packets")
        for p in pkts[:5]:
            udp = p[UDP] if UDP in p else None
            if udp:
                print(f"  {p.src if hasattr(p,'src') else '?'}:{udp.sport} -> {udp.dport}  len={len(bytes(p[Raw])) if Raw in p else 0}")
        return

    output: list[dict] = []
    forced_loc = 0
    if args.city:
        city_input = args.city.lower().strip().replace(" ", "")
        for key, loc_id in CLUSTER_TO_LOCATION.items():
            if city_input in key.replace(" ", "") or key.replace(" ", "").startswith(city_input):
                forced_loc = loc_id
                break
        if not forced_loc:
            print(f"[WARN] Ville inconnue: '{args.city}'")
            print(f"       Valides: {', '.join(CITIES.values())}")

    pub = make_publisher(
        _PUBLISHER,
        region=args.region,
        path=args.out or "orders.jsonl",
        backend_url=_BACKEND_URL,
    )

    print("=" * 60)
    print("  Albion Online Market Capture")
    print(f"  Listening on UDP port {ALBION_PORT} (Photon Protocol 16)")
    print(f"  Interface: {args.iface or 'auto-detect'}")
    print(f"  Publisher: {_PUBLISHER.upper()} → {_BACKEND_URL}")
    if forced_loc:
        print(f"  Ville:     {CITIES[forced_loc]} (forcée via --city)")
    else:
        print(f"  Ville:     détection automatique")
    if args.debug:
        print("  MODE: DEBUG — all Photon messages + JSON market orders")
    if args.item:
        print(f"  FILTER: item ID contains '{args.item}'")
    if args.out:
        print(f"  OUTPUT: {args.out}")
    print("=" * 60)
    print("Capture active — ouvrez l'hôtel des ventes dans Albion Online.")
    if not forced_loc:
        print("Ville inconnue — utilisez --city <nom> si la ville reste '?' dans les ordres.")
    print("Ctrl+C pour arrêter.\n")

    pkt_count    = [0]
    photon_count = [0]
    orig_handler = make_handler(debug=args.debug, output=output, item_filter=args.item,
                                pub=pub, forced_loc=forced_loc)

    def counting_handler(pkt):
        if UDP in pkt and Raw in pkt:
            udp = pkt[UDP]
            if udp.sport == ALBION_PORT or udp.dport == ALBION_PORT:
                pkt_count[0] += 1
                data = bytes(pkt[Raw])
                if len(data) >= 12 and 0 < data[3] <= 32:
                    photon_count[0] += 1
                if pkt_count[0] == 1:
                    print(f"[OK] First Albion UDP packet seen! (CmdCount={data[3] if len(data) >= 4 else '?'})")
        orig_handler(pkt)

    try:
        sniff(filter=f"udp port {ALBION_PORT}", prn=counting_handler, store=False, iface=iface)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        pub.close()
        sys.exit("[ERROR] Permission denied — run this script as Administrator.")
    except Exception as e:
        pub.close()
        sys.exit(f"[ERROR] {e}")

    pub.close()
    print(f"\nStopped.")
    print(f"  UDP port {ALBION_PORT} packets seen  : {pkt_count[0]}")
    print(f"  Packets with Photon commands : {photon_count[0]}")
    print(f"  Market orders decoded        : {len(output)}")

    if pkt_count[0] == 0:
        print("\n[HINT] No Albion packets captured. Try:")
        print("  1. Run as Administrator")
        print('  2. Specify the right interface: python capture.py --list-ifaces')

    if args.out and output:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        print(f"\nSaved {len(output)} orders to {args.out}")


if __name__ == "__main__":
    main()
