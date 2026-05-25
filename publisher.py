"""
Market order publishers — send captured orders to external APIs.

Change _PUBLISHER and _BACKEND_URL at the top of capture.py to switch backends:
  null  — no-op, display only
  adp   — Albion Data Project via HTTP + proof-of-work
  file  — append JSON lines to a local file
  own   — custom FastAPI backend (_BACKEND_URL in capture.py)
  dual  — ADP + custom backend simultaneously
"""
import hashlib
import json
import logging
import os
import queue
import threading
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)

_KNOWN_BACKEND_CITIES = {
    "Caerleon", "Bridgewatch", "Fort Sterling", "Martlock",
    "Lymhurst", "Thetford", "Black Market", "Brecilien",
}


class Publisher(ABC):
    @abstractmethod
    def publish(self, orders: list[dict]) -> None: ...
    def close(self) -> None: pass


class NullPublisher(Publisher):
    def publish(self, orders: list[dict]) -> None: pass


class FilePublisher(Publisher):
    def __init__(self, path: str):
        self._path = path

    def publish(self, orders: list[dict]) -> None:
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(json.dumps(orders, ensure_ascii=False) + "\n")


_ADP_BASES = {
    "eu":   "https://europe.albion-online-data.com",
    "us":   "https://west.albion-online-data.com",
    "asia": "https://east.albion-online-data.com",
}
_ADP_SERVER_IDS = {"eu": 2, "us": 1, "asia": 3}
_IDENTIFIER = "albion-market-capture-py"
_TOPIC      = "marketorders.ingest"


class AlbionDataProjectPublisher(Publisher):
    def __init__(self, region: str = "eu"):
        try:
            import requests as _r
            self._requests = _r
        except ImportError:
            raise ImportError("requests not installed — run: pip install requests")
        self._base      = _ADP_BASES.get(region, _ADP_BASES["eu"])
        self._server_id = _ADP_SERVER_IDS.get(region, 2)
        self._session   = self._requests.Session()
        self._session.headers["User-Agent"] = "albiondata-client/python"

    def publish(self, orders: list[dict]) -> None:
        if not orders:
            return
        sent = 0
        for o in orders:
            try:
                challenge = self._get_challenge()
                solution  = _solve_pow(challenge["key"], challenge["wanted"])
                payload   = _format_single_for_adp(o)
                self._post(challenge["key"], solution, payload)
                sent += 1
            except Exception as e:
                print(f"  [ADP error] {e}", flush=True)
                break
        if sent:
            print(f"  [ADP] Sent {sent}/{len(orders)} orders", flush=True)

    def _get_challenge(self) -> dict:
        r = self._session.get(f"{self._base}/pow", timeout=10)
        r.raise_for_status()
        return r.json()

    def _post(self, key: str, solution: str, natsmsg: bytes) -> None:
        r = self._session.post(
            f"{self._base}/pow/{_TOPIC}",
            data={"key": key, "solution": solution, "serverid": str(self._server_id),
                  "natsmsg": natsmsg.decode("utf-8"), "identifier": _IDENTIFIER},
            timeout=15,
        )
        if r.status_code != 200:
            raise Exception(f"HTTP {r.status_code}: {r.text[:300]}")

    def close(self) -> None:
        self._session.close()


def _solve_pow(key: str, wanted: str) -> str:
    wanted_len = len(wanted)
    while True:
        random_hex = os.urandom(16).hex()
        challenge  = f"aod^{random_hex}^{key}"
        digest     = hashlib.sha256(challenge.encode()).digest()
        hex_str    = digest.hex()
        binary     = "".join(f"{ord(c):08b}" for c in hex_str[:((wanted_len // 8) + 2)])
        if binary.startswith(wanted):
            return random_hex


def _to_rfc3339(s: str) -> str:
    if not s:
        return "0001-01-01T00:00:00Z"
    s = s.split(".")[0]
    if not s.endswith("Z") and "+" not in s:
        s += "Z"
    return s


def _format_single_for_adp(o: dict) -> bytes:
    raw_id = o.get("Id", 0)
    try:
        adp_id = int(raw_id)
    except (TypeError, ValueError):
        adp_id = 0
    item_type_id  = o.get("ItemTypeId", o.get("item_id", ""))
    item_group_id = o.get("ItemGroupTypeId", "") or item_type_id.split("@")[0]
    price_silver  = o.get("UnitPriceSilver", o.get("price", 0)) * 10_000
    return json.dumps({"Orders": [{
        "Id":               adp_id,
        "ItemTypeId":       item_type_id,
        "ItemGroupTypeId":  item_group_id,
        "LocationId":       o.get("LocationId", 0),
        "QualityLevel":     o.get("QualityLevel",     o.get("quality", 1)),
        "EnchantmentLevel": o.get("EnchantmentLevel", o.get("enchantment", 0)),
        "UnitPriceSilver":  price_silver,
        "Amount":           o.get("Amount",           o.get("quantity", 0)),
        "AuctionType":      "request" if o.get("order_type") == "buy" else o.get("AuctionType", "offer"),
        "Expires":          _to_rfc3339(o.get("Expires", "")),
    }]}, ensure_ascii=False).encode()


class _BackgroundPublisher(Publisher):
    def __init__(self, inner: Publisher):
        self._inner = inner
        self._q: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._worker, daemon=True, name="publisher")
        self._thread.start()

    def _worker(self) -> None:
        while True:
            orders = self._q.get()
            if orders is None:
                break
            try:
                self._inner.publish(orders)
            except Exception as e:
                print(f"  [publisher error] {e}")

    def publish(self, orders: list[dict]) -> None:
        self._q.put(orders)

    def close(self) -> None:
        self._q.put(None)
        self._thread.join(timeout=10)
        self._inner.close()


class OwnBackendPublisher(Publisher):
    def __init__(self, base_url: str):
        try:
            import requests as _r
            self._requests = _r
        except ImportError:
            raise ImportError("requests not installed — run: pip install requests")
        self._base_url = base_url.rstrip("/")
        self._session  = self._requests.Session()
        self._session.headers["Content-Type"] = "application/json"

    def publish(self, orders: list[dict]) -> None:
        valid = [o for o in orders if o.get("city", "") in _KNOWN_BACKEND_CITIES]
        if not valid:
            return
        payload = {"orders": [_format_for_own_backend(o) for o in valid]}
        for attempt in range(4):
            try:
                r = self._session.post(f"{self._base_url}/ingest", json=payload, timeout=10)
                if r.status_code == 429:
                    wait = 2 ** attempt
                    print(f"  [own-backend] 429 — retry in {wait}s (attempt {attempt + 1}/4)", flush=True)
                    import time; time.sleep(wait)
                    continue
                if r.status_code == 422:
                    print(f"  [own-backend] 422 validation error: {r.text[:200]}", flush=True)
                    return
                r.raise_for_status()
                result = r.json()
                print(f"  [own-backend] accepted={result.get('accepted','?')} rejected={result.get('rejected','?')}", flush=True)
                return
            except Exception as e:
                print(f"  [own-backend error] {e}", flush=True)
                return

    def close(self) -> None:
        self._session.close()


def _format_for_own_backend(o: dict) -> dict:
    item_id = o.get("ItemTypeId", o.get("item_id", ""))
    enchant = o.get("EnchantmentLevel", o.get("enchantment", 0))
    if enchant and "@" not in item_id:
        item_id = f"{item_id}@{enchant}"
    auction_type = o.get("AuctionType", "offer")
    expires_raw  = o.get("Expires", "")
    order_id_raw = o.get("Id", 0)
    try:
        order_id = int(order_id_raw) if order_id_raw else None
    except (TypeError, ValueError):
        order_id = None
    expires = _to_rfc3339(expires_raw) if expires_raw else None
    return {
        "item_id":    item_id,
        "city":       o.get("city", ""),
        "quality":    o.get("QualityLevel", o.get("quality", 1)),
        "order_type": "buy" if auction_type == "request" else "sell",
        "price":      max(1, o.get("UnitPriceSilver", o.get("price", 1))),
        "quantity":   max(1, o.get("Amount", o.get("quantity", 1))),
        "order_id":   order_id if order_id and order_id > 0 else None,
        "expires_at": expires if expires and expires != "0001-01-01T00:00:00Z" else None,
    }


class DualPublisher(Publisher):
    def __init__(self, primary: Publisher, secondary: Publisher):
        self._primary   = primary
        self._secondary = secondary

    def publish(self, orders: list[dict]) -> None:
        try:
            self._primary.publish(orders)
        except Exception as e:
            print(f"  [dual/primary error] {e}")
        try:
            self._secondary.publish(orders)
        except Exception as e:
            print(f"  [dual/secondary error] {e}")

    def close(self) -> None:
        self._primary.close()
        self._secondary.close()


def make_publisher(name: str, **kwargs) -> Publisher:
    if name == "adp":
        return _BackgroundPublisher(AlbionDataProjectPublisher(region=kwargs.get("region", "eu")))
    if name == "file":
        return _BackgroundPublisher(FilePublisher(path=kwargs.get("path", "orders.jsonl")))
    if name == "null":
        return NullPublisher()
    if name == "own":
        url = kwargs.get("backend_url") or ""
        if not url:
            raise ValueError("backend_url is required for publisher 'own'")
        return _BackgroundPublisher(OwnBackendPublisher(base_url=url))
    if name == "dual":
        url = kwargs.get("backend_url") or ""
        if not url:
            raise ValueError("backend_url is required for publisher 'dual'")
        adp = AlbionDataProjectPublisher(region=kwargs.get("region", "eu"))
        own = OwnBackendPublisher(base_url=url)
        return _BackgroundPublisher(DualPublisher(adp, own))
    raise ValueError(f"Unknown publisher '{name}'. Choose: adp, file, null, own, dual")
