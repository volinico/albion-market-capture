"""
Albion Online Photon operation/event codes and market parameter keys.

Based on community reverse engineering (albiondata-client, AlbiPy).
These codes CAN change after game patches — if market data stops appearing,
run capture.py with --debug to find the updated codes.

Reference: https://github.com/broderickhyman/albiondata-client
"""

MSG_REQUEST  = 0x02
MSG_RESPONSE = 0x03
MSG_EVENT    = 0x04

OP_JOIN                = 2
OP_AUCTION_GET_ITEMS   = 50
OP_AUCTION_GET_ORDERS  = 51
OP_AUCTION_BUY         = 32
OP_AUCTION_CREATE      = 31

EV_MARKET_HISTORY = 213

PARAM_ITEM_ID      = 0
PARAM_QUALITY      = 1
PARAM_ENCHANTMENT  = 2
PARAM_PRICE        = 3
PARAM_AMOUNT       = 4
PARAM_EXPIRY       = 5
PARAM_AUCTION_ID   = 7
PARAM_LOCATION     = 252
PARAM_ORDER_TYPE   = 253

CITIES: dict[int, str] = {
    2:    "Caerleon",
    3:    "Bridgewatch",
    4:    "Lymhurst",
    5:    "Fort Sterling",
    6:    "Thetford",
    7:    "Martlock",
    1002: "Black Market",
    3005: "Brecilien",
}

QUALITY_NAMES: dict[int, str] = {
    1: "Normal",
    2: "Good",
    3: "Outstanding",
    4: "Excellent",
    5: "Masterpiece",
}

EVENT_NAMES: dict[int, str] = {
    213: "MarketHistory",
}

OP_NAMES: dict[int, str] = {
    2:  "JoinResponse",
    50: "AuctionGetItems",
    51: "AuctionGetOrders",
    32: "AuctionBuy",
    31: "AuctionCreate",
}

MARKET_OP_CODES = {OP_AUCTION_GET_ITEMS, OP_AUCTION_GET_ORDERS}

EV_CHANGE_CLUSTER  = 255
PARAM_CLUSTER_NAME = 255

CLUSTER_TO_LOCATION: dict[str, int] = {
    "caerleon":      2,
    "bridgewatch":   3,
    "lymhurst":      4,
    "fortsterling":  5,
    "fort sterling": 5,
    "thetford":      6,
    "martlock":      7,
    "blackmarket":   1002,
    "black market":  1002,
    "brecilien":     3005,
}
