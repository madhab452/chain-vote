"""A minimal proof-of-work blockchain (private chain, standard library only).

Hashing rules (mirrored exactly in static/lib.js so the browser can audit the chain):

    tx hash     = SHA256("<type>|<data>")            data is a canonical JSON string
    merkle root = pairwise SHA256(left_hex + right_hex), last node duplicated if odd
    block hash  = SHA256("<index>|<timestamp_ms>|<prev_hash>|<merkle_root>|<nonce>")
    valid block = hash starts with `difficulty` zero hex digits
"""
import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Union

GENESIS_PREV = "0" * 64


def sha256_hex(data: Union[str, bytes]) -> str:
    """Return the SHA-256 of text (as UTF-8) or bytes, as 64 hex characters."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize to compact JSON with sorted keys, so equal objects hash the same."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def tx_hash(tx_type: str, data: str) -> str:
    """Return SHA256("<type>|<data>") in hex."""
    return sha256_hex(f"{tx_type}|{data}")


def make_tx(tx_type: str, obj: Any) -> Dict[str, str]:
    """Build a transaction: type, data as a JSON string, and hash."""
    data = canonical_json(obj)
    return {"type": tx_type, "data": data, "hash": tx_hash(tx_type, data)}


def merkle_root(hashes: List[str]) -> str:
    """Combine transaction hashes pair by pair into one root hash."""
    if not hashes:
        return sha256_hex("")
    layer = list(hashes)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha256_hex(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def block_hash(index: int, timestamp: int, prev_hash: str, root: str, nonce: int) -> str:
    """Hash a block header; `root` is the merkle root of its transactions."""
    return sha256_hex(f"{index}|{timestamp}|{prev_hash}|{root}|{nonce}")


def mine_block(
    index: int,
    prev_hash: str,
    txs: List[Dict[str, str]],
    difficulty: int,
    timestamp: Optional[int] = None,
) -> Dict[str, Any]:
    """Proof of work: find a nonce so the hash starts with `difficulty` zeros."""
    ts = int(time.time() * 1000) if timestamp is None else int(timestamp)
    root = merkle_root([t["hash"] for t in txs])
    prefix = "0" * difficulty
    nonce = 0
    while True:
        h = block_hash(index, ts, prev_hash, root, nonce)
        if h.startswith(prefix):
            break
        nonce += 1
    return {
        "index": index,
        "timestamp": ts,
        "prev_hash": prev_hash,
        "merkle_root": root,
        "nonce": nonce,
        "hash": h,
        "transactions": txs,
    }


def validate_chain(chain: Any, difficulty: int) -> List[Dict[str, Any]]:
    """Return {"block", "error"} entries; an empty list means the chain is intact."""
    errors = []
    if not isinstance(chain, list) or not chain:
        return [{"block": 0, "error": "chain is empty"}]
    prefix = "0" * difficulty
    for i, b in enumerate(chain):
        try:
            if b["index"] != i:
                errors.append({"block": i, "error": "index out of sequence"})
            expected_prev = GENESIS_PREV if i == 0 else chain[i - 1]["hash"]
            if b["prev_hash"] != expected_prev:
                errors.append({"block": i, "error": "prev_hash does not match previous block"})
            hashes = []
            for tx in b["transactions"]:
                real = tx_hash(tx["type"], tx["data"])
                if real != tx["hash"]:
                    errors.append({"block": i, "error": "transaction hash mismatch (data was altered)"})
                hashes.append(real)
            if merkle_root(hashes) != b["merkle_root"]:
                errors.append({"block": i, "error": "merkle root mismatch"})
            real_hash = block_hash(b["index"], b["timestamp"], b["prev_hash"], b["merkle_root"], b["nonce"])
            if real_hash != b["hash"]:
                errors.append({"block": i, "error": "block hash mismatch"})
            if not b["hash"].startswith(prefix):
                errors.append({"block": i, "error": "proof-of-work requirement not met"})
        except (KeyError, TypeError):
            errors.append({"block": i, "error": "malformed block"})
    return errors