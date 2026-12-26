"""The voting "smart contract": deterministic rules enforced by every node.

State is never trusted on its own: it is always rebuilt by replaying the chain, so
anyone (including the browser audit in static/lib.js) can reproduce the same result.

Transaction types
    ELECTION_CONFIG  genesis only: title, candidates, registrar public key, difficulty
    VOTE             candidate_id + token + signature (registrar's blind signature)
    ELECTION_CLOSE   no further votes are accepted

A vote is valid when
    1. the election is open,
    2. the candidate exists,
    3. signature is a valid registrar signature on "<election_id>:<token>"   (eligibility)
    4. nullifier = SHA256("nullifier|<election_id>|<token>") was never used  (no double vote)
"""
import json
import re
from typing import AbstractSet, Any, Dict, List

from blind_sig import verify
from blockchain import sha256_hex

TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_RE = re.compile(r"^[0-9a-f]{1,1100}$")
ELECTION_ID_RE = re.compile(r"^[0-9a-f]{16}$")


class ContractError(Exception):
    def __init__(self, message: str, code: str = "invalid") -> None:
        """Create a rule violation.

        Args:
            message: text shown to the caller.
            code: short machine-readable reason.
        """
        super().__init__(message)
        self.code = code


def vote_message(election_id: str, token: str) -> bytes:
    """Return "<election_id>:<token>" as bytes, the message the registrar signs."""
    return f"{election_id}:{token}".encode()


def nullifier_of(election_id: str, token: str) -> str:
    """Return the value that marks a token as used."""
    return sha256_hex(f"nullifier|{election_id}|{token}")


def validate_config(cfg: Any) -> None:
    """Check an election configuration.

    Args:
        cfg: decoded body of an ELECTION_CONFIG transaction.

    Raises:
        ContractError: if any field is missing or invalid.
    """
    if not isinstance(cfg, dict):
        raise ContractError("Election config must be an object")
    if not isinstance(cfg.get("election_id"), str) or not ELECTION_ID_RE.match(cfg["election_id"]):
        raise ContractError("Bad election_id")
    if not isinstance(cfg.get("title"), str) or not (1 <= len(cfg["title"]) <= 100):
        raise ContractError("Bad title")
    cands = cfg.get("candidates")
    if not isinstance(cands, list) or not (2 <= len(cands) <= 20):
        raise ContractError("An election needs between 2 and 20 candidates")
    ids = set()
    for c in cands:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) or not isinstance(c.get("name"), str):
            raise ContractError("Bad candidate entry")
        if c["id"] in ids or not (1 <= len(c["name"]) <= 60):
            raise ContractError("Duplicate or invalid candidate")
        ids.add(c["id"])
    pk = cfg.get("public_key")
    if not isinstance(pk, dict) or not all(isinstance(pk.get(k), str) and HEX_RE.match(pk[k]) for k in ("n", "e")):
        raise ContractError("Bad public key")
    if not isinstance(cfg.get("difficulty"), int) or not (0 <= cfg["difficulty"] <= 8):
        raise ContractError("Bad difficulty")


class VotingContract:
    def __init__(self) -> None:
        """Create a contract with no election configured."""
        self.config = None
        self.status = "uninitialized"  # uninitialized -> open -> closed
        self.nullifiers = set()
        self.counts = {}
        self.total = 0
        self._n = self._e = None

    def validate_vote(self, data: Any, pending_nullifiers: AbstractSet[str] = frozenset()) -> str:
        """Check a vote without changing any state.

        Args:
            data: untrusted vote with candidate_id, token and signature.
            pending_nullifiers: nullifiers of votes queued but not yet in a block.

        Returns:
            The vote's nullifier.

        Raises:
            ContractError: if the vote breaks a rule.
        """
        if self.status != "open":
            raise ContractError("The election is not open for voting", "closed")
        if not isinstance(data, dict) or set(data) != {"candidate_id", "token", "signature"}:
            raise ContractError("A vote must contain exactly: candidate_id, token, signature", "malformed")
        cid, token, sig = data["candidate_id"], data["token"], data["signature"]
        if not isinstance(cid, str) or cid not in self.counts:
            raise ContractError("Unknown candidate", "bad_candidate")
        if not isinstance(token, str) or not TOKEN_RE.match(token):
            raise ContractError("Token must be 64 lowercase hex characters", "bad_token")
        if not isinstance(sig, str) or not HEX_RE.match(sig):
            raise ContractError("Signature must be lowercase hex", "bad_signature")
        election_id = self.config["election_id"]
        if not verify(vote_message(election_id, token), int(sig, 16), self._n, self._e):
            raise ContractError("Invalid registrar signature - not an eligible ballot", "bad_signature")
        nullifier = nullifier_of(election_id, token)
        if nullifier in self.nullifiers or nullifier in pending_nullifiers:
            raise ContractError("This ballot credential has already been used", "double_vote")
        return nullifier

    def apply_tx(self, tx: Any) -> None:
        """Validate a transaction and update the state with it.

        Args:
            tx: dict with "type" and "data" (JSON string).

        Raises:
            ContractError: if the transaction is malformed or not allowed now.
        """
        if not isinstance(tx, dict):
            raise ContractError("Malformed transaction", "malformed")
        try:
            data = json.loads(tx["data"])
        except (KeyError, TypeError, ValueError):
            raise ContractError("Malformed transaction data", "malformed")
        kind = tx.get("type")
        if kind == "ELECTION_CONFIG":
            if self.status != "uninitialized":
                raise ContractError("Election is already configured")
            validate_config(data)
            self.config = data
            self.counts = {c["id"]: 0 for c in data["candidates"]}
            self._n = int(data["public_key"]["n"], 16)
            self._e = int(data["public_key"]["e"], 16)
            self.status = "open"
        elif kind == "VOTE":
            nullifier = self.validate_vote(data)
            self.nullifiers.add(nullifier)
            self.counts[data["candidate_id"]] += 1
            self.total += 1
        elif kind == "ELECTION_CLOSE":
            if self.status != "open":
                raise ContractError("Election is not open")
            self.status = "closed"
        else:
            raise ContractError(f"Unknown transaction type {kind!r}")

    def results(self) -> Dict[str, Any]:
        """Return the tally; the election must be configured."""
        return {
            "status": self.status,
            "total": self.total,
            "candidates": [
                {"id": c["id"], "name": c["name"], "votes": self.counts[c["id"]]}
                for c in self.config["candidates"]
            ],
        }

    @classmethod
    def replay(cls, chain: List[Dict[str, Any]]) -> "VotingContract":
        """Rebuild the state from a chain.

        Args:
            chain: list of blocks.

        Returns:
            A new contract with every transaction applied.

        Raises:
            ContractError: if a transaction is rejected.
        """
        contract = cls()
        for block in chain:
            for tx in block["transactions"]:
                contract.apply_tx(tx)
        return contract