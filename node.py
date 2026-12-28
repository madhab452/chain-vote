"""ElectionNode: ties together the chain, mempool, voting contract and registrar."""
import json
import os
import secrets
import threading
from typing import Any, Dict, List, Optional

from blind_sig import load_or_create_key, public_key_hex
from blockchain import GENESIS_PREV, make_tx, mine_block, validate_chain
from registrar import Registrar
from voting_contract import ContractError, VotingContract

MAX_BLOCK_TXS = 500
DEFAULT_TITLE = "Student Council Election 2026"
DEFAULT_CANDIDATES = ["Alice Johnson", "Bob Smith", "Carla Mendes"]


class ElectionNode:
    def __init__(self, data_dir: str = "data", difficulty: int = 3, key_bits: int = 2048, seed_demo: bool = True) -> None:
        """Load the saved election, or create one.

        Args:
            data_dir: folder for the key, voters and chain.
            difficulty: proof-of-work digits for a new election.
            key_bits: registrar key length for a new key.
            seed_demo: add ten demo voters to a new election with no voters.

        Raises:
            RuntimeError: if the stored chain is invalid.
        """
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.difficulty = difficulty
        self.lock = threading.RLock()
        self.key = load_or_create_key(os.path.join(data_dir, "registrar_key.json"), key_bits)
        self.registrar = Registrar(os.path.join(data_dir, "voters.json"), self.key)
        self.chain_path = os.path.join(data_dir, "chain.json")
        self.chain = []
        self.pending = []
        self.pending_nullifiers = set()
        self.stopping = False
        self.tx_index = {}
        self.contract = VotingContract()
        if os.path.exists(self.chain_path):
            self._load_chain()
        else:
            self.create_election(DEFAULT_TITLE, DEFAULT_CANDIDATES)
            if seed_demo and self.registrar.voter_count() == 0:
                self._seed_demo_voters()

    # lifecycle
    def _load_chain(self) -> None:
        """Read chain.json, validate it and replay it.

        Raises:
            RuntimeError: if the chain is unreadable or fails validation.
        """
        try:
            with open(self.chain_path, "r", encoding="utf-8") as f:
                chain = json.load(f)
            cfg = json.loads(chain[0]["transactions"][0]["data"])
            problems = validate_chain(chain, cfg["difficulty"])
            if problems:
                first = problems[0]
                raise RuntimeError(f"block {first['block']}: {first['error']}")
            contract = VotingContract.replay(chain)
        except (OSError, ValueError, KeyError, IndexError, TypeError, ContractError) as exc:
            raise RuntimeError(f"Stored chain is invalid or unreadable: {exc}") from exc
        except RuntimeError as exc:
            raise RuntimeError(f"Stored chain FAILED integrity validation ({exc}). Refusing to start.") from exc
        self.chain, self.contract = chain, contract
        self.difficulty = cfg["difficulty"]
        self._reindex()

    def _reindex(self) -> None:
        """Rebuild the map from transaction hash to block index."""
        self.tx_index = {tx["hash"]: b["index"] for b in self.chain for tx in b["transactions"]}

    def _save(self) -> None:
        """Write the chain to a temporary file, then rename it into place."""
        tmp = self.chain_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.chain, f, indent=2)
        os.replace(tmp, self.chain_path)

    def _seed_demo_voters(self) -> None:
        """Add voters V001 to V010 and write their codes to demo_voters.txt."""
        lines = ["Demo voters (created on first start). Delete data/ to start fresh.", ""]
        for i in range(1, 11):
            vid = f"V{i:03d}"
            lines.append(f"{vid}  {self.registrar.add_voter(vid)}")
        with open(os.path.join(self.data_dir, "demo_voters.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def create_election(self, title: Any, candidate_names: Any, reset_voters: bool = True) -> None:
        """Replace the chain with a new election.

        Args:
            title: text of 1 to 100 characters.
            candidate_names: list of 2 to 20 unique names.
            reset_voters: let every voter get a new credential.

        Raises:
            ValueError: if the title or the names are invalid.
        """
        title = (title or "").strip() if isinstance(title, str) else ""
        if not (1 <= len(title) <= 100):
            raise ValueError("Title must be 1-100 characters")
        if not isinstance(candidate_names, list):
            raise ValueError("Candidates must be a list")
        names = [n.strip() for n in candidate_names if isinstance(n, str) and n.strip()]
        if not (2 <= len(names) <= 20):
            raise ValueError("Provide between 2 and 20 candidate names")
        if len({n.casefold() for n in names}) != len(names) or any(len(n) > 60 for n in names):
            raise ValueError("Candidate names must be unique and at most 60 characters")
        config = {
            "election_id": secrets.token_hex(8),
            "title": title,
            "candidates": [{"id": f"c{i + 1}", "name": n} for i, n in enumerate(names)],
            "public_key": public_key_hex(self.key),
            "difficulty": self.difficulty,
        }
        tx = make_tx("ELECTION_CONFIG", config)
        with self.lock:
            contract = VotingContract()
            contract.apply_tx(tx)
            self.chain = [mine_block(0, GENESIS_PREV, [tx], self.difficulty)]
            self.contract = contract
            self.pending, self.pending_nullifiers = [], set()
            self._reindex()
            if reset_voters:
                self.registrar.reset_issued()
            self._save()

    # votes
    def submit_vote(self, payload: Any) -> str:
        """Validate a vote against the chain and the queue, then queue it.

        Args:
            payload: untrusted vote with candidate_id, token and signature.

        Returns:
            The transaction hash, which is the voter's receipt.

        Raises:
            ContractError: if the vote is rejected.
        """
        with self.lock:
            if self.stopping:  # a vote queued now would be lost
                raise ContractError("Server is stopping. Submit your vote again after it restarts.")
            # Raises ContractError if the vote is invalid. The nullifier identifies the ballot credential,
            # so checking queued votes too stops it being used twice before the next block is mined.
            nullifier = self.contract.validate_vote(payload, self.pending_nullifiers)
            tx = make_tx(
                "VOTE",
                {"candidate_id": payload["candidate_id"], "token": payload["token"], "signature": payload["signature"]},
            )
            # Queue the vote for the next block and mark its credential as used,
            # so a second vote with it is rejected while this one is still pending.
            self.pending.append(tx)
            self.pending_nullifiers.add(nullifier)
            return tx["hash"]

    def mine_pending(self) -> Optional[Dict[str, Any]]:
        """Mine queued votes into one block. Transactions are ordered by hash so the
        block reveals nothing about the order in which people voted.
        """
        with self.lock:
            if not self.pending:
                return None
            batch = sorted(self.pending, key=lambda t: t["hash"])[:MAX_BLOCK_TXS]
            accepted = []
            for tx in batch:
                try:
                    self.contract.apply_tx(tx)  # authoritative re-check
                    accepted.append(tx)
                except ContractError:
                    pass
            done = {t["hash"] for t in batch}
            self.pending = [t for t in self.pending if t["hash"] not in done]
            self.pending_nullifiers = set()
            for t in self.pending:  # rebuild for anything left over
                import json as _json
                from voting_contract import nullifier_of
                d = _json.loads(t["data"])
                self.pending_nullifiers.add(nullifier_of(self.contract.config["election_id"], d["token"]))
            if not accepted:
                return None
            return self._append(accepted)

    def _append(self, txs: List[Dict[str, str]]) -> Dict[str, Any]:
        """Mine a block from accepted transactions, add it to the chain and save."""
        prev = self.chain[-1]
        block = mine_block(prev["index"] + 1, prev["hash"], txs, self.difficulty)
        self.chain.append(block)
        for tx in txs:
            self.tx_index[tx["hash"]] = block["index"]
        self._save()
        return block

    def shutdown(self) -> None:
        """Refuse new votes, then mine all queued ones so a restart keeps them."""
        with self.lock:
            self.stopping = True
            while self.pending:  # one block holds at most MAX_BLOCK_TXS votes
                self.mine_pending()

    def close_election(self) -> Dict[str, Any]:
        """Mine all queued votes, then close voting.

        Returns:
            The block holding the close transaction.

        Raises:
            ContractError: if the election is not open.
        """
        with self.lock:
            if self.contract.status != "open":
                raise ContractError("Election is not open")
            while self.pending:  # one block holds at most MAX_BLOCK_TXS votes
                self.mine_pending()
            tx = make_tx("ELECTION_CLOSE", {"note": "voting closed"})
            self.contract.apply_tx(tx)
            return self._append([tx])

    # reads
    def find_tx(self, tx_hash: str) -> Dict[str, Any]:
        """Look up a receipt: pending, unknown, or confirmed with block and confirmations."""
        with self.lock:
            if any(t["hash"] == tx_hash for t in self.pending):
                return {"status": "pending"}
            idx = self.tx_index.get(tx_hash)
            if idx is None:
                return {"status": "unknown"}
            return {"status": "confirmed", "block": idx, "confirmations": len(self.chain) - idx}

    def snapshot(self) -> List[Dict[str, Any]]:
        """Return a copy of the list of blocks."""
        with self.lock:
            return list(self.chain)

    def results(self) -> Dict[str, Any]:
        """Return the tally; the election must be configured."""
        with self.lock:
            out = self.contract.results()
            out.update(blocks=len(self.chain), head_hash=self.chain[-1]["hash"], pending=len(self.pending))
            return out

    def info(self) -> Dict[str, Any]:
        """Return the election's configuration and counts for the web pages."""
        with self.lock:
            cfg = self.contract.config
            return {
                "election_id": cfg["election_id"],
                "title": cfg["title"],
                "status": self.contract.status,
                "candidates": cfg["candidates"],
                "public_key": cfg["public_key"],
                "difficulty": cfg["difficulty"],
                "blocks": len(self.chain),
                "head_hash": self.chain[-1]["hash"],
                "pending": len(self.pending),
                "votes_confirmed": self.contract.total,
                "credentials_issued": self.registrar.issued_count(),
                "eligible_voters": self.registrar.voter_count(),
            }