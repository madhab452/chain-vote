"""Registrar: checks eligibility and issues ONE blind signature per voter.

The registrar knows WHO is eligible and WHETHER they already received a credential.
It never learns the token it signs, so it cannot link a ballot on the chain to a voter.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

from blind_sig import sign_blinded

_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
VOTER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


class RegistrarError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def new_access_code():
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def _normalize_code(code):
    return re.sub(r"[\s-]", "", str(code)).upper()


class Registrar:
    ITERATIONS = 100_000  # PBKDF2 work factor (the simulation lowers it for speed)
    MAX_FAILURES = 5
    LOCK_SECONDS = 300

    def __init__(self, path, key):
        self.path = path
        self.key = key
        self.lock = threading.RLock()
        self.voters = {}  # voter_id -> {"salt": hex, "hash": hex, "issued": bool}
        self._failures = {}  # voter_id -> consecutive failures (memory only)
        self._locked_until = {}  # voter_id -> epoch seconds (memory only)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                self.voters = json.load(f)

    # helpers
    def _hash(self, code, salt):
        return hashlib.pbkdf2_hmac("sha256", _normalize_code(code).encode(), salt, self.ITERATIONS).hex()

    def _save(self):
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.voters, f, indent=2)
        os.replace(tmp, self.path)

    # admin
    def add_voter(self, voter_id):
        if not isinstance(voter_id, str) or not VOTER_ID_RE.match(voter_id):
            raise RegistrarError("Voter ID must be 1-32 characters: letters, digits, _ . -")
        voter_id = voter_id.upper()
        with self.lock:
            if voter_id in self.voters:
                raise RegistrarError("Voter ID already exists", 409)
            code = new_access_code()
            salt = secrets.token_bytes(16)
            self.voters[voter_id] = {"salt": salt.hex(), "hash": self._hash(code, salt), "issued": False}
            self._save()
        return code

    def list_voters(self):
        with self.lock:
            return [{"voter_id": v, "issued": d["issued"]} for v, d in sorted(self.voters.items())]

    def voter_count(self):
        with self.lock:
            return len(self.voters)

    def issued_count(self):
        with self.lock:
            return sum(1 for d in self.voters.values() if d["issued"])

    def reset_issued(self):
        with self.lock:
            for d in self.voters.values():
                d["issued"] = False
            self._failures.clear()
            self._locked_until.clear()
            self._save()

    # issuing
    def issue(self, voter_id, access_code, blinded):
        """Verify the voter, then blind-sign. One signature per voter, ever."""
        generic = RegistrarError("Invalid voter ID or access code", 401)
        if not isinstance(voter_id, str) or not VOTER_ID_RE.match(voter_id) or not isinstance(access_code, str):
            raise generic
        voter_id = voter_id.upper()
        with self.lock:
            now = time.time()
            voter = self.voters.get(voter_id)
            if voter is None:
                self._hash(access_code, b"\x00" * 16)  # same cost as a real check (timing)
                raise generic
            if self._locked_until.get(voter_id, 0) > now:
                raise RegistrarError("Too many failed attempts for this voter ID. Try again later.", 429)
            candidate = self._hash(access_code, bytes.fromhex(voter["salt"]))
            if not hmac.compare_digest(candidate, voter["hash"]):
                self._failures[voter_id] = self._failures.get(voter_id, 0) + 1
                if self._failures[voter_id] >= self.MAX_FAILURES:
                    self._locked_until[voter_id] = now + self.LOCK_SECONDS
                    self._failures[voter_id] = 0
                raise generic
            self._failures[voter_id] = 0
            if voter["issued"]:
                raise RegistrarError("A ballot credential was already issued to this voter", 409)
            try:
                signature = sign_blinded(blinded, self.key["d"], self.key["n"])
            except ValueError as exc:
                raise RegistrarError(str(exc), 400)
            voter["issued"] = True  # recorded BEFORE the signature leaves this function
            self._save()
            return signature