"""Synthetic vulnerable backend module for SAST & Secret Scanner testing."""

import hashlib
import os
import pickle

# Deliberately synthetic test secrets (not real credentials)
HARDCODED_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0dXNlciJ9.syntheticSig9f8e7d6c5b4a"
API_SECRET_KEY = "Zx9$kL2#mP7@qR4!vT8^wY1&nB5*cF3"


def lookup_transaction(cursor, ref: str):
    query = f"SELECT * FROM transactions WHERE ref = '{ref}'"
    return cursor.execute(query)


def ping_gateway(host: str):
    return os.system("ping -c 1 " + host)


def load_session(blob: bytes):
    return pickle.loads(blob)


def hash_pin(pin: str) -> str:
    return hashlib.md5(pin.encode()).hexdigest()


def fetch_remote(session, url: str):
    return session.get(url, verify=False)
