"""ElGamal re-encryption mixnet with Chaum-Pedersen proofs.

Ciphertexts live in the quadratic residue subgroup of a safe prime field.  A
mix round re-encrypts every ciphertext in order and attaches a proof that the
same re-encryption factor was applied to both halves.  The ceremony is
sequential: open, add one re-encryption per element, seal the Fiat-Shamir
challenge, verify, then decrypt the mixed batch.
"""

from __future__ import annotations

import hashlib

_P = 2305843009213699919
_Q = 1152921504606849959
_G = 4
_MAX_BATCH = 16
_MAX_MESSAGE = 1000
_SEED_LEN = 32
_SECRET_DOMAIN = b"elgamal-secret|"
_CHALLENGE_DOMAIN = b"elgamal-reencrypt|"


def _pow(base, exponent):
    return pow(base, exponent, _P)


def _check_secret(secret):
    """Validate a scalar in the order-Q subgroup's exponent range."""
    if type(secret) is not int or not (1 <= secret < _Q):
        raise ValueError("invalid secret")
    return secret


def _in_group(value):
    """Membership in the quadratic residue subgroup of order _Q."""
    return type(value) is int and 1 <= value < _P and pow(value, _Q, _P) == 1


def _check_group(value):
    if not _in_group(value):
        raise ValueError("invalid group element")
    return value


def _check_ciphertext(ciphertext):
    if not isinstance(ciphertext, (tuple, list)) or len(ciphertext) != 2:
        raise ValueError("invalid ciphertext")
    first = _check_group(ciphertext[0])
    second = _check_group(ciphertext[1])
    return (first, second)


def keygen(seed):
    """Derive a secret scalar and its public key deterministically from a seed.

    The seed must be exactly 32 bytes; a wrong length or type is rejected
    outright rather than silently padded or truncated.  The public key is
    derived from the same secret, so one seed fixes the whole keypair.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != _SEED_LEN:
        raise ValueError("invalid seed")
    digest = hashlib.sha256(_SECRET_DOMAIN + bytes(seed)).digest()
    secret = int.from_bytes(digest, "big") % (_Q - 1) + 1
    return {"secret": secret, "public": _pow(_G, secret)}


def encrypt(public, message, nonce):
    """Encrypt a small integer message with a caller supplied nonce.

    Only messages in 1..1000 and nonces in 1..Q-1 are accepted.  The mask is
    the public key raised to the nonce, so distinct nonces yield distinct
    ciphertexts.  Both halves are checked to lie in the order-Q subgroup.
    """
    public = _check_group(public)
    if type(message) is not int or not (1 <= message <= _MAX_MESSAGE):
        raise ValueError("invalid message")
    nonce = _check_secret(nonce)
    first = _pow(_G, nonce)
    second = message * _pow(public, nonce) % _P
    return (_check_group(first), _check_group(second))


def decrypt(secret, ciphertext):
    """Recover the message from one ciphertext.

    The masking factor is reconstructed from the first half, so a wrong
    secret or a tampered half cannot yield the plaintext.  Out-of-range or
    out-of-subgroup elements raise instead of returning garbage.
    """
    secret = _check_secret(secret)
    first, second = _check_ciphertext(ciphertext)
    mask = _pow(first, secret)
    return second * pow(mask, -1, _P) % _P


def begin_mix(public, batch):
    """Stage 1: validate a non-empty batch and open a mix round."""
    public = _check_group(public)
    if not isinstance(batch, (list, tuple)) or not (1 <= len(batch) <= _MAX_BATCH):
        raise ValueError("invalid batch")
    checked = [_check_ciphertext(item) for item in batch]
    return {
        "phase": "opened",
        "public": public,
        "batch": checked,
        "mixed": [],
        "proofs": [],
        "challenge": [],
        "responses": [],
    }


def add_reencryption(state, nonce, proof_nonce):
    """Stage 2: re-encrypt the next ciphertext and commit to the factor.

    Re-encryption proceeds strictly in batch order: the element at index
    len(mixed) is processed next.  Calls outside the opened phase or beyond
    the batch length are rejected.
    """
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    index = len(state["mixed"])
    if index >= len(state["batch"]):
        raise ValueError("batch full")
    nonce = _check_secret(nonce)
    proof_nonce = _check_secret(proof_nonce)
    public = state["public"]
    first, second = state["batch"][index]
    mixed = (
        first * _pow(_G, nonce) % _P,
        second * _pow(public, nonce) % _P,
    )
    commitment = (_pow(_G, proof_nonce), _pow(public, proof_nonce))
    advanced = dict(state)
    advanced["mixed"] = state["mixed"] + [mixed]
    advanced["proofs"] = state["proofs"] + [
        {
            "index": index,
            "source": (first, second),
            "target": mixed,
            "commitment": commitment,
            "nonce": nonce,
            "proof_nonce": proof_nonce,
        }
    ]
    return advanced


def _challenge(public, index, source, target, commitment):
    """Fiat-Shamir challenge binding every transcript element.

    Binds the public key, the index, both halves of the source ciphertext,
    both halves of the target ciphertext and both commitment halves.
    Replacing any one of them changes the challenge.
    """
    payload = _CHALLENGE_DOMAIN
    payload += b"|".join(
        str(value).encode()
        for value in (
            public,
            index,
            source[0],
            source[1],
            target[0],
            target[1],
            commitment[0],
            commitment[1],
        )
    )
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % _Q


def seal_mix(state):
    """Stage 3: derive the challenges and the proof responses.

    Idempotent: sealing an already sealed (and not yet verified) session
    returns the same session with the same challenges and responses.
    """
    if not isinstance(state, dict):
        raise ValueError("bad phase")
    if state.get("phase") == "sealed":
        return state
    if state.get("phase") != "opened":
        raise ValueError("bad phase")
    if len(state["mixed"]) != len(state["batch"]):
        raise ValueError("incomplete batch")
    challenges = []
    responses = []
    for proof in state["proofs"]:
        challenge = _challenge(
            state["public"],
            proof["index"],
            proof["source"],
            proof["target"],
            proof["commitment"],
        )
        challenges.append(challenge)
        responses.append(
            (proof["proof_nonce"] + challenge * proof["nonce"]) % _Q
        )
    sealed = dict(state)
    sealed["challenge"] = challenges
    sealed["responses"] = responses
    sealed["phase"] = "sealed"
    return sealed


def verify_mix(state):
    """Stage 4: check every re-encryption proof and the batch shape.

    Each proof must satisfy both Chaum-Pedersen equations (one per ciphertext
    half) and its stored challenge must equal the challenge recomputed from
    the bound transcript elements.  Any substitution makes verification
    return False.  On success the session advances to the verified phase.
    """
    if not isinstance(state, dict):
        raise ValueError("bad phase")
    if state.get("phase") == "verified":
        return True
    if state.get("phase") != "sealed":
        raise ValueError("bad phase")
    public = state["public"]
    if (
        len(state["proofs"]) != len(state["batch"])
        or len(state["mixed"]) != len(state["batch"])
        or len(state["challenge"]) != len(state["batch"])
        or len(state["responses"]) != len(state["batch"])
    ):
        return False
    for position, (proof, challenge, response) in enumerate(
        zip(state["proofs"], state["challenge"], state["responses"])
    ):
        if not isinstance(proof, dict) or proof.get("index") != position:
            return False
        try:
            source = proof["source"]
            target = proof["target"]
            commitment = proof["commitment"]
        except (KeyError, TypeError):
            return False
        if not (
            isinstance(source, (tuple, list))
            and isinstance(target, (tuple, list))
            and isinstance(commitment, (tuple, list))
            and len(source) == 2
            and len(target) == 2
            and len(commitment) == 2
            and all(_in_group(value) for value in (*source, *target, *commitment))
        ):
            return False
        if challenge != _challenge(
            public, proof["index"], source, target, commitment
        ):
            return False
        if type(response) is not int or not (0 <= response < _Q):
            return False
        if type(challenge) is not int or not (0 <= challenge < _Q):
            return False
        factor_first = target[0] * pow(source[0], -1, _P) % _P
        factor_second = target[1] * pow(source[1], -1, _P) % _P
        # g^r == commitment0 · factor_first^c
        if _pow(_G, response) != commitment[0] * _pow(factor_first, challenge) % _P:
            return False
        # y^r == commitment1 · factor_second^c
        if _pow(public, response) != commitment[1] * _pow(factor_second, challenge) % _P:
            return False
    verified = dict(state)
    verified["phase"] = "verified"
    state.clear()
    state.update(verified)
    return True


def decrypt_batch(secret, state):
    """Final stage: decrypt every mixed ciphertext in batch order."""
    secret = _check_secret(secret)
    if not isinstance(state, dict) or state.get("phase") != "verified":
        raise ValueError("bad phase")
    if len(state["mixed"]) != len(state["batch"]):
        raise ValueError("incomplete batch")
    return [decrypt(secret, ciphertext) for ciphertext in state["mixed"]]
