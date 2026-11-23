from secrets import randbelow
from zkvote.crypto.hashing import hash_to_challenge

def prove_decryption(g: int, p: int, q: int, pk: int, sk: int, a: int, b: int, m: int) -> tuple[int, int, int, int]:
    """
    Generate a zero-knowledge proof that the ciphertext (a, b) decrypts to m using sk.
    It is a Schnorr proof (with Fiat-Shamir) done on two bases at the same time, g and a.
    It shows that the same secret sk links g to pk and a to the mask, where mask = b / m.
    
    Args:
        g (int): Generator of the group.
        p (int): Prime modulus.
        q (int): Order of the group.
        pk (int): Public key.
        sk (int): Secret key.
        a (int): First component of the ciphertext.
        b (int): Second component of the ciphertext.
        m (int): Decrypted message.

    Returns:
        tuple: The decryption proof (u1, u2, c, z).
    """
    # Generate a random challenge r in the range [1, q-1], like in Shnorr.
    r = randbelow(q - 1) + 1

    # Compute the commitment values u1 (on base g) and u2 (on base a) using the random challenge r.
    u1 = pow(g, r, p)
    u2 = pow(a, r, p)

    # Compute the challenge c using the hash-to-challenge function.
    c = hash_to_challenge(q, "DecryptionProof", p, q, g, pk, a, b, m, u1, u2)

    # Compute the response z using the secret key sk and the challenge c.
    z = (r + sk * c) % q

    # Return the decryption proof as a tuple (u1, u2, c, z).
    return u1, u2, c, z

def verify_decryption(g: int, p: int, q: int, pk: int, a: int, b: int, m: int, u1: int, u2: int, c: int, z: int) -> bool:
    """
    Verifies a decryption proof using only public values, so sk is not revealed.

    Args:
        g (int): Generator of the group.
        p (int): Prime modulus.
        q (int): Order of the group.
        pk (int): Public key.
        a (int): First component of the ciphertext.
        b (int): Second component of the ciphertext.
        m (int): Decrypted message.
        u1 (int): Commitment on base g.
        u2 (int): Commitment on base a.
        c (int): Challenge.
        z (int): Response.

    Returns:
        bool: True if the proof is valid , that is m is the correct decryption of the ciphertext (a, b). False otherwise.
    """
    if c != hash_to_challenge(q, "DecryptionProof", p, q, g, pk, a, b, m, u1, u2): 
        return False

    mask = (b * pow(m, -1, p)) % p

    knows_sk = pow(g, z, p) == (u1 * pow(pk, c, p)) % p

    same_sk = pow(a, z, p) == (u2 * pow(mask, c, p)) % p

    return knows_sk and same_sk