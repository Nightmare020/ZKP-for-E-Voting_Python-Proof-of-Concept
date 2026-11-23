from random import randint
from zkvote.crypto.schnorr import generate_fiat_shamir_challenge

def generate_nonce(q: int) -> int:
    """
    Generates a random nonce r in the range [4, q-1].
    Args:
        q (int): The prime number for the group.
    Returns:
        int: The generated nonce r.
    """
    return randint(4, q - 1)

def generate_commitment(g: int, r: int, p: int) -> int:
    """
    Generates a commitment u using the generator g, nonce r, and prime p.
    The commitment is calculated as u = g^r mod p.
    Args:
        g (int): The generator for the group.
        r (int): The nonce.
        p (int): The prime number for the modulus.
    Returns:
        int: The generated commitment u.
    """
    return pow(g, r, p)

def generate_response(r: int, x: int, c: int, q: int) -> int:
    """
    Generates a response z using the nonce r, private key x, challenge c, and prime q.
    The response is calculated as z = (r + x * c) mod q.
    Args:
        r (int): The nonce.
        x (int): The private key.
        c (int): The challenge.
        q (int): The prime number for the group.
    Returns:
        int: The generated response z.
    """
    return (r + x * c) % q

def generate_fiat_shamir_proof(g: int, p: int, q: int, x: int, h: int, aux: str) -> tuple[int, int, int]:
    """
    Generates a zero-knowledge proof using the Fiat-Shamir transformation.
    The steps are teh same as in the interactive version, only the challenge c comes from a hash function instead of the verifier.
    Args:
        g (int): The generator of the group.
        p (int): A prime number such that p = kq + 1 for some integer k.
        q (int): A prime number representing the order of the group.
        x (int): The private key.
        h (int): The public key.
        aux (str): Any auxiliary data to include in the challenge generation.
    Returns:
        tuple: A tuple containing the commitment u, the challenge c, and the response z.
    """
    r = generate_nonce(q) # Generate a random nonce r
    u = generate_commitment(g, r, p) # Generate the commitment u
    c = generate_fiat_shamir_challenge(g, p, q, h, u, aux) # Generate the challenge c using the Fiat-Shamir transformation
    z = generate_response(r, x, c, q) # Generate the response z
    return u, c, z