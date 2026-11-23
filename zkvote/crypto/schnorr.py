from random import randint
from zkvote.crypto.hashing import hash_to_challenge

def generate_keypair(p: int, q: int, g: int) -> tuple[int, int]:
    """"
    Generates a private key x and a public key h for the given group parameters p, q, and g.
    """
    # Generate the private key x:
    x = randint(221, q - 1)

    # Generate the public key h
    h = pow(g, x, p)
    return x, h

def is_valid_commitment(u: int, q: int, p: int) -> bool:
    """
    Checks if the commitment u is valid for the given group parameters q and p.
    We check if u^q mod p == 1, which is a necessary condition for u to be a valid commitment in the group,
    because u is an element of the subgroup of order q.
    """
    return pow(u, q, p) == 1

def generate_challenge(q: int) -> int:
    """
    Generates a random challenge c in the range [2, q-1].
    """
    return randint(2, q - 1)

def verify_schnorr(g: int, z: int, p: int, u: int, h: int, c: int) -> bool:
    """
    Verifies the zero-knowledge proof by checking if g^z mod p == (u * h^c) mod p.
    This equation is derived from the properties of the Schnorr protocol.
    """
    return pow(g, z, p) == (u * pow(h, c, p)) % p

def generate_fiat_shamir_challenge(g: int, p: int, q: int, h: int, u: int, aux: str) -> int:
    """
    Generates a challenge using the Fiat-Shamir heuristic, which transforms an interactive proof into a non-interactive one.
    Args:
        g (int): The generator of the group.
        p (int): A prime number such that p = kq + 1 for some integer k.
        q (int): A prime number representing the order of the group.
        h (int): The public key.
        u (int): The commitment.
        aux (str): Any auxiliary data to include in the challenge generation.
    Returns:
        int: The generated challenge.
    """
    return hash_to_challenge(q, "SchnorrFiatShamir", p, q, g, h, u, aux)

def verify_fiat_shamir(g: int, z: int, p: int, q: int, u: int, h: int, c: int, aux: str) -> bool:
    """
    Verifies the zero-knowledge proof using the Fiat-Shamir transformation.
    Args:
        g (int): The generator of the group.
        z (int): The response from the prover.
        p (int): A prime number such that p = kq + 1 for some integer k.
        q (int): A prime number representing the order of the group.
        u (int): The commitment.
        h (int): The public key.
        c (int): The challenge.
        aux (str): Any auxiliary data to include in the challenge generation.
    Returns:
        bool: True if the proof is valid, False otherwise.
    """
    # Check if the commitment u is valid for the given group parameters q and p
    if not is_valid_commitment(u, q, p):
        return False
    
    # Check if the response z is within the valid range [0, q-1]
    if not (0 <= z < q):
        return False

    # Generate the challenge using the Fiat-Shamir heuristic and compare it with the provided challenge c
    if c != generate_fiat_shamir_challenge(g, p, q, h, u, aux):
        return False

    return verify_schnorr(g, z, p, u, h, c)

def make_plain_aux(vote: str) -> str:
    """
    Creates an auxiliary string for a plain vote.
    Putting the vote inside the auxiliary string binds the proof to the vote.
    If anyone changes the vote, the hash will change, invalidating the proof.
    Args:
        vote (str): The vote to be included in the auxiliary string.
    Returns:
        str: The auxiliary string containing the vote.
    """
    return f"zkvote-poc|vote={vote}"

def make_aux(a: int, b: int) -> str:
    """
    Creates an auxiliary string for an encrypted ballot (a, b).
    Putting the ballot inside the auxiliary string binds the proof to the ballot.
    If anyone changes the ballot, the hash will change, invalidating the proof.
    Args:
        a (int): The first component of the ballot.
        b (int): The second component of the ballot.
        Putting  the ballot inside aux binds the proof to the ballot.
        If anyone changes the ballot, the hash of the auxiliary string will change, invalidating the proof.
    Returns:
        str: The auxiliary string containing the ballot.
    """
    return f"zkvote-poc|ballot=({a},{b})"