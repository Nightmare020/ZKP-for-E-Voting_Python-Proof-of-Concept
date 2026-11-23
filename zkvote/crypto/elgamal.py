from secrets import randbelow

def encode_vote(vote: str, options: list, g: int, p: int) -> int:
    """
    Encode a vote as a power of the generator g modulo p.
    The vote is mapped to an index in the options list, and the encoded value is g^(index + 1) mod p.
    It turns a vote into a group of elements, so that it can be encrypted, where option i become g^i
    For example, with options ["A", "B", "C"], a vote for "B" is encoded as g^2 mod p.
    Args:
        vote (str): The vote to encode.
        options (list): The list of options.
        g (int): The generator.
        p (int): The modulus.

    Returns:
        int: The encoded vote.
    """
    return pow(g, options.index(vote) + 1, p)

def decode_vote(m: int, options: list, g: int, p: int) -> str | None:
    """
    Decode an encoded vote back to the original option by comparing it with g^i mod p for each option index i.
    Args:
        m (int): The encoded vote.
        options (list): The list of options.
        g (int): The generator.
        p (int): The modulus.

    Returns:
        str: The decoded option, or None if not found.
    """
    for i, option in enumerate(options, start=1):
        # Compare the encoded vote with g^i mod p for the current option index i.
        if pow(g, i, p) == m:
            # If the encoded vote matches g^i mod p, return the corresponding vote option.
            return option
    return None

def encrypt(m: int, pk: int, g: int, p: int, q: int) -> tuple[int, int]:
    """
    Encrypt a message m using ElGamal encryption with the election public key pk.
    Args:
        m (int): The message to encrypt.
        pk (int): The election public key.
        g (int): The generator.
        p (int): The modulus.
        q (int): The order of the generator.

    Returns:
        tuple: The encrypted message as a pair (a, b).
    """
    # New secret randomness for every ballot.
    k = randbelow(q - 1) + 1

    # a = g^k mod p
    a = pow(g, k, p)
    
    # b = m * pk^k mod p
    b = (m * pow(pk, k, p)) % p
    return a, b

def decrypt(a: int, b: int, sk: int, p: int) -> int:
    """
    Decrypt an ElGamal ciphertext (a, b) using the election secret key sk.
    Args:
        a (int): The first component of the ciphertext.
        b (int): The second component of the ciphertext.
        sk (int): The election (voter) secret key.
        p (int): The modulus.

    Returns:
        int: The decrypted message (the encoded vote).
    """
    # a^sk mod p = g^(k * sk) mod p = pk^k mod p, which is the same mask the voter used
    mask = pow(a, sk, p)

    # m = b / mask(pow(..., -1, p) is used to compute the modular inverse of mask modulo p)
    return (b * pow(mask, -1, p)) % p