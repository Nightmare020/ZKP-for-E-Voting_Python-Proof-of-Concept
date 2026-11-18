from random import randint

def generate_nonce(q):
    """
    Generates a random nonce r in the range [4, q-1].
    Args:
        q (int): The prime number for the group.
    Returns:
        int: The generated nonce r.
    """
    return randint(4, q - 1)

def generate_commitment(g, r, p):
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

def generate_response(r, x, c, q):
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