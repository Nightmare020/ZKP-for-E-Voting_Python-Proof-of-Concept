from random import randint

def generate_keypair(p, q, g):
    """"
    Generates a private key x and a public key h for the given group parameters p, q, and g.
    """
    # Generate the private key x:
    x = randint(221, q - 1)

    # Generate the public key h
    h = pow(g, x, p)
    return x, h

def is_valid_commitment(u, q, p):
    """
    Checks if the commitment u is valid for the given group parameters q and p.
    We check if u^q mod p == 1, which is a necessary condition for u to be a valid commitment in the group,
    because u is an element of the subgroup of order q.
    """
    return pow(u, q, p) == 1

def generate_challenge(q):
    """
    Generates a random challenge c in the range [2, q-1].
    """
    return randint(2, q - 1)

def verify_schnorr(g, z, p, u, h, c):
    """
    Verifies the zero-knowledge proof by checking if g^z mod p == (u * h^c) mod p.
    This equation is derived from the properties of the Schnorr protocol.
    """
    return pow(g, z, p) == (u * pow(h, c, p)) % p