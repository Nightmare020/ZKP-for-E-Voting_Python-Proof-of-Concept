from zkvote.crypto.schnorr import is_valid_commitment, generate_challenge, verify_schnorr
from print_color import print

def receive_commitment(u, q, p):
    """
    Receives a commitment u and verifies its validity.
    If the commitment is valid, generates and returns a challenge c.
    Args:
        u (int): The commitment received from the sender.
        q (int): The prime number for the group.
        p (int): The prime number for the modulus.
    Returns:
        int: The generated challenge c, or None if the commitment is invalid.
    """
    if is_valid_commitment(u, q, p):
        return generate_challenge(q)
    
    return None

def receive_response(z, c, g, p, u, h):
    """
    Receives a response z and verifies it against the provided parameters.
    Args:
        z (int): The response received from the sender.
        c (int): The challenge that was sent to the sender.
        g (int): The generator for the group.
        p (int): The prime number for the modulus.
        u (int): The commitment received from the sender.
        h (int): The public key of the sender.
    Returns:
        bool: True if the response is valid, False otherwise.
    """
    return verify_schnorr(g, z, p, u, h, c)