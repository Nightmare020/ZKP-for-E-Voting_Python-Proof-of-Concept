from print_color import print
from zkvote.crypto.schnorr import is_valid_commitment, generate_challenge, verify_schnorr
from zkvote.crypto.schnorr import verify_fiat_shamir

# The valid voting options
VALID_VOTES = ["PP", "PSOE", "Frente Amplio", "VOX", "Blank"]

# The public bulletin board for storing and displaying votes
# Every accepted vote is stored and displayed on the bulletin board.
BOARD: list[dict[str, int]] = []

# The bulleting board for votes sent in plain text, anyone can read them.
PLAIN_BOARD: list[dict[str, int | str]] = []

def receive_commitment(u: int, q: int, p: int) -> int | None:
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

def receive_response(z: int, c: int, g: int, p: int, u: int, h: int) -> bool:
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

def receive_fiat_shamir_proof(u: int, c: int, z: int, g: int, p: int, q: int, h: int, aux: str) -> bool:
    """
    Receives a zero-knowledge proof using the Fiat-Shamir transformation and verifies it in one step.
    Args:
        u (int): The commitment received from the sender.
        c (int): The challenge that was sent to the sender.
        z (int): The response received from the sender.
        g (int): The generator for the group.
        p (int): The prime number for the modulus.
        q (int): The prime number for the group order.
        h (int): The public key of the sender.
        aux (str): Any auxiliary data to include in the challenge generation.
    Returns:
        bool: True if the proof is valid, False otherwise.
    """
    # Check if the commitment u is valid for the given group parameters q and p
    if not is_valid_commitment(u, q, p):
        print("Invalid commitment received.")
        return False

    # Verify the zero-knowledge proof using the Fiat-Shamir transformation
    return verify_fiat_shamir(g, z, p, q, u, h, c, aux)

def publish_plain_vote(vote: str, u: int, c: int, z: int) -> None:
    """
    Publishes a plain vote to the bulletin board.
    Args:
        vote (str): The vote to be published.
        u (int): The commitment associated with the vote.
        c (int): The challenge associated with the vote.
        z (int): The response associated with the vote.
    Returns:
        None
    """
    PLAIN_BOARD.append({
        "vote": vote,
        "u": u,
        "c": c,
        "z": z
    })

def publish_vote(a: int, b: int, u: int, c: int, z: int) -> None:
    """
    Publishes a vote to the bulletin board.
    Args:
        a (int): The first component of the vote.
        b (int): The second component of the vote.
        u (int): The commitment associated with the vote.
        c (int): The challenge associated with the vote.
        z (int): The response associated with the vote.
    Returns:
        None
    """
    BOARD.append({
        "a": a,
        "b": b,
        "u": u,
        "c": c,
        "z": z
    })