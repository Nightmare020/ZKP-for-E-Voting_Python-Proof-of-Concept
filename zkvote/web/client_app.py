import time
from print_color import print
from zkvote.voting.voter import generate_nonce, generate_commitment, generate_response
from zkvote.web.voting_client import send_commitment, send_response
from zkvote.voting.voter import generate_fiat_shamir_proof
from zkvote.web.voting_client import send_fiat_shamir_proof, send_plain_vote
from zkvote.crypto.schnorr import make_aux, make_plain_aux
from zkvote.crypto.elgamal import encode_vote, encrypt
from zkvote.voting.bulletin_board import VALID_VOTES

def old_vote_sender(p: int, q: int, g: int, x: int, h: int, vote: str) -> None:
    """
    This function simulates a voting client that sends a vote using the Schnorr protocol.
    It handles two stages:
    Stage 1: Generates a nonce r, computes the commitment u, and sends it to the receiver to get a challenge c.
    Stage 2: Computes the response z using the nonce r, private key x, and challenge c, and sends it to the receiver for verification.
    Args:
        p (int): The prime modulus.
        q (int): The prime order of the subgroup.
        g (int): The generator of the subgroup.
        x (int): The private key.
        vote (str): The vote to be sent to the server.
        h (int): The public key.
    Returns:
        None
    """
    # run(host='localhost', port=8081, debug=True, reloader=True)
    time.sleep(6)
    r = generate_nonce(q)
    print(f"{r}\n\n", tag_color='yellow', tag="r", color='white', background="grey")

    c = 0
    def serv(stage: int, c: int) -> int:
        """
        Stage 1: Send the ephemeral sign u to receiver and receive the challenge c from receiver
        Stage 2: Send the z to receiver
        """
        if stage == 1:
            u = generate_commitment(g, r, p)
            print(f"{u}\n\n", tag_color='yellow', tag="u", color='white', background="grey")
            print(f"{vote}\n\n", tag_color='yellow', tag="vote", color='white', background="grey")
            c = send_commitment(u, vote)
            return c
        if stage == 2:
            z = generate_response(r, x, c, q)
            print(f"{z}\n\n", tag_color='yellow', tag="z", color='white', background="grey")
            response_code = send_response(z)
            print(str(response_code), "\n\n\n", tag_color='yellow', tag="Response", color='white')
        return -1

    for loff in range(1, 3):
        c = int(serv(loff, c))
        print(f"{c}", tag_color='yellow', tag="c", color='white', background="grey")

    print(tag_color='green', tag="Successfully showed the key worked for public key", color='white')
    print(f"{h}\n\n", tag_color='green', tag="h", color='white', background="grey")
    print(f"{x}\n\n", tag_color='green', tag="x", color='white', background="grey")

def fs_vote_sender(p: int, q: int, g: int, x: int, h: int, vote: str) -> None:

    time.sleep(6)

    # 1. Bind the vote to the proof, so the vote goes inside the Fiat-Shamir hash, in plain text
    aux = make_plain_aux(vote)
    print(f"{vote}\n\n", tag_color='yellow', tag="vote", color='white', background="grey")
    print(f"{aux}\n\n", tag_color='yellow', tag="aux", color='white', background="grey")

    # 2. Generate the zero-knowledge proof using the Fiat-Shamir transformation, but the server knows the vote from this voter
    u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, aux)
    print(f"{u}\n\n", tag_color='yellow', tag="u", color='white', background="grey")
    print(f"{c}\n\n", tag_color='yellow', tag="c", color='white', background="grey")
    print(f"{z}\n\n", tag_color='yellow', tag="z", color='white', background="grey")

    # 3. Send the plain vote and its zero-knowledge proof to the server for verification,
    # but anyone can read the vote
    response_code = send_plain_vote(vote, u, c, z)
    print(str(response_code), "\n\n\n", tag_color='yellow', tag="Response", color='white')

    print(tag_color='green', tag="Successfully showed the key worked for public key", color='white')
    print(f"{h}\n\n", tag_color='green', tag="h", color='white', background="grey")
    print(f"{x}\n\n", tag_color='green', tag="x", color='white', background="grey")
    
    

def enc_vote_sender(p: int, q: int, g: int, x: int, h: int, vote: str, pk: int) -> None:
    """
    This function simulates a voting client that sends a vote using the Fiat-Shamir transformation.
    It generates a zero-knowledge proof in one step and sends it to the receiver for verification.
    Args:
        p (int): The prime modulus.
        q (int): The prime order of the subgroup.
        g (int): The generator of the subgroup.
        x (int): The private key.
        h (int): The public key.
        vote (str): The vote to be sent to the server.
        pk (int): The public key of the election server.
    Returns:
        None
    """
    time.sleep(6)

    # The server cannot see the actual vote, only the encrypted components, 
    # so the client checks that the vote is valid before sending it.
    if vote not in VALID_VOTES:
        print(f"{vote} is not a valid option {VALID_VOTES}.", tag_color='red', tag="Error", color='white', background="grey")
        return

    # 1. Encode the vote as a group element: 1st party -> g^1, 2nd party -> g^2, 3rd party -> g^3, 4th party -> g^4, Blank -> g^5
    m = encode_vote(vote, VALID_VOTES, g, p)
    print(f"{vote}\n\n", tag_color='yellow', tag="vote", color='white', background="grey")
    print(f"{m}\n\n", tag_color='yellow', tag="encoded vote m", color='white', background="grey")

    # 2. Encrypt the code using the public key of the election server on ElGamal, 
    # so that only the holder of sk can open it
    a, b = encrypt(m, pk, g, p, q)
    print(f"{a}\n\n", tag_color='yellow', tag="a", color='white', background="grey")
    print(f"{b}\n\n", tag_color='yellow', tag="b", color='white', background="grey")

    # 3. Bind the encrypted ballot to the zero-knowledge proof, which goes inside the Fiat-Shamir hash
    aux = make_aux(a, b)

    # Generate the zero-knowledge proof using the Fiat-Shamir transformation
    u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, aux)
    print(f"{u}\n\n", tag_color='yellow', tag="u", color='white', background="grey")
    print(f"{c}\n\n", tag_color='yellow', tag="c", color='white', background="grey")
    print(f"{z}\n\n", tag_color='yellow', tag="z", color='white', background="grey")

    # Send the zero-knowledge proof to the receiver and receive the response code
    response_code = send_fiat_shamir_proof(a, b, u, c, z)
    print(str(response_code), "\n\n\n", tag_color='yellow', tag="Response", color='white')

    print(tag_color='green', tag="Successfully showed the key worked for public key", color='white')
    print(f"{h}\n\n", tag_color='green', tag="h", color='white', background="grey")
    print(f"{x}\n\n", tag_color='green', tag="x", color='white', background="grey")