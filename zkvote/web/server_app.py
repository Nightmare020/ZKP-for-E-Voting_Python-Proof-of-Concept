from typing import Any
from bottle import run, post, request, abort
from print_color import print
from zkvote.voting.bulletin_board import receive_commitment, receive_response
from zkvote.voting.bulletin_board import receive_fiat_shamir_proof, publish_vote, publish_plain_vote, VALID_VOTES, BOARD, PLAIN_BOARD
from zkvote.crypto.schnorr import make_aux, make_plain_aux, is_valid_commitment
from zkvote.voting.tally import tally
from zkvote.voting.writer import writer_update, read_vote_tally

def show_tally() -> None:
    """
    Prints the votes counted so far, read from the vote counter file.
    The file keeps the votes of every previous run, so the tally is always up to date.
    """
    counts = read_vote_tally()
    so_far = {party: counts.get(party, 0) for party in VALID_VOTES}
    print(f"{so_far}\n\n", tag_color='green', tag="TALLY so far (all runs)", color='white')

def old_vote_receiver(p: int, q: int, g: int, h: int) -> None:
    """
    This function sets up a simple web server to receive votes using the Schnorr protocol.
    It handles two stages:
    Stage 1: Receives the ephemeral sign u from the sender and sends back a challenge c.
    Stage 2: Receives the response z from the sender and validates it against the provided parameters.
    Args:
        p (int): The prime number for the modulus.
        q (int): The prime number for the group.
        g (int): The generator for the group.
        h (int): The public key of the sender.
    Returns:
        None
    """
    c = 0
    stage = 1
    u = -99
    @post("/vote_schnorr")
    def bottle_serv() -> Any:
        nonlocal stage, u, c
        if stage == 1:
            u = int(request.json.get('u'))
            challenge = receive_commitment(u, q, p)
            if challenge is not None:
                c = challenge
                stage = 2
                return {'c': c}  # bottle automatically returns this in a response
            else:
                abort(400, "Invalid Input")
        if stage == 2:
            z = request.json.get('z')
            if z != 0:
                if receive_response(z, c, g, p, u, h):
                    print("Vote received successfully")
                    # reset stage to allow for another person to verify
                    stage = 1
                    return {'return code': 'Verifier Acknowledged ZKP secret key possessed by sender'}
                else:
                    # reset stage to allow for another person to verify
                    stage = 1
                    return {'return code': 'failed'}

        abort(400, "Invalid stage or request")
        return {"foo": stage}

    run(host='localhost', port=8082, debug=True, reloader=False)
    pass

def fs_vote_receiver(p: int, q: int, g: int, h: int) -> None:

    @post("/vote_fs")
    def bottle_serv_fs() -> dict[str, int | str]:
        vote = request.json.get('vote') # the vote in plain text
        u = request.json.get('u') # commitment
        c = request.json.get('c') # challenge
        z = request.json.get('z') # response

        # Check if any of the required parameters are missing
        if vote is None or u is None or c is None or z is None:
            abort(400, "Missing parameters in the request")
        
        # The server can read the vote, so it checks it is a valid option before accepting the proof
        if vote not in VALID_VOTES:
            return {'return code': 'failed: invalid vote'}

        # Rebuild aux from the vote received
        # If the vote was changed on the way, the challenge will not match the reconstructed auxiliary data
        aux = make_plain_aux(vote)

        # Verify the zero-knowledge proof using the Fiat-Shamir transformation
        if not receive_fiat_shamir_proof(u, c, z, g, p, q, h, aux):
            return {'return code': 'failed'}

        # No decryption needed, publish the vote directly
        publish_plain_vote(vote, u, c, z)
        writer_update(vote)
        print("Fiat-Shamir proof received successfully: plain vote published on the bulletin board")

        # The votes are counted on the bulletin board, and anyone can read them
        votes = [entry['vote'] for entry in PLAIN_BOARD]
        print(f"{votes}\n\n", tag_color='red', tag="BOARD (anyone can read the votes)", color='white')
        show_tally()
        return {'return code': f"success. Vote '{vote}' accepted, verifier acknowledged the proof"}

    # Show the votes from previous runs, so the tally is up to date from the start
    show_tally()
    # run the server for receiving plain votes
    run(host='localhost', port=8082, debug=True, reloader=False)

def enc_vote_receiver(p: int, q: int, g: int, h: int, pk: int, sk: int) -> None:
    """
    This function sets up a simple web server to receive votes using the Fiat-Shamir transformation.
    It handles the reception of a zero-knowledge proof in one step, verifying the commitment, challenge, and response.
    Args:
        p (int): The prime number for the modulus.
        q (int): The prime number for the group.
        g (int): The generator for the group.
        h (int): The public key of the sender.
        pk (int): The public key of the election server.
        sk (int): The private key of the election server.
    Returns:
        None
    """
    @post("/vote_enc")
    def bottle_serv_enc() -> dict[str, int | str]:
        a = request.json.get('a') # encrypted vote component a
        b = request.json.get('b') # encrypted vote component b
        u = request.json.get('u') # commitment
        c = request.json.get('c') # challenge
        z = request.json.get('z') # response

        # Check if any of the required parameters are missing
        if a is None or b is None or u is None or c is None or z is None:
            abort(400, "Missing parameters in the request")

        # The ballot must be made of group elements, same check as u
        if not (is_valid_commitment(a, q, p) and is_valid_commitment(b, q, p)):
            return {'return code': f'failed: the ballot is not in the group'}

        # Rebuild aux from the ballot received
        #If the ballot was changed on the way, the challenge will not match
        aux = make_aux(a, b)

        # Verify the zero-knowledge proof using the Fiat-Shamir transformation
        if not receive_fiat_shamir_proof(u, c, z, g, p, q, h, aux):
            return {'return code': 'failed'}
    
        publish_vote(a, b, u, c, z)
        print("Fiat-Shamir proof received successfully: encrypted ballot published on the bulletin board")

        # Tally the votes on the bulletin board
        results = tally(BOARD, VALID_VOTES, g, p, q, pk, sk)
        print(f"Tally results: {results}\n\n", tag_color='green', tag="RESULTS", color='white')
        return {'return code': 'success. Encrypted ballot accepted, verifier acknowledged ZKP secret key possessed by sender'}

    # run the server to listen for incoming requests on the specified host and port
    run(host='localhost', port=8082, debug=True, reloader=False)