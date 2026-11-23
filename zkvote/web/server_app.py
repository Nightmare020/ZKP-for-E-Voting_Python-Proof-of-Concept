from typing import Any
from bottle import run, post, request, abort
from print_color import print
from zkvote.voting.bulletin_board import receive_commitment, receive_response
from zkvote.voting.bulletin_board import receive_fiat_shamir_proof, publish_vote, VALID_VOTES, BOARD
from zkvote.crypto.schnorr import make_aux
from zkvote.voting.writer import writer_update

def old_vote_receiver(p, q, g, h) -> None:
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
    u = None
    @post("/vote")
    def bottle_serv() -> Any:
        nonlocal stage, u, c
        if stage == 1:
            u = request.json.get('u')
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

def fs_vote_receiver(p, q, g, h) -> None:
    """
    This function sets up a simple web server to receive votes using the Fiat-Shamir transformation.
    It handles the reception of a zero-knowledge proof in one step, verifying the commitment, challenge, and response.
    Args:
        p (int): The prime number for the modulus.
        q (int): The prime number for the group.
        g (int): The generator for the group.
        h (int): The public key of the sender.
    Returns:
        None
    """
    @post("/vote_fs")
    def bottle_serv_fs() -> Any:
        vote = request.json.get('vote') # the vote to be published (plaintext for now)
        u = request.json.get('u') # commitment
        c = request.json.get('c') # challenge
        z = request.json.get('z') # response

        # Check if any of the required parameters are missing
        if vote is None or u is None or c is None or z is None:
            abort(400, "Missing parameters in the request")

        # Only accept the official voting options
        if vote not in VALID_VOTES:
            return {'return code': f'failed: {vote} is not a valid voting option'}

        # Rebuild aux from the vote received
        #If the vote was changed on the way, the challenge will not match
        aux = make_aux(vote)

        # Verify the zero-knowledge proof using the Fiat-Shamir transformation
        if receive_fiat_shamir_proof(u, c, z, g, p, q, h, aux):
            writer_update(vote)
            #publish_vote(vote, u, c, z) unsure if necessary anymore

            print("Fiat-Shamir proof received successfully")
            print(f"Vote '{vote}' accepted. Votes on the board: {[entry['vote'] for entry in BOARD]}")
            return {'return code': f"Vote '{vote}' accepted: Verifier acknowledge ZKP secret key possessed by sender"}
        else:
            return {'return code': 'failed'}

    # run the server to listen for incoming requests on the specified host and port
    run(host='localhost', port=8082, debug=True, reloader=False)