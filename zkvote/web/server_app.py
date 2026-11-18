from typing import Any
from bottle import run, post, request, abort
from print_color import print
from zkvote.voting.bulletin_board import receive_commitment, receive_response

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