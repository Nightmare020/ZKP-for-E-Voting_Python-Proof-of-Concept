import json as js
import requests as rq

"""
We keep this voting client separate from the client_app.py because it will make things more scalable 
when doing tests and implementing the Fiat-Shamir Transform protocol. 
For testing, we may test the sender logic without testing Bottle.
For Fiat-Shamir, we send a single message with (u, c, z), so we don't need to send a commitment and then wait for a challenge. 
We can just send the commitment, generate the challenge, and then send the response all in one go.
"""

def send_commitment(u:int, vote:str|None=None):
    """
    Sends the commitment u to the server and receives a challenge c in response.
    Args:
        u (int): The commitment to be sent to the server.
    Returns:
        int: The challenge received from the server.
    """
    if vote!=None:
        data = js.dumps({'u': u, 'vote': vote})
    else: 
        data = js.dumps({'u': u})
    headers = {'Content-Type': 'application/json'}
    response = rq.post('http://localhost:8082/vote_schnorr', data=data, headers=headers)
    print("HTTP status:", response.status_code)
    print("Response body:", response.text)
    c = int(response.json().get('c'))
    return c

def send_response(z:int):
    """
    Sends the response z to the server and receives the validation result.
    Args:
        z (int): The response to be sent to the server.
    Returns:
        str: The validation result from the server.
    """
    data = js.dumps({'z': z})
    headers = {'Content-Type': 'application/json'}
    response = rq.post('http://localhost:8082/vote_schnorr', data=data, headers=headers)
    return str(response.json().get('return code'))

def send_plain_vote(vote: str, u: int, c: int, z: int) -> str:
    """
    Sends a plain vote and its zero-knowledge proof to the server for verification.
    Args:
        vote (str): The vote to be sent to the server.
        u (int): The commitment to be sent to the server.
        c (int): The challenge to be sent to the server.
        z (int): The response to be sent to the server.
    Returns:
        str: The validation result from the server.
    """
    data = js.dumps({'vote': vote, 'u': u, 'c': c, 'z': z})
    headers = {'Content-Type': 'application/json'}
    response = rq.post('http://localhost:8082/vote_fs', data=data, headers=headers)
    return str(response.json().get('return code'))

def send_fiat_shamir_proof(a, b, u, c, z):
    """
    Sends the commitment u, challenge c, and response z to the server for verification using the Fiat-Shamir transformation in a single message.
    Args:
        a (int): The first component of the ballot.
        b (int): The second component of the ballot.
        u (int): The commitment to be sent to the server.
        c (int): The challenge to be sent to the server.
        z (int): The response to be sent to the server.
    Returns:
        str: The validation result from the server.
    """
    data = js.dumps({'a': a, 'b': b, 'u': u, 'c': c, 'z': z})
    headers = {'Content-Type': 'application/json'}
    response = rq.post('http://localhost:8082/vote_enc', data=data, headers=headers)
    return str(response.json().get('return code'))