import json as js
import requests as rq

def send_commitment(u):
    """
    Sends the commitment u to the server and receives a challenge c in response.
    Args:
        u (int): The commitment to be sent to the server.
    Returns:
        int: The challenge received from the server.
    """
    data = js.dumps({'u': u})
    headers = {'Content-Type': 'application/json'}
    response = rq.post('http://localhost:8082/vote', data=data, headers=headers)
    c = int(response.json().get('c'))
    return c

def send_response(z):
    """
    Sends the response z to the server and receives the validation result.
    Args:
        z (int): The response to be sent to the server.
    Returns:
        str: The validation result from the server.
    """
    data = js.dumps({'z': z})
    headers = {'Content-Type': 'application/json'}
    response = rq.post('http://localhost:8082/vote', data=data, headers=headers)
    return str(response.json().get('return code'))