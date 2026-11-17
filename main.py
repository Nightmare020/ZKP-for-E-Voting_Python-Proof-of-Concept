import typer
from Crypto.Util import number
from random import randint
import multiprocessing as mp
from bottle import run, post, request, abort
import requests as rq
import json as js
from typing import Any
import time
from secrets import randbelow
from print_color import print

app = typer.Typer()
def old_vote_receiver(p, q, g, h) -> None:
    c=0
    stage=1
    u=None
    @post("/vote")
    def bottle_serv() -> Any:
        '''
        Stage 1: Receive the ephemeral sign u from sender and send the challenge c to sender
        Stage 2: Receive the z from sender and validate it
        '''
        nonlocal stage, u, c 
        if stage==1:
            u=request.json.get('u')
            if pow(u,q,p)==1:
                c = randint(2, q-1)
                stage=2
                return {'c':c} # bottle automagically returns this in a response
            else:
                abort(400, "Invalid Input")
        if stage==2:
            z=request.json.get('z')
            if z !=0:
                # We cannot recover x from z, so if x + r//c and r//c is almost always 0 (very samll number), we may recover x
                # This can be later used for a test unreduced response leak secret key
                x_guess = z // c
                for k in range (0, 1000):
                    if pow(g, x_guess - k, p) == h:
                        print(f"Recovered private x: {x_guess+k}", tag_color='green', tag="x", color='white', background="grey")
                        break

                if pow(g, z, p) == (u * pow(h, c, p)) % p:
                    print("Vote received successfully")
                    # reset stage to allow for another person to verify 
                    stage=1
                    return {'return code':'Verifier Awknlowledged ZKP secret key possessed by sender'}
                else:
                    # reset stage to allow for another person to verify
                    stage=1
                    return {'return code':'failed'}
        abort(400, "Invalid stage or request")
        return {"foo": stage}
    run(host='localhost', port=8082, debug=True, reloader=False)
    pass

def old_vote_sender(p, q, x, g, h) ->None:
    #run(host='localhost', port=8081, debug=True, reloader=True)
    time.sleep(6)
    r=randint(4, q-1)
    print(f"{r}\n\n", tag_color='yellow', tag="r", color='white', background="grey")

    c=0
    def serv(stage:int, c:int) -> int:
        '''
        Stage 1: Send the ephemeral sign u to receiver and receive the challenge c from receiver
        Stage 2: Send the z to receiver
        '''
        if stage==1:
            u= pow(g,r,p)
            print(f"{u}\n\n", tag_color='yellow', tag="u", color='white', background="grey")
            data = js.dumps({'u': u})
            headers = {'Content-Type': 'application/json'}
            response = rq.post('http://localhost:8082/vote', data=data, headers=headers)
            c = int(response.json().get('c'))
            return c
        if stage==2:
            z= (r + x * c) % q
            print(f"{z}\n\n", tag_color='yellow', tag="z", color='white', background="grey")
            data = js.dumps({'z': z})
            headers = {'Content-Type': 'application/json'}
            response = rq.post('http://localhost:8082/vote', data=data, headers=headers)
            print(str(response.json().get('return code')), "\n\n\n",  tag_color='yellow', tag="Response", color='white')
        return -1
    for loff in range(1, 3):
        c=int(serv(loff,c))
        print(f"{c}",tag_color='yellow', tag="c", color='white', background="grey")
    print(tag_color='green', tag="Successfully showed the key worked for public key", color='white')
    print(f"{h}\n\n",tag_color='green', tag="h", color='white', background="grey")
    print(f"{x}\n\n",tag_color='green', tag="x", color='white', background="grey")
    pass

@app.command()
def send(send: str, mode: str = "old", debug: bool = False) -> None:
    """
    Send a message to the specified recipient.

    Args:
        send (str): The message to be sent.
        mode (str, optional): The mode of sending. Defaults to "old" which represents the 3 way schnoor transfer.
        debug (bool, optional): Whether to enable debug mode. Defaults to False.
    """
    q=0
    p=0
    g=-1
    # generates a q 
    while  q<2**124:
        q=number.getPrime(1024)
        print(f"{q}\n\n", tag_color='yellow', tag="q", color='white', background="grey")
    # generates a p TODO: improve this efficiency and security of this math this is cursed as hell
    k=0
    while True:
       k=randint(48080,2**2047)
       p = k * q + 1
       if number.isPrime(p):
           break
    print(f"{p}\n\n", tag_color='yellow', tag="p", color='white', background="grey")
    while True:
        a = randbelow(p - 3) + 2  # Random integer from 2 through p-2
        g = pow(a, k, p)         # k = (p-1)//q
        if g != 1:
            break
    # TODO: REDO THIS SECTION OR MAKE IT EASIER TO EXPLAIN
    print(f"{g}]\n\n\n\n", tag_color='yellow', tag="g", color='white', background="grey")


    assert pow(g, q, p) == 1
    # generates the private key x:
    x= randint(221, q-1)
    # generate public key h
    h = pow(g, x, p)
    # start agents
    print(tag_color='magenta', tag="Reached Multipoint", color='white')
    p1 = mp.Process(target=old_vote_receiver, args=(p, q, g, h))
    p2 = mp.Process(target=old_vote_sender, args=(p, q, x, g, h))
    p1.start()
    p2.start()


if __name__== "__main__":
    # Your main code logic here
    print(tag_color='green', tag="Reached Entrypoint", color='white')
    app()
