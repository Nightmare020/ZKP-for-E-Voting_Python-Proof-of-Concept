"""
Integration tests: each test starts a real Bottle server and plays the voter, or an attacker, by sending HTTP requests to it.
The end-to-end tests use the real client code, so a wrong URL or a wrong argument there makes it fail.
They use port 8082, so stop any other server using it before running the tests.
"""
import multiprocessing as mp
import os
import socket
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
import pytest
import requests as rq
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair, make_plain_aux, make_aux
from zkvote.crypto.elgamal import encode_vote, decode_vote, encrypt, decrypt
from zkvote.voting.voter import generate_nonce, generate_commitment, generate_response, generate_fiat_shamir_proof
from zkvote.voting.bulletin_board import VALID_VOTES
from zkvote.voting.writer import read_vote_tally
from zkvote.web.server_app import old_vote_receiver, fs_vote_receiver, enc_vote_receiver
from zkvote.web.voting_client import send_fiat_shamir_proof
from zkvote.web.client_app import old_vote_sender, fs_vote_sender, enc_vote_sender
import zkvote.web.client_app as client_app

PORT = 8082
BASE_URL = f"http://localhost:{PORT}"

# The same public group for every test (RFC 3526 safe prime, g = 4)
q, p, g = generate_group()

def port_is_open() -> bool:
    try:
        with socket.create_connection(("localhost", PORT), timeout=0.5):
            return True
    except OSError:
        return False

@contextmanager
def running_server(receiver: Callable[..., None], *args: int) -> Iterator[str]:
    """
    Starts a receiver in its own process, waits until it listens, and stops it at the end.
    The server's home folder is set to a temporary folder, so the tests never touch your real.
    
    """