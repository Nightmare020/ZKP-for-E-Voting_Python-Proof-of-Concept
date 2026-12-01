"""
Integration tests: each test starts a real Bottle server and plays the voter, or an attacker, by sending HTTP requests to it.
The end-to-end tests use the real client code, so a wrong URL or a wrong argument there makes it fail.
They use port 8082, so stop any other server using it before running the tests.
"""
import multiprocessing as mp
import os
import socket
import tempfile
import time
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
URL = f"http://localhost:{PORT}"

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
    The server's home folder is set to a temporary folder.
    """
    if port_is_open():
        raise RuntimeError(f"Port {PORT} is busy. Stop main.py before running the tests.")

    with tempfile.TemporaryDirectory() as home:
        # Path.home() reads USERPROFILE on Windows and HOME on Linux/macOS
        # The server process copies these
        saved = {name: os.environ.get(name) for name in ("HOME", "USERPROFILE")}
        os.environ["HOME"] = home
        os.environ["USERPROFILE"] = home
        server = mp.Process(target=receiver, args=args)
        server.start()
        for name, value in saved.items(): # Put the real values back for this process
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

        # Wait for the server to start before yielding control to the caller
        try:
            deadline = time.time() + 20
            while not port_is_open():
                if time.time() > deadline or not server.is_alive():
                    raise RuntimeError("The server did not start.")
                time.sleep(0.2)
            yield os.path.join(home, "vote_recepticle.json")
        finally:
            server.terminate()
            server.join()

def post(path: str, data: dict[str, int | str]) -> rq.Response:
    """
    Sends a raw JSON message to the server, like an attacker would do
    """
    return rq.post(URL + path, json=data, timeout=10)

# -------------------------- One real run per mode (honest voter) --------------------------
def test_old_end_to_end() -> None:
    """
    The real old_voter_sender votes PP.
    The server accepts it and counts it.
    """
    x, h = generate_keypair(p, q, g)
    with running_server(old_vote_receiver, p, q, g, h) as counter_file:
        old_vote_sender(p, q, g, x, h, "PP")
        assert read_vote_tally(counter_file) == {"PP": 1}

def test_fs_end_to_end() -> None:
    """
    The real fs_voter_sender votes Frente Amplio.
    The server accepts it and counts it.
    """
    x, h = generate_keypair(p, q, g)
    with running_server(fs_vote_receiver, p, q, g, h) as counter_file:
        fs_vote_sender(p, q, g, x, h, "Frente Amplio")
        assert read_vote_tally(counter_file) == {"Frente Amplio": 1}

def test_enc_end_to_end(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """
    The real enc_voter_sender votes VOX.
    The server answers with a success message, and the ballot the client really sent decrypts to VOX.
    """
    x, h = generate_keypair(p, q, g)
    sk, pk = generate_keypair(p, q, g)
    sent: list[tuple[int, int]] = []

    def spy(a: int, b: int, u: int, c: int, z: int) -> str:
        """
        Writes down the ballot, then sends it with the real function.
        """
        sent.append((a, b))
        return send_fiat_shamir_proof(a, b, u, c, z)

    monkeypatch.setattr(client_app, "send_fiat_shamir_proof", spy)
    with running_server(enc_vote_receiver, p, q, g, h, pk, sk):
        enc_vote_sender(p, q, g, x, h, "VOX", pk)
    assert "success. Encrypted ballot accepted" in capsys.readouterr().out
    [(a, b)] = sent
    assert decode_vote(decrypt(a, b, sk, p), VALID_VOTES, g, p) == "VOX"

# -------------------------- An attacker in the middle changes the vote --------------------------
def test_old_swapped_vote_is_accepted_known_limitation() -> None:
    """
    Schnorr has a known limitation in our implementation: the vote is not inside the proof.
    The voter wants PP, an attacker in the middle changes it to VOX, and the server accepts it.
    """
    x, h = generate_keypair(p, q, g)
    with running_server(old_vote_receiver, p, q, g, h) as counter_file:
        r = generate_nonce(q)
        u = generate_commitment(g, r, p)
        c = post("/vote_schnorr", {"u": u, "vote": "VOX"}).json()["c"] # The attacker replaced PP with VOX
        z = generate_response(r, x, c, q) # The voter answers as usual
        assert post("/vote_schnorr", {"z": z}).json()["return code"].startswith("success")
        assert read_vote_tally(counter_file) == {"VOX": 1}

def test_fs_swapped_vote_is_rejected() -> None:
    """
    Fiat-Shamir fixes the previous problem: the vote is inside the hash, so a proof made for PP fails if the vote becomes VOX.
    """
    x, h = generate_keypair(p, q, g)
    with running_server(fs_vote_receiver, p, q, g, h) as counter_file:
        u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, make_plain_aux("PP"))
        assert post("/vote_fs", {"vote": "VOX", "u": u, "c": c, "z": z}).json()["return code"] == "failed"
        assert not os.path.exists(counter_file)

def test_enc_changed_ballot_is_rejected() -> None:
    """
    Mode enc: an attacker changes b (still in the group), so the proof no longer matches the ballot.
    """
    x, h = generate_keypair(p, q, g)
    sk, pk = generate_keypair(p, q, g)
    with running_server(enc_vote_receiver, p, q, g, h, pk, sk):
        a, b = encrypt(encode_vote("PSOE", VALID_VOTES, g, p), pk, g, p, q)
        u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, make_aux(a, b))
        answer = post("/vote_enc", {"a": a, "b": b * g % p, "u": u, "c": c, "z": z}).json()["return code"]
        assert answer == "failed"

# -------------------------- Proof of concept limitation test --------------------------
def test_fs_replayed_vote_is_counted_twice_known_limitation() -> None:
    """
    There is a known limitation in our implementation: there is no double-vote check.
    Sending the same valid message twice (a replay) counts the vote twice.
    """
    x, h = generate_keypair(p, q, g)
    with running_server(fs_vote_receiver, p, q, g, h) as counter_file:
        u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, make_plain_aux("PP"))
        message: dict[str, int | str] = {"vote": "PP", "u": u, "c": c, "z": z}
        assert post("/vote_fs", message).json()["return code"].startswith("success")
        assert post("/vote_fs", message).json()["return code"].startswith("success")
        assert read_vote_tally(counter_file) == {"PP": 2}