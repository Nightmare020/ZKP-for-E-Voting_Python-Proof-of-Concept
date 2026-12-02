"""
Unit tests for counting the votes: the tally (mode enc) and vote counter file (modes old and fs)
"""
import os
import tempfile
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair
from zkvote.crypto.elgamal import encode_vote, encrypt
from zkvote.voting.bulletin_board import VALID_VOTES
from zkvote.voting.tally import tally
from zkvote.voting.writer import writer_update, read_vote_tally

# Generate the same public group for every test (RFC 3526 safe prime, with g = 4)
q, p, g = generate_group()

def test_tally_counts_every_encrypted_ballot() -> None:
    """
    Several voters: every ballot is decrypted, its decryption proven, and counted for the right party.
    """
    sk, pk = generate_keypair(p, q, g)
    votes = ["PP", "PSOE", "PP", "VOX", "Blank", "PP", "Frente Amplio"]
    board = []
    for vote in votes:
        a, b = encrypt(encode_vote(vote, VALID_VOTES, g, p), pk, g, p, q)
        board.append({"a": a, "b": b})
    results = tally(board, VALID_VOTES, g, p, q, pk, sk)
    assert results == {party: votes.count(party) for party in VALID_VOTES}

def test_writer_creates_the_file_and_counts_votes() -> None:
    """
    The first vote creates the file, the next ones add one to their party
    """
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "vote.json")
        writer_update("PP", path)
        writer_update("PP", path)
        writer_update("VOX", path)
        assert read_vote_tally(path) == {"PP": 2, "VOX": 1}

def test_reading_votes_without_a_file_gives_an_empty_tally() -> None:
    """
    Before the first vote there is no file yet.
    The tally is empty instead of crashing
    """
    with tempfile.TemporaryDirectory() as folder:
        assert read_vote_tally(os.path.join(folder, "missing.json")) == {}