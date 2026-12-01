"""
Unit tests for the cryptograohy: Fiat-Shamir, ElGamal, and decryption proof.
"""
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair, verify_fiat_shamir, make_plain_aux
from zkvote.crypto.elgamal import encode_vote, encrypt, decrypt
from zkvote.crypto.decryption_proof import prove_decryption, verify_decryption
from zkvote.voting.voter import generate_fiat_shamir_proof
from zkvote.voting.bulletin_board import VALID_VOTES

# Generate the same public group for every test (RFC 3526 safe prime, with g = 4)
q, p, g = generate_group()

def test_fiat_shamir_honest_vote_is_accepted() -> None:
    """
    A proof made with x for the vote of PP party verifies.
    """
    x, h = generate_keypair(p, q, g)
    aux = make_plain_aux("PP")
    u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, aux)
    assert verify_fiat_shamir(g, z, p, q, u, h, c, aux)

def test_fiat_shamir_changed_vote_is_rejected() -> None:
    """
    The vote is inside the hash, so a proof made for PP does not work for VOX.
    """
    x, h = generate_keypair(p, q, g)
    u, c, z = generate_fiat_shamir_proof(g, p, q, x, h, make_plain_aux("PP"))
    assert not verify_fiat_shamir(g, z, p, q, u, h, c, make_plain_aux("VOX"))

def test_fiat_shamir_impostor_is_rejected() -> None:
    """
    A proof made with another secret key does not verify against the voter's public key.
    """
    x, h = generate_keypair(p, q, g)
    other_x, _ = generate_keypair(p, q, g)
    aux = make_plain_aux("PP")
    u, c, z = generate_fiat_shamir_proof(g, p, q, other_x, h, aux)
    assert not verify_fiat_shamir(g, z, p, q, u, h, c, aux)

def test_ecrypt_then_decrypt_gives_every_vote_back() -> None:
    """
    Decrypting with the secret key returns the encoded vote, for every party.
    """
    sk, pk = generate_keypair(p, q, g)
    for party in VALID_VOTES:
        m = encode_vote(party, VALID_VOTES, g, p)
        a, b = encrypt(m, pk, g, p, q)
        assert decrypt(a, b, sk, p, q, g) == m

def test_decryption_proof_lying_authority_is_caught() -> None:
    """
    The honest proof passes, but the authority cannot claim that a "Frente Amplio" ballot is a VOX vote.
    """
    sk, pk = generate_keypair(p, q, g)
    m = encode_vote("Frente Amplio", VALID_VOTES, g, p)
    fake_m = encode_vote("VOX", VALID_VOTES, g, p)
    a, b = encrypt(m, pk, g, p, q)
    u1, u2, c, z = prove_decryption(g, p, q, pk, sk, a, b, m)
    assert verify_decryption(g, p, q, pk, a, b, m, u1, u2, c, z) # Honest result
    assert not verify_decryption(g, p, q, pk, a, b, fake_m, u1, u2, c, z) # Same proof, fake result

    u1, u2, c, z = prove_decryption(g, p, q, pk, sk, a, b, fake_m)
    assert not verify_decryption(g, p, q, pk, a, b, fake_m, u1, u2, c, z) # Proof made for the fake result
