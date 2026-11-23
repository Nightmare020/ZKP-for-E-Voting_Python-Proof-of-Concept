from print_color import print
from zkvote.crypto.elgamal import decrypt, decode_vote
from zkvote.crypto.decryption_proof import prove_decryption, verify_decryption

def tally(board: list[dict], options: list[str], g: int, p: int, q: int, pk: int, sk: int) -> dict[str, int]:

    results = {option: 0 for option in options}

    for number, ballot in enumerate(board, start=1):
        a, b = ballot['a'], ballot['b']

        # 1. The election authority decrypts the ballot with sk
        m = decrypt(a, b, sk, p)
        print(f"{m}\n\n", tag_color='magenta', tag=f"TALLY ballot {number}: decrypted message", color='white', background='grey')

        #2. It proves that the decryption is correct using a zero-knowledge proof (not revealing sk)
        u1, u2, c, z = prove_decryption(g, p, q, pk, sk, a, b, m)
        print(f"{c}\n\n", tag_color='magenta', tag=f"TALLY decryption proof c", color='white', background='grey')

        # 3. Anyone can verify that the decryption is correct using the zero-knowledge proof, using public values only
        valid = verify_decryption(g, p, q, pk, a, b, m, u1, u2, c, z)
        print(f"{valid}\n\n", tag_color='magenta', tag=f"TALLY decryption proof valid", color='white', background='grey')

        # 4. Turn m back into a vote and count it
        vote = decode_vote(m, options, g, p)
        print(f"{vote}\n\n", tag_color='magenta', tag=f"TALLY vote", color='white', background='grey')

        if valid and vote is not None:
            results[vote] += 1

    return results