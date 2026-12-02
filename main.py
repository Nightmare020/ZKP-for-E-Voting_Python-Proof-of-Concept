import typer
import multiprocessing as mp
from collections.abc import Callable
from print_color import print
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair
from zkvote.voting.bulletin_board import VALID_VOTES
from zkvote.web.server_app import old_vote_receiver, fs_vote_receiver, enc_vote_receiver
from zkvote.web.client_app import old_vote_sender, fs_vote_sender, enc_vote_sender
from zkvote.voting.writer  import read_vote_tally
app = typer.Typer()


@app.command()
def send(mode: str="old", debug: bool = False) -> None:
    """
    Trigger a interactive Three-Way handshake Schnorr Demo
    """
    # generate group parameters
    q, p, g = generate_group()

    # generate keypair
    x, h = generate_keypair(p, q, g)

    match mode:
        case "old":
            receiver, sender = old_vote_receiver, old_vote_sender
            receiver_args = (p, q, g, h)
            sender_args = (p, q, g, x, h)
        case _:
            raise typer.BadParameter(f"Invalid mode: {mode}. Choose 'old', 'fs', or 'enc'.")
        # start agents
    print(tag_color='magenta', tag="Reached Multipoint", color='white')
    p1 = mp.Process(target=receiver, args=receiver_args)
    p2 = mp.Process(target=sender, args=sender_args)
    p1.start()
    p2.start()

@app.command()
def vote(vote: str, mode: str="fs", debug: bool = False) -> None:
    """
    Cast a vote from a party, proving with a zero-knowledge proof that the voter owns the secret key x.
    Args:
        vote (str): The vote to be cast.
        mode (str, optional): The mode of voting. Defaults to "fs".
            - fs: Fiat-Shamir, vote in plain text, bound to the proof
            - enc: Fiat-Shamir + ElGamal encryption + tally with decryption proofs
        debug (bool, optional): Whether to enable debug mode. Defaults to False.
    Returns:
            None
    """
    # Check the party before starting the server and the client, so a typo fails at once with a clear message
    if vote not in VALID_VOTES:
        raise typer.BadParameter(f"Invalid vote: {vote}. Choose from {VALID_VOTES}.")
    
    # generate group parameters
    q, p, g = generate_group()

    # generate keypair
    x, h = generate_keypair(p, q, g)

    """
    Pick the protocol based on the mode
    """

    # A function with any arguments and no return value
    receiver: Callable[..., None]
    sender: Callable[..., None]

    # A tuple of any length with ints and strings
    receiver_args: tuple[int | str, ...]
    sender_args: tuple[int | str, ...]
    match mode:
        case "fs":
            receiver, sender = fs_vote_receiver, fs_vote_sender
            receiver_args = (p, q, g, h)
            sender_args = (p, q, g, x, h, vote)
        case "enc":
            # generate the election keypair
            sk, pk = generate_keypair(p, q, g)
            receiver, sender = enc_vote_receiver, enc_vote_sender
            receiver_args = (p, q, g, h, pk, sk)
            sender_args = (p, q, g, x, h, vote, pk)
        case "old":
            raise typer.BadParameter(f"Invalid mode: {mode}. does not work with sending a vote use send instead")
        case _:
            raise typer.BadParameter(f"Invalid mode: {mode}. Choose 'old', 'fs', or 'enc'.")

    # start agents
    print(tag_color='magenta', tag="Reached Multipoint", color='white')
    p1 = mp.Process(target=receiver, args=receiver_args)
    p2 = mp.Process(target=sender, args=sender_args)
    p1.start()
    p2.start()

@app.command()
def list_parties() -> None:
    """
    Lists the parties we can vote for.
    Returns:
        None
    """
    for number, party in enumerate(VALID_VOTES, start=1):
        print(f"{number}. {party}")

@app.command()
def read_votes() -> None:
    """
    Read the vote counter file and prints the number of votes per party.
    Returns:
        None
    """
    counts = read_vote_tally()
    for party in VALID_VOTES:
        print(f"{party}: {counts.get(party, 0)}")

    

if __name__== "__main__":
    # Your main code logic here
    print(tag_color='green', tag="Reached Entrypoint", color='white')
    app()
