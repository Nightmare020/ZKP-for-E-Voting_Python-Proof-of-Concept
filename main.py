import typer
import multiprocessing as mp
from collections.abc import Callable
from print_color import print
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair
from zkvote.web.server_app import old_vote_receiver, fs_vote_receiver, enc_vote_receiver
from zkvote.web.client_app import old_vote_sender, fs_vote_sender, enc_vote_sender

app = typer.Typer()

@app.command()
def send(vote: str, mode: str = "old", debug: bool = False) -> None:
    """
    Send a message to the specified recipient.

    Args:
        vote (str): The vote to be sent.
        mode (str, optional): The mode of sending. Defaults to "old" which represents the 3 way schnoor transfer.
        debug (bool, optional): Whether to enable debug mode. Defaults to False.
    """
    # generate group parameters
    q, p, g = generate_group()

    # generate the voter's keypair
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

    if mode == "old":
        receiver, sender = old_vote_receiver, old_vote_sender
        receiver_args = (p, q, g, h)
        sender_args = (p, q, g, x, h)
    elif mode == "fs":
        receiver, sender = fs_vote_receiver, fs_vote_sender
        receiver_args = (p, q, g, h)
        sender_args = (p, q, g, x, h, vote)
    elif mode == "enc":
        sk, pk = generate_keypair(p, q, g)
        receiver, sender = enc_vote_receiver, enc_vote_sender
        receiver_args = (p, q, g, h, pk, sk)
        sender_args = (p, q, g, x, h, vote, pk, sk)
    else:
        raise typer.BadParameter(f"Invalid mode: {mode}. Choose 'old', 'fs', or 'enc'.")

    # start agents
    print(tag_color='magenta', tag="Reached Multipoint", color='white')
    p1 = mp.Process(target=receiver, args=receiver_args)
    p2 = mp.Process(target=sender, args=sender_args)
    p1.start()
    p2.start()


if __name__== "__main__":
    # Your main code logic here
    print(tag_color='green', tag="Reached Entrypoint", color='white')
    app()
