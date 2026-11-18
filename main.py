import typer
import multiprocessing as mp
from print_color import print
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair
from zkvote.web.server_app import old_vote_receiver
from zkvote.web.client_app import old_vote_sender

app = typer.Typer()

@app.command()
def send(send: str, mode: str = "old", debug: bool = False) -> None:
    """
    Send a message to the specified recipient.

    Args:
        send (str): The message to be sent.
        mode (str, optional): The mode of sending. Defaults to "old" which represents the 3 way schnoor transfer.
        debug (bool, optional): Whether to enable debug mode. Defaults to False.
    """
    # generate group parameters
    q, p, g = generate_group()

    # generate keypair
    x, h = generate_keypair(p, q, g)

    # start agents
    print(tag_color='magenta', tag="Reached Multipoint", color='white')
    p1 = mp.Process(target=old_vote_receiver, args=(p, q, g, h))
    p2 = mp.Process(target=old_vote_sender, args=(p, q, g, x, h))
    p1.start()
    p2.start()


if __name__== "__main__":
    # Your main code logic here
    print(tag_color='green', tag="Reached Entrypoint", color='white')
    app()
