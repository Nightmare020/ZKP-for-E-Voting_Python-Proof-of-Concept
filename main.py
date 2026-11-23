import typer
import multiprocessing as mp
from print_color import print
from zkvote.crypto.group import generate_group
from zkvote.crypto.schnorr import generate_keypair
from zkvote.web.server_app import old_vote_receiver, fs_vote_receiver
from zkvote.web.client_app import old_vote_sender, fs_vote_sender
from zkvote.voting.writer  import read_vote_tally
app = typer.Typer()


@app.command()
def vote(vote: str, mode: str="old", debug: bool = False) -> None:
    """
    Send a message to the specified recipient 

    Args:
        vote: str: the mode of sending. defaults to true
    """
    # generate group parameters
        q, p, g = generate_group()
    
        # generate keypair
        x, h = generate_keypair(p, q, g)
    
        # Pick the protocol based on the mode
        if mode == "old":
            receiver, sender = old_vote_receiver, old_vote_sender
            sender_args = (p, q, g, x, h)
        elif mode == "fs":
            receiver, sender = fs_vote_receiver, fs_vote_sender
            sender_args = (p, q, g, x, h)
        else:
            raise typer.BadParameter(f"Invalid mode: {mode}. Choose 'old' or 'fs'.")
    
        # start agents
        print(tag_color='magenta', tag="Reached Multipoint", color='white')
        p1 = mp.Process(target=receiver, args=(p, q, g, h))
        p2 = mp.Process(target=sender, args=sender_args)
        p1.start()
        p2.start()
    
    
    if __name__== "__main__":
        # Your main code logic here
        print(tag_color='green', tag="Reached Entrypoint", color='white')
        app()
    

@app.command()
def send(mode: str = "old", debug: bool = False) -> None:
    """
    Send a message to the specified recipient.

    Args:
        mode (str, optional): The mode of sending. Defaults to "old" which represents the 3 way schnoor transfer.
        debug (bool, optional): Whether to enable debug mode. Defaults to False.
    """
    # generate group parameters
    q, p, g = generate_group()

    # generate keypair
    x, h = generate_keypair(p, q, g)

    # Pick the protocol based on the mode
    if mode == "old":
        receiver, sender = old_vote_receiver, old_vote_sender
        sender_args = (p, q, g, x, h)
    elif mode == "fs":
        receiver, sender = fs_vote_receiver, fs_vote_sender
        sender_args = (p, q, g, x, h)
    else:
        raise typer.BadParameter(f"Invalid mode: {mode}. Choose 'old' or 'fs'.")

    # start agents
    print(tag_color='magenta', tag="Reached Multipoint", color='white')
    p1 = mp.Process(target=receiver, args=(p, q, g, h))
    p2 = mp.Process(target=sender, args=sender_args)
    p1.start()
    p2.start()

@app.command
def read_votes():
    read_vote_tally()

    

if __name__== "__main__":
    # Your main code logic here
    print(tag_color='green', tag="Reached Entrypoint", color='white')
    app()
