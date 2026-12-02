"""
Tests for the command line. Nothing really starts here, the processes are replaced by a fake,
so the tests only check what main.py would start, and with which arguments.
"""
import inspect
from collections.abc import Callable
import pytest
from typer.testing import CliRunner
import main
from main import app
from zkvote.web.server_app import old_vote_receiver, fs_vote_receiver, enc_vote_receiver
from zkvote.web.client_app import old_vote_sender, fs_vote_sender, enc_vote_sender
from zkvote.voting.bulletin_board import VALID_VOTES

runner = CliRunner()

def test_party_not_on_the_ballot_stops_at_once() -> None:
    """
    A party that is not in VALID_VOTES is rejected before anything starts.
    """
    result = runner.invoke(app, ["vote", "Sumar", "--mode", "fs"])
    assert result.exit_code == 2
    assert "Invalid vote" in result.output

# The same test runs once per mode
@pytest.mark.parametrize("mode, receiver, sender", [
    ("old", old_vote_receiver, old_vote_sender),
    ("fs", fs_vote_receiver, fs_vote_sender),
    ("enc", enc_vote_receiver, enc_vote_sender),
])
def test_each_mode_starts_the_right_function_with_the_right_arguments(
    monkeypatch: pytest.MonkeyPatch, mode: str,
    receiver: Callable[..., None], sender: Callable[..., None]) -> None:
    """
    main.py starts the right server and client, and their argument fit the functions.
    This catches errors like 'missing 2 required positional arguments' or ' takes 7 but 8 were given'.
    """
    started: list[tuple[Callable[..., None], tuple[int | str, ...]]] = []

    class FakeProcess:
        """
        Stands in for mp.Process: it remembers what main.py would start, without starting it.
        """
        def __init__(self, target: Callable[..., None], args: tuple[int | str, ...]) -> None:
            self.target = target
            self.args = args

        def start(self) -> None:
            started.append((self.target, self.args))

    monkeypatch.setattr(main.mp, "Process", FakeProcess)
    args = ["send"] if mode == "old" else ["vote", "PP", "--mode", mode]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output

    (server_target, server_args), (client_target, client_args) = started
    assert server_target is receiver and client_target is sender
    inspect.signature(receiver).bind(*server_args) # raises TypeError if the arguments do not fit
    inspect.signature(sender).bind(*client_args)

    if mode == "old":
        assert len(client_args) == 5
    else:
        assert "PP" in client_args

    if mode == "enc":
        sk = server_args[-1]
        assert sk not in client_args # only the election authority gets sk, never the voter

def test_vote_rejects_old_mode() -> None:
    result = runner.invoke(app, ["vote", "PP", "--mode", "old"])
    assert result.exit_code == 2
    assert "Invalid mode: old" in result.output

def test_list_parties_shows_every_party() -> None:
    """
    list-parties prints every party we can vote for.
    """
    result = runner.invoke(app, ["list-parties"])
    assert result.exit_code == 0
    for party in VALID_VOTES:
        assert party in result.output
