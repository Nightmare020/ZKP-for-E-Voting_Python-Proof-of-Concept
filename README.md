# ZKP- Proof of Concept Codebase:
- A unsophisticated demo program of a voting system using some standard Zero Knowledge Proof algorithms. Note this implementation is **NOT** intended for production and any improper use of the repository for such does not attribute us _any_ fault. This codebase is meant to be a simple implementation that introduces programmers and architects to some basic concepts of Zero Knowledge Proofs in existing production Voting Machines such as the SwissPost Online Voting Project. It is also not Quantum Safe, if that matters. 

# ZKVote CLI

![A programmer pushes a ballot into the Python mascot’s mouth](./python-vote.svg)

Run commands from the project root with `poetry run python main.py`.

| Command | Description |
| --- | --- |
| `send` | Run the interactive three-way Schnorr handshake demo. |
| `vote PARTY` | Cast a vote. Use a party name from `list-parties` and quote it if it contains spaces. |
| `list-parties` | List the accepted party names. |
| `read-votes` | Print the saved vote count for every party, including parties with zero votes. |

## Command options

| Command | Option | Default | Description |
| --- | --- | --- | --- |
| `send` | `--mode MODE` | `old` | `old` is the only supported mode. It demonstrates proof of key ownership. |
| `vote` | `--mode MODE` | `fs` | Choose `fs` for a noninteractive Schnorr proof bound to the plaintext vote, or `enc` for ElGamal-encrypted votes with Fiat–Shamir proofs and proofs of correct decryption during tallying. |
| `send`, `vote` | `--debug` / `--no-debug` | `--no-debug` | The current implementation ignores this setting. |

`send` takes no positional arguments. In the current implementation, it passes the `vote` command function as the last argument to `old_vote_sender`.

```sh
poetry run python main.py list-parties
poetry run python main.py vote "PARTY_NAME"
poetry run python main.py vote "PARTY_NAME" --mode enc
poetry run python main.py read-votes
poetry run python main.py send
```

## Built-in options

| Option | Description |
| --- | --- |
| `--help` | Show available commands and options. Use it after a command, such as `send --help`, for command-specific help. |
| `--install-completion` | Install tab completion for the current shell. Use at the top level. |
| `--show-completion` | Print the completion script for the current shell. Use at the top level. |
