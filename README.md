# ZKP- Proof of Concept Codebase:
- A unsophisticated demo program of a voting system using some standard Zero Knowledge Proof algorithms. Note this implementation is **NOT** intended for production and any improper use of the repository for such does not attribute us _any_ fault. This codebase is meant to be a more simple implementation that makes the ideas of Zero Knowledge Proofs in Voting more Digestible.

# ZKVote CLI 

Run commands from the project directory with `poetry run python main.py`.

| Command | Description |
| --- | --- |
| `list-parties` | List the accepted party names. |
| `vote PARTY` | Cast a vote. Use the exact party name shown by `list-parties`. Quote names that contain spaces. |
| `read-votes` | Print the saved vote count for each party, including parties with zero votes. |

## `vote` options

| Option | Default | Description |
| --- | --- | --- |
| `--mode MODE` | `fs` | Choose `old`, `fs`, or `enc`. |
| `--debug` / `--no-debug` | `--no-debug` | Both flags are accepted. The `vote` command ignores this setting. |

| Mode | Behavior |
| --- | --- |
| `old` | Interactive Schnorr demo. The proof covers key ownership only. |
| `fs` | Noninteractive Schnorr proof using Fiat–Shamir. The proof binds the plaintext vote. |
| `enc` | Fiat–Shamir proofs, ElGamal-encrypted votes, and proofs of correct decryption during tallying. |

```sh
poetry run python main.py vote "PARTY_NAME" --mode enc
```

## Built-in options

| Option | Description |
| --- | --- |
| `--help` | Show available commands and options. Place it after a command, such as `vote --help`, for command-specific help. |
| `--install-completion` | Install tab completion for the current shell. Use at the top level. |
| `--show-completion` | Print the completion script for the current shell. Use at the top level. |

