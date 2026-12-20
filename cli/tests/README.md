# CLI tests

[`cli.rs`](cli.rs) runs the built `rpgmad` binary and checks only what the CLI decides: which files it packs, what it writes where, what it refuses, and how it hands both to `rpgmad-lib`. The library tests cover the cipher and formats.

```sh
cargo test -p rpgmad
```
