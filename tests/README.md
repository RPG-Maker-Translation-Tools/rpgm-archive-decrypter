# Tests

Run from the repository root. The bundled archives are all the tests need.

```sh
cargo test -p rpgmad-lib --all-features
```

Add `--test <name>` to run one suite.

| Suite | What it checks |
| --- | --- |
| [`test`](test.rs) | Decryption, encryption, round trips and damaged archives for both formats. |
| [`stream`](stream.rs) | Streaming and seeking with short and interrupted transfers, and how failures are reported. |
| [`differential`](differential.rs) | The library agrees with the [reference model](common/reference.rs), written from the format description, on valid, damaged and arbitrary bytes. |
