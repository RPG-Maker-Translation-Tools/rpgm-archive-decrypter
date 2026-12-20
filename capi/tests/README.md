# C API tests

Run from the repository root. [`c_api.c`](c_api.c) calls the library from C11 and checks the header against the ABI.

```sh
cargo cinstall -p rpgmard-capi --prefix="$PWD/target/capi-install" --libdir="$PWD/target/capi-install/lib"
export PKG_CONFIG_PATH="$PWD/target/capi-install/lib/pkgconfig"
cc -std=c11 $(pkg-config --cflags rpgmard) capi/tests/c_api.c $(pkg-config --libs rpgmard) -o target/c_api
LD_LIBRARY_PATH=target/capi-install/lib ./target/c_api
```
