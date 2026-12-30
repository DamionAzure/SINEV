# SINEV: SINEV Is Not Environment Variables

> **Status: not actively maintained.**
> SINEV is a small application built to explore what ADS can do
> (currently ADS ABI 4). It works as described here, but I don't plan to
> develop it further. A newer ADS ABI may need changes that won't be made.

Encrypted environment groups, served over ADS to token holders. Tested in CI on Linux and Windows. The Windows end-to-end check covers serve, get and run, but not the C client.

Build `libads.so` from the ADS repository, then:

    export ADS_LIB_DIR=/path/to/ads
    cargo test && ./e2e.sh
    cargo run -- keygen ../sinev.key
    cargo run -- import ../sinev.key ../store database .env
    cargo run -- token ../sinev.key ../store database    # prints the token once
    cargo run -- serve ../sinev.key ../store
    SINEV_TOKEN=... cargo run -- get database            # in another terminal

Run a program with variables from one or more groups:

    SINEV_TOKEN=... sinev run database -- python app.py

`run` starts nothing unless every group is granted. After a hard kill, `serve`
takes about 1.5 seconds longer while it removes the old region.

## Architecture

### Overview

![Overview](docs/diagrams/sinev-overview.svg)

### sinev run

![sinev run](docs/diagrams/sinev-run.svg)

## Managing groups

    sinev list    <keyfile> <store-dir>
    sinev export  <keyfile> <store-dir> <group> <new-file>   # plaintext output
    sinev restore <keyfile> <store-dir> <group>              # undo the last change
    sinev delete  <keyfile> <store-dir> <group>              # removes history too

Three previous versions are kept. Tokens refer to group names, so a group
recreated after deletion is readable by tokens that allowed the old one.

## C client
`c/sinev_client.c` and `c/example.c`. Compile them with ADS's `include` folder
and link with `-lads`.

## Windows
Build `ads.dll` with MinGW, use the `x86_64-pc-windows-gnu` Rust target and put
the DLL on `PATH`. Store and key files inherit their folder's permissions, so
keep them in a folder only your account can read.

## Trust model
SINEV trusts every process running under the same OS user. It organizes and
encrypts environment variables, but does not protect them from malicious code
running as that user. Keep the key file away from the store and out of Git.

Requests (including tokens) and replies cross shared memory unencrypted.
