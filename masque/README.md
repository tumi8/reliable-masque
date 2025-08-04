Multiplexed Application Substrate over QUIC Encryption (MASQUE)
allow tunneling IP and UDP traffic over HTTP.
This prototype is based on Cloudflare's [quiche](https://github.com/cloudflare/quiche) QUIC and HTTP/3
implementation, and supports Connect-IP, Connect-UDP and QUIC-aware proxying, with a encryption extension.

## Building

First, clone the repository and make sure to have `cmake` installed.
This is needed to build BoringSSL as part of the cargo build.
Then:

```bash
cargo build # --release
```

Included applications:
- *masque-client*: Client application
- *masque-server*: Server application
- *pcap-processing*: Helper script to decrypt packet captures (both encapsulated Connect-UDP and QUIC-aware proxying)
All applications have help messages describing the available options.

## Running

```bash
# via cargo
cargo run --bin masque-client -- $args
# direct after building in release mode
./target/release/masque-client $args
```

Both client and server applications support logging TLS secrets via the environment variable
`SSLKEYLOGFILE` and QUIC-aware proxying mappings via `QUICAWAREMAPPINGSFILE`.
Those are the relevant files need for packet decryption with *pcap-processing*.
