# TLS source

Pairlink builds the official Mbed TLS 3.6.8 source distribution. The archive contains the upstream licenses and notices. The build verifies its SHA-256 and compiles the upstream C sources for the requested Rust target with the configuration in this directory. The same configuration and headers generate the Rust bindings.

The only enabled TLS key exchange uses external PSKs with TLS 1.3. Pairlink supplies the operating system random source through PSA. Recheck the native targets and the OpenSSL interoperability test when changing the source or the configuration. [Upstream release and checksum](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8)
