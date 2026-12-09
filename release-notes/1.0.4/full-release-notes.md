# Tor Library 1.0.4 Release Notes

## Bundled Tor

The library ships Tor 0.4.9.18 from the Tor Browser 16.0.4 Expert Bundle. Tor 0.4.9.18 helps relays stay in the network consensus under denial-of-service load by improving memory and connection handling. It also tightens validation of v3 onion addresses and replaces the Bastet directory authority with Sekhmet. [Tor Browser 16.0.4 release announcement](https://blog.torproject.org/new-release-tor-browser-1604/) [Tor 0.4.9.18 changelog](https://lists.torproject.org/mailman3/hyperkitty/list/tor-announce@lists.torproject.org/thread/ZK77EKGMPY6LEWCC2LDR37YUQAKOLXXY/)

The build ships Tor on Linux x86_64 and ARM64, macOS x86_64 and ARM64, and Windows x86_64. It verifies the Tor Project's signed SHA-256 manifest, checks the selected archive's hash and detached signature, and checks the bundled daemon version before packaging. [Tor Project Expert Bundle archive](https://archive.torproject.org/tor-package-archive/torbrowser/16.0.4/) [Bundle verification](../../build-logic/tor-binary/README.md)

Bisq 1 and Bisq 2 can adopt the update without public Java API changes.

## Repository changes since 1.0.3

The project added an AI-assisted contributions policy, adopted the Developer Certificate of Origin (DCO) for contributions, and assigned code owners to security-sensitive paths. [Contribution guidelines](../../README.md#contributing) [AI-assisted contributions policy](../../AI_POLICY.md) [Code owners](../../CODEOWNERS)
