# LibSignal.Protocol.Net

LibSignal.Protocol.Net is an unofficial C# port of [Signal's Rust libsignal](https://github.com/signalapp/libsignal/tree/v0.110.0). It implements PQXDH, the Double Ratchet with SPQR, sender keys, safety numbers, and sealed sender v1 and v2. It also implements zkgroup credentials and endorsements, account and backup key derivation, and username hashes, proofs, and links. It targets .NET 10 and .NET 11.

The library includes v1 and post-quantum v2 device provisioning, device transfer certificates, SGX DCAP and AWS Nitro attestation, and Noise enclave channels. CDSI, SVR2, and SVRB clients use an injectable WebSocket transport.

[![GitHub issues](https://img.shields.io/github/issues/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/issues)
[![GitHub forks](https://img.shields.io/github/forks/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/network)
[![GitHub stars](https://img.shields.io/github/stars/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/stargazers)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

## Install

```bash
dotnet add package LibSignal.Protocol.Net
```

[HowToUse.md](HowToUse.md) shows how to exchange session messages, provision a secondary device, and open an attested enclave connection. It also covers group attributes, credentials and username links. [Porting.md](Porting.md) tracks verification against official libsignal.

## Build and test

Use Node.js 24.18.1 or later and the .NET 11 SDK.

```powershell
npm ci --prefix interop
dotnet build src/LibSignal.Protocol.Net.sln
dotnet build src/LibSignal.Protocol.Net.sln -c Release
dotnet test src/LibSignal.Protocol.Net.sln
```

The interop suite uses official `@signalapp/libsignal-client` 0.110.0. The unit suite also checks the managed Ristretto255 implementation against libsodium. Both run locally without a Signal account or connections to Signal services.

## License and credits

The port follows Signal Messenger's Rust libsignal sources under AGPL-3.0-only. See [License.txt](License.txt) for the license text. The Curve25519 key implementation uses [curve25519-dotnet](https://www.nuget.org/packages/curve25519-dotnet/). The managed Ristretto255 and Lizard port retains curve25519-dalek's BSD-3-Clause notice in the source files and [ThirdPartyNotices.txt](ThirdPartyNotices.txt).

See [Changelog.md](Changelog.md) for the release history.
