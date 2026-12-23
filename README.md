# LibSignal.Protocol.Net

LibSignal.Protocol.Net is an unofficial C# port of [Signal's Rust libsignal](https://github.com/signalapp/libsignal/tree/v0.110.0). It implements PQXDH session establishment, the Double Ratchet with SPQR, sender-key group encryption, safety numbers, and sealed sender v1 and v2. It targets .NET 10 and .NET 11.

[![GitHub issues](https://img.shields.io/github/issues/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/issues)
[![GitHub forks](https://img.shields.io/github/forks/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/network)
[![GitHub stars](https://img.shields.io/github/stars/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/stargazers)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

## Install

```bash
dotnet add package LibSignal.Protocol.Net
```

[HowToUse.md](HowToUse.md) shows how to publish prekeys, establish a session, and exchange regular or sealed sender messages. [Porting.md](Porting.md) tracks the remaining work toward a full Signal client library.

## Build and test

Use Node.js 24.18.1 or later and the .NET 11 SDK.

```powershell
npm ci --prefix interop
dotnet build src/LibSignal.Protocol.Net.sln
dotnet build src/LibSignal.Protocol.Net.sln -c Release
dotnet test src/LibSignal.Protocol.Net.sln
```

The interop suite uses official `@signalapp/libsignal-client` 0.110.0. It runs locally without a Signal account or connections to Signal services.

## License and credits

The port follows Signal Messenger's Rust libsignal sources under AGPL-3.0-only. See [License.txt](License.txt) for the license text. The Curve25519 implementation uses [curve25519-dotnet](https://www.nuget.org/packages/curve25519-dotnet/) for its underlying arithmetic.

See [Changelog.md](Changelog.md) for the release history.
