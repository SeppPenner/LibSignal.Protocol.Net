LibSignal.Protocol.Net
====================================

LibSignal.Protocol.Net is an unofficial .NET port of the
[Signal protocol library](https://github.com/signalapp/libsignal-protocol-java). It is based on the
[signal-csharp/libsignal-protocol-dotnet](https://github.com/signal-csharp/libsignal-protocol-dotnet)
port and is published as the NuGet package
[LibSignal.Protocol.Net](https://www.nuget.org/packages/LibSignal.Protocol.Net/).

[![GitHub issues](https://img.shields.io/github/issues/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/issues)
[![GitHub forks](https://img.shields.io/github/forks/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/network)
[![GitHub stars](https://img.shields.io/github/stars/SeppPenner/LibSignal.Protocol.Net.svg)](https://github.com/SeppPenner/LibSignal.Protocol.Net/stargazers)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

## Available for
* Net 10.0
* Net 11.0

## Basic usage
Check out the how to use file [here](HowToUse.md).

## Install
```bash
dotnet add package LibSignal.Protocol.Net
```

## Interop tests

With Node.js 24.18.1 or later on PATH, run the following from the repository root.

```powershell
npm ci --prefix interop
dotnet test src/LibSignal.Protocol.Net.sln
```

The interop suite uses official `@signalapp/libsignal-client` 0.110.0 locally, without a Signal
account or connections to Signal services. The tests verify each stage of the port.
See [Porting.md](Porting.md) for stage status.

## License
This project is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-only). See
[License.txt](License.txt) for the full text.

The library is being extended into a C# port of the official
[signalapp/libsignal](https://github.com/signalapp/libsignal) (AGPL-3.0-only), so that a complete
Signal client can be built on it. The files taken over from signal-csharp keep their original
GPL-3.0-or-later headers, which section 13 of the GPL allows to be combined with AGPL-3.0 code.
Ported files carry an AGPL-3.0-only header that names the Rust source they follow.

## Acknowledgements
This library is a repackaging of
[signal-csharp/libsignal-protocol-dotnet](https://github.com/signal-csharp/libsignal-protocol-dotnet)
(GPL-3.0), which itself ports
[signalapp/libsignal-protocol-java](https://github.com/signalapp/libsignal-protocol-java). The
cryptographic primitives come from the [curve25519-dotnet](https://www.nuget.org/packages/curve25519-dotnet/)
package. All credit for the protocol implementation goes to the upstream authors.

Change history
--------------

See the [Changelog](https://github.com/SeppPenner/LibSignal.Protocol.Net/blob/master/Changelog.md).
