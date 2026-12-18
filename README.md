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
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

## Available for
* Net 10.0
* Net 11.0

## Basic usage
Check out the how to use file [here](HowToUse.md).

## Install
```bash
dotnet add package LibSignal.Protocol.Net
```

## License
This project is licensed under the GNU General Public License v3.0 (GPL-3.0-only). This license is
inherited from the signal-csharp port that this library is based on. See
[License.txt](License.txt) for the full text.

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
