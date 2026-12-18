## Basic usage

LibSignal.Protocol.Net implements the Signal protocol (X3DH key agreement and the Double Ratchet).
The public API matches the upstream
[libsignal-protocol-java](https://github.com/signalapp/libsignal-protocol-java) and the
[signal-csharp](https://github.com/signal-csharp/libsignal-protocol-dotnet) port, in the `libsignal`
namespace.

The typical flow is:

1. Create and persist a `SignalProtocolStore` (an in-memory implementation,
   `InMemorySignalProtocolStore`, ships with the library).
2. Build a session with `SessionBuilder`, from a retrieved `PreKeyBundle`.
3. Encrypt and decrypt messages with `SessionCipher`.

```csharp
using libsignal;
using libsignal.state.impl;

// Alice builds a session towards Bob from his pre key bundle.
var aliceStore = new InMemorySignalProtocolStore(aliceIdentityKeyPair, aliceRegistrationId);
var sessionBuilder = new SessionBuilder(aliceStore, bobAddress);
sessionBuilder.process(bobPreKeyBundle);

var aliceCipher = new SessionCipher(aliceStore, bobAddress);
CiphertextMessage encrypted = aliceCipher.encrypt(Encoding.UTF8.GetBytes("Hello"));
```

For complete, runnable examples see the test project in `src/LibSignal.Protocol.Net.Tests` and the
upstream [signal-csharp](https://github.com/signal-csharp/libsignal-protocol-dotnet) documentation.

The project can be found on [nuget](https://www.nuget.org/packages/LibSignal.Protocol.Net/).
