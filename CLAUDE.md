# Project rules for Claude

## What this is

LibSignal.Protocol.Net is an unofficial .NET port of the Signal protocol library
(libsignal-protocol-java). `GeneratePackageOnBuild` is on, the library is the product, published as
the NuGet package `LibSignal.Protocol.Net`.

The code is a repackaging of
[signal-csharp/libsignal-protocol-dotnet](https://github.com/signal-csharp/libsignal-protocol-dotnet)
(GPL-3.0), lifted onto Net 10.0 and Net 11.0. The repository was an unfinished hand translation
until version 1.0.1.0 (it never compiled, the crypto classes were still Java); that attempt was
replaced wholesale by the tested signal-csharp sources.

One solution `src/LibSignal.Protocol.Net.sln`:

- `src/LibSignal.Protocol.Net/LibSignal.Protocol.Net.csproj`, `TargetFrameworks` `net10.0;net11.0`,
  the packable library. Code namespace is `libsignal.*` (from the upstream port), the package id and
  assembly name are `LibSignal.Protocol.Net`. Organised into `ecc`, `kdf`, `ratchet`, `groups`,
  `state`, `protocol`, `fingerprint`, `devices` and `util`, plus the exception types and the Protobuf
  `.proto` files and their generated `*Protos.cs` in the matching folders.
- `src/LibSignal.Protocol.Net.Tests/`, an MSTest project targeting `net11.0`, with 41 tests
  (Curve, Session, SimultaneousInitiate, Groups, Fingerprint, Ratchet, Kdf). These are the Signal
  test vectors, the compatibility proof against the Java and dotnet originals.

Dependencies: `curve25519-dotnet` (the X25519 / XEdDSA / VRF primitives, not bundled in the
repository), `Google.Protobuf` (pinned at `3.37.1` to match the committed generated classes) and
`May-dotnet` (the Maybe type the port uses). `Microsoft.SourceLink.GitHub` and `GitVersion.MsBuild`
are the build tooling.

## Build

```powershell
dotnet build src/LibSignal.Protocol.Net.sln -c Release
dotnet test src/LibSignal.Protocol.Net.sln
```

- The library multi targets `net10.0` and `net11.0`, the test project targets `net11.0` (the newest
  framework the library targets). Keep the test project on that.
- Versions come from `GitVersion.MsBuild` out of the git tags. Never edit a version by hand.
- `dotnet test` runs 41 tests, they need no network. Never claim a test run that did not happen, the
  test vectors are the only correctness check for the crypto.
- If a plain restore fails with `NU1301` because of private feeds registered on the machine, restore
  with an explicit source: `dotnet restore src/LibSignal.Protocol.Net.sln --source https://api.nuget.org/v3/index.json`.

## Code conventions

- This is an upstream port. Prefer staying faithful to the signal-csharp structure and naming
  (`libsignal.*` namespaces, Java-style camelCase method names) over restyling it. Pull fixes from
  upstream rather than diverging.

## Known quirks

- **The license is GPL-3.0-only.** It was inherited from signal-csharp when the sources were adopted
  in 1.0.1.0 (the repository was MIT before, but never shipped a working build). `License.txt` holds
  the GPL text, `PackageRequireLicenseAcceptance` is on.
- **`Google.Protobuf` is pinned at 3.37.1.** The committed `*Protos.cs` were generated for that
  version. Upgrading the package means regenerating the protobuf classes from the `.proto` files, do
  not bump it on its own.
  - Use the `protoc` that matches the runtime version, from the `Google.Protobuf.Tools` NuGet package
    of the same version (`tools/windows_x64/protoc.exe`, 3.37.1 ships `libprotoc 37.1`).
  - The source is `src/LibSignal.Protocol.Net/Protobuf/*.proto` (proto3, with `csharp_namespace`).
    The root `Protobuf/` folder holds the original proto2 files from libsignal-protocol-java and is
    not the generation source.
  - Run inside `src/LibSignal.Protocol.Net/Protobuf`:
    `protoc --proto_path=. --csharp_out=<out> FingerprintProtocol.proto LocalStorageProtocol.proto WhisperTextProtocol.proto`,
    no further options. Copy the output unformatted to `fingerprint/FingerprintProtos.cs`,
    `state/StorageProtos.cs` and `protocol/SignalProtos.cs`.
  - The hand written `SignalMessage`, `PreKeySignalMessage`, `SenderKeyMessage` and
    `SenderKeyDistributionMessage` in `protocol/` are `partial` with the generated message classes,
    so the message names and the generated members they use must stay.
- **This is a security protocol port.** Do not "simplify" the crypto or the ratchet, and do not
  regenerate or edit the test vectors, they are the compatibility proof.

## Releasing

1. Make the change.
2. Update `PackageReleaseNotes` in the `.csproj` and add an entry at the top of `Changelog.md`.
3. Commit that, tag the commit with the plain version number (no `v` prefix), push the commits and
   the tag. `PushPackage.bat` publishes the package, but only on explicit request.

## Git

- **Never amend a commit.** No `git commit --amend`, not for a typo in the message, not to add a
  forgotten file, not even when the commit is still local. Write a follow-up commit instead. The
  release tags sit on exact commits, so rewriting history moves the ground under a tag. Keep the
  history append-only.

## Writing style

- Commit messages are written **in English only**: short, precise subject line, explanatory body
  when needed.
- Code comments and comments in project or configuration files are **English**, regardless of the
  language used in the conversation.
- **No em dashes or en dashes**, neither in prose, commit messages, code comments nor documentation.
  Use a regular hyphen, comma, colon, parentheses or a separate sentence.
- German texts (documentation, chat replies) always use real umlauts and ß, never ASCII
  transliterations such as `ae`, `oe`, `ue` or `ss`. Identifiers, file names and configuration keys
  stay unchanged where umlauts are technically undesirable.
