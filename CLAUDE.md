# Project rules for Claude

## What this is

LibSignal.Protocol.Net is a .NET port of the Signal protocol library (libsignal-protocol-java /
dotnet). `GeneratePackageOnBuild` is on, the library is the product, published as the NuGet package
`LibSignal.Protocol.Net`. `HowToUse.md` and `Updating.md` are the user and maintainer docs.

One solution `src/LibSignal.Protocol.Net.sln`:

- `src/LibSignal.Protocol.Net/LibSignal.Protocol.Net.csproj`, a wide
  `TargetFrameworks` list `net46;net462;net47;net472;net48;netstandard2.0;netstandard2.1;netcoreapp2.1;netcoreapp3.1;net5.0`.
  The code is organised into `State`, `Ratchet`, `Groups`, `Ecc`, `Kdf`, `Fingerprint`, `Protocol`,
  `Devices`, `Util` and `Logging`, plus the exception types in the root.
- `src/LibSignal.Protocol.Net.Tests/`: an MSTest project targeting `net5.0`, with the Curve, Session,
  Ratchet, Group and Fingerprint tests.
- `Protobuf/`: the `.proto` definitions the wire format is generated from.
- `Icon.png`, `License.txt`, `README.md` and `Changelog.md` are packed into the NuGet package from
  the repository root. `PushPackage.bat` pushes it.

## Build

```powershell
dotnet build src/LibSignal.Protocol.Net.sln -c Release
dotnet test src/LibSignal.Protocol.Net.sln
```

- Building the full target list needs the old .NET Framework reference assemblies installed. On a
  machine without them, restrict the build to a framework that is present, for example
  `dotnet build src/LibSignal.Protocol.Net.sln -c Release -f net5.0`, and say so.
- Versions come from `GitVersion.MsBuild` (5.7.0 here) out of the git tags. `PackageRequireLicenseAcceptance`
  is on, that is intentional.

## Code conventions

- File-scoped or block namespaces as the surrounding file uses, XML doc comments where the
  surrounding code has them. This is a port, so prefer staying faithful to the upstream structure
  over restyling it.

## Known quirks

- **README and some project metadata carry copy paste leftovers** from
  Serilog.Sinks.MicrosoftTeams.Alternative (the README heading, the `RepositoryUrl` pointing at
  `serilog-contrib`). They are wrong but longstanding, fix them only as a deliberate, named change,
  not silently.
- **This is a security protocol port.** Do not "simplify" crypto or the ratchet, and do not
  regenerate the test vectors, they are the compatibility proof against the Java and dotnet originals.

## Releasing

1. Make the change.
2. Update the release notes in the `.csproj` and add an entry at the top of `Changelog.md`.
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
