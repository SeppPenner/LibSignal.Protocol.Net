dotnet nuget push "src\LibSignal.Protocol.Net\bin\Release\LibSignal.Protocol.Net.*.nupkg" -s "nuget.org" --skip-duplicate -k "%NUGET_API_KEY%"
PAUSE
