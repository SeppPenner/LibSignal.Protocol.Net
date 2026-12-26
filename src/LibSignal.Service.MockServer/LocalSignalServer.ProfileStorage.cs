// SPDX-License-Identifier: AGPL-3.0-only

using System.Security.Cryptography;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto.Storage;
using LibSignal.ZkGroup;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    /// <summary>The parameters clients use to verify credentials and signatures from this server.</summary>
    public ServerPublicParams ZkGroupPublicParams => groupIssuer.GetPublicParams();

    /// <summary>Returns the opaque version of an uploaded profile.</summary>
    public string? GetProfileVersion(ServiceId account)
    {
        lock (gate)
            return accounts[account.ToString()].Profile?.GetProperty("version").GetString();
    }

    /// <summary>Returns the current encrypted storage manifest version for an account.</summary>
    public ulong? StorageVersion(ServiceId account)
    {
        lock (gate)
            return accounts[account.ToString()].Manifest?.Version;
    }

    private static Reply ProfileWrite(Device? device, ByteString body)
    {
        if (device is null)
            return new(401);
        using var json = ReadJson(body);
        var profile = json.RootElement;
        var account = device.Account;
        account.Profile = profile.Clone();
        if (!profile.GetProperty("sameAvatar").GetBoolean())
            account.Avatar = profile.GetProperty("avatar").GetBoolean() ? "avatars/" + Guid.NewGuid().ToString("N") : null;
        return account.Avatar is { } path ? Json(new
        {
            key = path,
            acl = "private",
            algorithm = "AWS4-HMAC-SHA256",
            credential = "local",
            date = "local",
            policy = "local",
            signature = "local"
        }) : new(200);
    }

    private Reply ProfileRead(string[] request, string query, Device? device, IReadOnlyList<string> headers)
    {
        if (device is null && !HasAnonymousAccess(headers))
            return new(401);
        if (request.Length is < 1 or > 3 || FindAccount(request[0]) is not { } account)
            return new(404);
        var profile = account.Profile;
        if (request.Length > 1 && (profile is null || Field(profile.Value, "version") != request[1]))
            return new(404);
        string? credential = null;
        if (request.Length == 3 && Query(query, "credentialType") == "expiringProfileKey")
        {
            var aci = new Aci(account.Aci.Uuid);
            var challenge = ProfileKeyCredentialRequest.Deserialize(Convert.FromHexString(request[2]));
            var commitment = ProfileKeyCommitment.Deserialize(Decode(Field(profile!.Value, "commitment")));
            const ulong day = 86400;
            ulong expiration = (Now / 1000 / day + 3) * day;
            var issued = challenge.Issue(groupIssuer, aci, commitment, expiration, RandomNumberGenerator.GetBytes(32));
            credential = Convert.ToBase64String(issued.Serialize());
        }
        return Json(new
        {
            uuid = request[0],
            identityKey = request[0] == account.Pni.ToString() ? account.PniKey : account.AciKey,
            name = profile?.GetProperty("name").GetString(),
            about = profile?.GetProperty("about").GetString(),
            aboutEmoji = profile?.GetProperty("aboutEmoji").GetString(),
            paymentAddress = profile is { } stored && TryValue(stored, "paymentAddress", out var payment)
                ? payment.GetString() : null,
            phoneNumberSharing = profile?.GetProperty("phoneNumberSharing").GetString(),
            avatar = account.Avatar,
            credential
        });
    }

    private static Reply StorageAuth(Device? device) => device is null ? new(401)
        : Json(new { username = device.Account.Aci.ToString(), password = device.Account.StoragePassword });

    private Reply StorageRequest(string method, string[] route, string query, string authorization, ByteString body)
    {
        var (username, password) = Basic(authorization);
        if (!accounts.TryGetValue(username, out var account) || password != account.StoragePassword)
            return new(401);
        if (route is ["manifest"] && method == "GET")
            return account.Manifest is { } manifest ? Protobuf(manifest) : new(404);
        if (route is ["manifest", "version", string version] && method == "GET")
            return account.Manifest is { } current && current.Version != ulong.Parse(version) ? Protobuf(current) : new(204);
        if (route is ["read"] && method == "PUT")
        {
            var read = ReadOperation.Parser.ParseFrom(body);
            var result = new StorageItems();
            foreach (var key in read.ReadKey)
            {
                if (account.Records.TryGetValue(key, out var item))
                    result.Items.Add(item);
            }
            return Protobuf(result);
        }
        if (route.Length != 0 || method != "PUT")
            return new(404);

        var operation = WriteOperation.Parser.ParseFrom(body);
        if (operation.Manifest is null)
            return new(400);
        if (operation.Manifest.Version != (account.Manifest?.Version ?? 0) + 1)
            return account.Manifest is { } previous && Query(query, "sendRemoteManifestOnConflict") != "false"
                ? Protobuf(previous, 409) : new(409);
        if (operation.ClearAll)
            account.Records.Clear();
        foreach (var key in operation.DeleteKey)
            account.Records.Remove(key);
        foreach (var item in operation.InsertItem)
            account.Records[item.Key] = item;
        account.Manifest = operation.Manifest;
        return new(200);
    }

    private static Reply Protobuf(IMessage value, int status = 200) =>
        new(status, value.ToByteString(), "application/x-protobuf");
}
