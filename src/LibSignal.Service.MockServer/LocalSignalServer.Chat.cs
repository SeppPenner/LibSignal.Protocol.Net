// SPDX-License-Identifier: AGPL-3.0-only

using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Proto;
using LibSignal.ZkGroup;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly ServerSecretParams groupIssuer = ServerSecretParams.Generate();
    private int multiRecipientRequests;

    /// <summary>Counts accepted sealed sender requests that used multi-recipient fan-out.</summary>
    public int MultiRecipientRequests
    {
        get { lock (gate) return multiRecipientRequests; }
    }

    private Reply Verify(string method, string[] route, ByteString body)
    {
        if (route.Length == 0 && method == "POST")
        {
            using var json = ReadJson(body);
            string number = E164.Parse(Field(json.RootElement, "number")).ToString();
            string id = Guid.NewGuid().ToString("N");
            sessions.Add(id, new(number));
            return Session(id, sessions[id]);
        }
        if (route.Length == 0 || !sessions.TryGetValue(route[0], out var session))
            return new(404);
        if (route is [_, "code"] && method == "POST")
            session.CodeSent = true;
        else if (route is [_, "code"] && method == "PUT")
        {
            using var json = ReadJson(body);
            if (!session.CodeSent || Field(json.RootElement, "code") != VerificationCode)
                return new(403);
            session.Verified = true;
        }
        else if (route.Length != 1 || method is not ("GET" or "PATCH"))
            return new(404);
        return Session(route[0], session);
    }

    private static Reply Session(string id, VerificationSession session) => Json(new
    {
        id,
        verified = session.Verified,
        allowedToRequestCode = !session.Verified,
        requestedInformation = Array.Empty<string>()
    });

    private Reply Register(ByteString body, string authorization)
    {
        var (number, password) = Basic(authorization);
        using var json = ReadJson(body);
        var request = json.RootElement;
        string sessionId = Field(request, "sessionId");
        if (password.Length == 0 || !sessions.TryGetValue(sessionId, out var session) || !session.Verified || session.Number != number)
            return new(403);
        var existing = accounts.Values.FirstOrDefault(account => account.Number == number);
        var aci = existing?.Aci ?? new Aci(Guid.NewGuid()).ToServiceId();
        var pni = existing?.Pni ?? new Pni(Guid.NewGuid()).ToServiceId();
        string aciKey = Field(request, "aciIdentityKey");
        string pniKey = Field(request, "pniIdentityKey");
        var account = existing ?? new Account(number, aci, pni, aciKey, pniKey);
        var primary = NewDevice(account, 1, password, request);
        foreach (var old in account.Devices.Values)
            old.Connection?.TryComplete();
        account.Devices.Clear();
        account.AciKey = aciKey;
        account.PniKey = pniKey;
        if (TryValue(request.GetProperty("accountAttributes"), "unidentifiedAccessKey", out var access))
            account.AccessKey = Decode(access.GetString()!);
        account.Devices.Add(1, primary);
        accounts[aci.ToString()] = account;
        sessions.Remove(sessionId);
        return Json(new { uuid = aci.Uuid, pni = pni.Uuid, number, storageCapable = true, reregistration = existing is not null });
    }

    private static Device NewDevice(Account account, byte id, string password, JsonElement request)
    {
        var attributes = request.GetProperty("accountAttributes");
        return new Device(account, id, password, ReadKeys("aci", "registrationId"), ReadKeys("pni", "pniRegistrationId"));

        DeviceKeys ReadKeys(string identity, string registrationField) =>
            new(attributes.GetProperty(registrationField).GetUInt32(), request.GetProperty(identity + "SignedPreKey").Clone(),
                request.GetProperty(identity + "PqLastResortPreKey").Clone());
    }

    private Reply IssueCertificate(Device device, string query)
    {
        var identity = PublicKey.Deserialize(Decode(device.Account.AciKey));
        var cert = SenderCertificate.Create(device.Account.Aci.ToString(),
            Query(query, "includeE164") == "false" ? null : device.Account.Number, identity, new DeviceId(device.Id),
            new Timestamp(Now + 24 * 60 * 60 * 1000), serverCertificate, signer.PrivateKey);
        return Json(new { certificate = Convert.ToBase64String(cert.Serialize()) });
    }

    private Reply Keys(string method, string[] route, string query, ByteString body, Device? device, IReadOnlyList<string> headers)
    {
        if (route is [string serviceId, string deviceSpec] && method == "GET")
        {
            if (device is null && !HasAnonymousAccess(headers))
                return new(401);
            var account = FindAccount(serviceId);
            if (account is null)
                return new(404);
            bool pni = serviceId == account.Pni.ToString();
            var devices = account.Devices.Values.Where(entry => deviceSpec == "*" ||
                entry.Id.ToString(CultureInfo.InvariantCulture) == deviceSpec).ToArray();
            if (devices.Length == 0)
                return new(404);
            return Json(new
            {
                identityKey = pni ? account.PniKey : account.AciKey,
                devices = devices.Select(entry =>
                {
                    var keys = pni ? entry.Pni : entry.Aci;
                    return new
                    {
                        deviceId = entry.Id,
                        registrationId = keys.RegistrationId,
                        signedPreKey = keys.Signed,
                        preKey = keys.Ec.TryDequeue(out var ec) ? ec : (JsonElement?)null,
                        pqPreKey = keys.Kem.TryDequeue(out var kem) ? kem : keys.LastResort
                    };
                }).ToArray()
            });
        }
        if (device is null)
            return new(401);
        if (route is ["check"] && method == "POST")
            return CheckRepeatedKeys(device, body);
        if (route.Length != 0)
            return new(404);
        var keys = Query(query, "identity") == "pni" ? device.Pni : device.Aci;
        if (method == "GET")
            return Json(new { count = keys.Ec.Count, pqCount = keys.Kem.Count });
        if (method != "PUT")
            return new(405);
        using var json = ReadJson(body);
        var request = json.RootElement;
        if (TryValue(request, "signedPreKey", out var signed))
            keys.Signed = signed.Clone();
        if (TryValue(request, "pqLastResortPreKey", out var last))
            keys.LastResort = last.Clone();
        if (TryValue(request, "preKeys", out var ecBatch))
            ReplaceKeys(keys.Ec, ecBatch);
        if (TryValue(request, "pqPreKeys", out var kemBatch))
            ReplaceKeys(keys.Kem, kemBatch);
        return new(200);
    }

    private static Reply CheckRepeatedKeys(Device device, ByteString body)
    {
        using var json = ReadJson(body);
        var request = json.RootElement;
        var (identityKey, keys) = Field(request, "identityType") switch
        {
            "ACI" => (device.Account.AciKey, device.Aci),
            "PNI" => (device.Account.PniKey, device.Pni),
            _ => throw new FormatException("Unexpected identity type.")
        };
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData(Decode(identityKey));
        Span<byte> id = stackalloc byte[sizeof(long)];
        foreach (var key in new[] { keys.Signed, keys.LastResort })
        {
            BinaryPrimitives.WriteInt64BigEndian(id, key.GetProperty("keyId").GetInt32());
            digest.AppendData(id);
            digest.AppendData(Decode(Field(key, "publicKey")));
        }
        bool matches = CryptographicOperations.FixedTimeEquals(digest.GetHashAndReset(), Decode(Field(request, "digest")));
        return new(matches ? 200 : 409);
    }

    private static void ReplaceKeys(Queue<JsonElement> keys, JsonElement batch)
    {
        keys.Clear();
        foreach (var key in batch.EnumerateArray())
            keys.Enqueue(key.Clone());
    }

    private static bool TryValue(JsonElement parent, string name, out JsonElement value) =>
        parent.TryGetProperty(name, out value) && value.ValueKind != JsonValueKind.Null;

    private Account? FindAccount(string serviceId) =>
        accounts.GetValueOrDefault(serviceId) ?? accounts.Values.FirstOrDefault(entry => entry.Pni.ToString() == serviceId);

    private Reply SendSingle(string destination, string query, ByteString body, Device? source, IReadOnlyList<string> headers)
    {
        if (source is null && !HasAnonymousAccess(headers))
            return new(401);
        var account = FindAccount(destination);
        if (account is null)
            return new(404);
        var id = account.Pni.ToString() == destination ? account.Pni : account.Aci;
        using var json = ReadJson(body);
        ulong timestamp = json.RootElement.GetProperty("timestamp").GetUInt64();
        var messages = json.RootElement.GetProperty("messages").EnumerateArray().ToDictionary(
            message => message.GetProperty("destinationDeviceId").GetByte());
        var expected = account.Devices.Values.Where(target => target != source).ToArray();
        var mismatch = CheckDevices(expected, id, messages.ToDictionary(entry => entry.Key,
            entry => entry.Value.GetProperty("destinationRegistrationId").GetUInt32()));
        if (mismatch.MissingDevices.Count != 0 || mismatch.ExtraDevices.Count != 0)
            return Json(new { mismatch.MissingDevices, mismatch.ExtraDevices }, 409);
        if (mismatch.StaleDevices.Count != 0)
            return Json(new { mismatch.StaleDevices }, 410);
        foreach (var target in expected)
        {
            var message = messages[target.Id];
            var type = (Envelope.Types.Type)message.GetProperty("type").GetInt32();
            QueueDelivery(target, id, source, type, timestamp, ByteString.FromBase64(Field(message, "content")),
                Query(query, "story") == "true");
        }
        return Json(new { needsSync = source?.Account.Devices.Count > 1 });
    }

    private Reply SendMulti(string query, ByteString body, IReadOnlyList<string> headers)
    {
        var payload = SealedSenderV2SentMessage.Parse(body.Span);
        ulong timestamp = ulong.Parse(Query(query, "ts"), CultureInfo.InvariantCulture);
        bool story = Query(query, "story") == "true";
        if (!story)
        {
            var header = Header(headers, "group-send-token");
            if (header is null)
                return new(401);
            var token = GroupSendFullToken.Deserialize(Decode(header));
            if (!token.Verify(payload.Recipients.Keys, GroupSendDerivedKeyPair.ForExpiration(token.Expiration, groupIssuer), Now / 1000))
                return new(401);
        }

        List<DeviceMismatch> mismatches = [];
        List<string> unknown = [];
        List<(Device Target, ServiceId Id, ByteString Ciphertext)> deliveries = [];
        foreach (var (id, recipient) in payload.Recipients)
        {
            if (recipient.Devices.Count == 0)
                continue;
            var account = FindAccount(id.ToString());
            if (account is null)
            {
                unknown.Add(id.ToString());
                continue;
            }
            mismatches.Add(CheckDevices(account.Devices.Values, id,
                recipient.Devices.ToDictionary(device => device.DeviceId.Value, device => (uint)device.RegistrationId)));
            var ciphertext = ByteString.CopyFrom(payload.GetReceivedMessage(recipient));
            deliveries.AddRange(recipient.Devices.Where(device => account.Devices.ContainsKey(device.DeviceId.Value))
                .Select(device => (account.Devices[device.DeviceId.Value], id, ciphertext)));
        }
        var deviceErrors = mismatches.Where(value => value.MissingDevices.Count != 0 || value.ExtraDevices.Count != 0).ToArray();
        if (deviceErrors.Length != 0)
            return Json(deviceErrors.Select(value => new { uuid = value.Id.ToString(), devices = new { value.MissingDevices, value.ExtraDevices } }), 409);
        var stale = mismatches.Where(value => value.StaleDevices.Count != 0).ToArray();
        if (stale.Length != 0)
            return Json(stale.Select(value => new { uuid = value.Id.ToString(), devices = new { value.StaleDevices } }), 410);
        foreach (var (target, id, ciphertext) in deliveries)
            QueueDelivery(target, id, null, Envelope.Types.Type.UnidentifiedSender, timestamp, ciphertext, story);
        multiRecipientRequests++;
        return Json(new { uuids404 = unknown });
    }

    private static DeviceMismatch CheckDevices(IEnumerable<Device> expected, ServiceId id,
        IReadOnlyDictionary<byte, uint> supplied)
    {
        var devices = expected.ToDictionary(device => device.Id);
        return new(id, devices.Keys.Except(supplied.Keys).Select(value => (int)value).ToArray(),
            supplied.Keys.Except(devices.Keys).Select(value => (int)value).ToArray(),
            supplied.Where(entry => devices.TryGetValue(entry.Key, out var device) &&
                (id.Kind == ServiceIdKind.Pni ? device.Pni : device.Aci).RegistrationId != entry.Value)
                .Select(entry => (int)entry.Key).ToArray());
    }

    private void QueueDelivery(Device target, ServiceId destination, Device? source, Envelope.Types.Type type,
        ulong timestamp, ByteString content, bool story)
    {
        var envelope = new Envelope
        {
            Type = type,
            DestinationServiceIdBinary = ByteString.CopyFrom(destination.ToBinary()),
            Content = content,
            ClientTimestamp = timestamp,
            ServerTimestamp = Now,
            ServerGuidBinary = ByteString.CopyFrom(Guid.NewGuid().ToByteArray(bigEndian: true)),
            Story = story
        };
        if (source is not null && type != Envelope.Types.Type.UnidentifiedSender)
        {
            envelope.SourceServiceIdBinary = ByteString.CopyFrom(source.Account.Aci.ToBinary());
            envelope.SourceDeviceId = source.Id;
        }
        ulong requestId = ++nextRequestId;
        var delivery = Request(requestId, "/api/v1/message", envelope.ToByteString());
        delivery.Request.Headers.Add(FormattableString.Invariant($"x-signal-timestamp:{Now}"));
        target.Pending.Add(requestId, delivery);
        target.Connection?.TryWrite(delivery);
    }

    private static string? Header(IReadOnlyList<string> headers, string name)
    {
        string prefix = name + ":";
        return headers.FirstOrDefault(value => value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))?[prefix.Length..].Trim();
    }

    private static bool HasAnonymousAccess(IReadOnlyList<string> headers) =>
        Header(headers, "unidentified-access-key") is not null || Header(headers, "group-send-token") is not null;

    private static byte[] Decode(string value) => Convert.FromBase64String(value.PadRight((value.Length + 3) / 4 * 4, '='));

    private sealed record DeviceMismatch(ServiceId Id, IReadOnlyList<int> MissingDevices,
        IReadOnlyList<int> ExtraDevices, IReadOnlyList<int> StaleDevices);
}
