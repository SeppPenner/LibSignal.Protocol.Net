// SPDX-License-Identifier: AGPL-3.0-only

using System.Buffers.Text;
using Google.Protobuf;
using LibSignal.Net.Grpc.Account;
using LibSignal.Net.Grpc.Errors;
using LibSignal.Usernames;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly Dictionary<ByteString, Account> reservedNames = [];
    private readonly Dictionary<ByteString, Account> confirmedNames = [];
    private readonly Dictionary<Guid, ByteString> usernameLinks = [];
    private readonly Dictionary<Account, ByteString> accountNames = [];
    private readonly Dictionary<Account, Guid> accountLinks = [];

    /// <summary>Counts the currently confirmed username hashes.</summary>
    public int UsernameCount
    {
        get { lock (gate) return confirmedNames.Count; }
    }

    private (int, IMessage?) AccountRpc(string path, Account account, ReadOnlySpan<byte> body)
    {
        switch (path)
        {
            case "/org.signal.chat.account.Accounts/ReserveUsernameHash":
                var request = ReserveUsernameHashRequest.Parser.ParseFrom(body);
                var hash = request.UsernameHashes.FirstOrDefault(value => value.Length == 32 &&
                    (!confirmedNames.TryGetValue(value, out var owner) || owner == account) &&
                    (!reservedNames.TryGetValue(value, out var reserver) || reserver == account));
                if (hash is null)
                    return (0, new ReserveUsernameHashResponse { UsernameNotAvailable = new() });
                foreach (var old in reservedNames.Where(pair => pair.Value == account).Select(pair => pair.Key).ToArray())
                    reservedNames.Remove(old);
                reservedNames[hash] = account;
                return (0, new ReserveUsernameHashResponse { UsernameHash = hash });
            case "/org.signal.chat.account.Accounts/SetUsernameLink":
                if (!accountNames.ContainsKey(account))
                    return (0, new SetUsernameLinkResponse { NoUsernameSet = new FailedPrecondition() });
                var link = SetUsernameLinkRequest.Parser.ParseFrom(body);
                if (link.UsernameCiphertext.IsEmpty || link.UsernameCiphertext.Length > 128)
                    return (3, null);
                var id = PublishUsernameLink(account, link.UsernameCiphertext, link.KeepLinkHandle);
                return (0, new SetUsernameLinkResponse { UsernameLinkHandle = ByteString.CopyFrom(id.ToByteArray(bigEndian: true)) });
            case "/org.signal.chat.account.Accounts/DeleteUsernameHash":
                if (accountNames.Remove(account, out var removed))
                    confirmedNames.Remove(removed);
                RemoveUsernameLink(account);
                return (0, new DeleteUsernameHashResponse());
            case "/org.signal.chat.account.Accounts/DeleteUsernameLink":
                RemoveUsernameLink(account);
                return (0, new DeleteUsernameLinkResponse());
            default:
                return (12, null);
        }
    }

    private Reply ConfirmUsername(Device? device, ByteString body)
    {
        if (device is null)
            return new(401);
        using var request = ReadJson(body);
        var account = device.Account;
        var hash = ByteString.CopyFrom(Base64Url.DecodeFromChars(Field(request.RootElement, "usernameHash")));
        byte[] proof = Base64Url.DecodeFromChars(Field(request.RootElement, "zkProof"));
        var ciphertext = ByteString.CopyFrom(Base64Url.DecodeFromChars(Field(request.RootElement, "encryptedUsername")));
        if (!Username.VerifyProof(proof, hash.Span) || ciphertext.IsEmpty || ciphertext.Length > 128)
            return new(422);
        if (reservedNames.GetValueOrDefault(hash) != account && confirmedNames.GetValueOrDefault(hash) != account)
            return new(409);
        if (accountNames.Remove(account, out var previous))
            confirmedNames.Remove(previous);
        accountNames[account] = hash;
        confirmedNames[hash] = account;
        reservedNames.Remove(hash);
        return Json(new { usernameLinkHandle = PublishUsernameLink(account, ciphertext, keepHandle: false) });
    }

    private Guid PublishUsernameLink(Account account, ByteString ciphertext, bool keepHandle)
    {
        if (!keepHandle)
            RemoveUsernameLink(account);
        if (!accountLinks.TryGetValue(account, out Guid handle))
            accountLinks[account] = handle = Guid.NewGuid();
        usernameLinks[handle] = ciphertext;
        return handle;
    }

    private void RemoveUsernameLink(Account account)
    {
        if (accountLinks.Remove(account, out var id))
            usernameLinks.Remove(id);
    }

    private Reply LookupUsername(string hash) =>
        confirmedNames.TryGetValue(ByteString.CopyFrom(Base64Url.DecodeFromChars(hash)), out var account)
            ? Json(new { uuid = account.Aci.Uuid }) : new(404);

    private Reply LookupUsernameLink(string key) =>
        Guid.TryParse(key, out Guid handle) && usernameLinks.TryGetValue(handle, out var ciphertext)
            ? Json(new { usernameLinkEncryptedValue = Base64Url.EncodeToString(ciphertext.Span) }) : new(404);
}
