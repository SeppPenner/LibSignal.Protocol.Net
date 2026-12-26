// SPDX-License-Identifier: AGPL-3.0-only

using System.Text;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using LibSignal.ZkGroup;

using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
var token = timeout.Token;
await using var server = await LocalSignalServer.StartAsync(token);
await using var alice = await ConsoleDevice.RegisterAsync(server, "+12025550101", token);
await using var bob = await ConsoleDevice.RegisterAsync(server, "+12025550102", token);
Console.WriteLine("Registered Alice and Bob over loopback HTTPS.");

await using var desktop = await alice.LinkAsync("Alice Desktop", token);
Console.WriteLine($"Linked Alice Desktop as device {desktop.Device.Value} over the provisioning WebSocket.");

ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
ConsoleDevice.EnsureSent(await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = timestamp, Body = "Hello Bob" },
    new(Access: SealedSenderAccess.Unrestricted(alice.Certificate)), token));
var first = await bob.ReceiveAsync(token);
Console.WriteLine($"Bob decrypted Alice's sealed message: {first.Content.DataMessage.Body}");
Console.WriteLine($"Alice Desktop decrypted the sent transcript: {(await desktop.ReceiveAsync(token)).Content.SyncMessage.Sent.Message.Body}");

ConsoleDevice.EnsureSent(await bob.Sender.SendDataAsync(alice.Id, new() { Timestamp = timestamp + 1, Body = "Hello Alice" },
    cancellationToken: token));
Console.WriteLine($"Alice decrypted Bob's reply: {(await alice.ReceiveAsync(token)).Content.DataMessage.Body}");
await desktop.ReceiveAsync(token);

byte[] payload = "An attachment from Alice."u8.ToArray();
using var attachment = new SignalServiceAttachmentStream(new MemoryStream(payload), payload.Length, "text/plain")
{
    FileName = "hello.txt"
};
var pointer = await alice.Sender.UploadAttachmentAsync(attachment, incremental: true, cancellationToken: token);
ConsoleDevice.EnsureSent(await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = timestamp + 2, Attachments = [pointer] },
    cancellationToken: token));
var remotePointer = SignalServiceAttachmentPointer.FromProto((await bob.ReceiveAsync(token)).Content.DataMessage.Attachments.Single());
Console.WriteLine($"Bob verified and downloaded {remotePointer.FileName}: {Encoding.UTF8.GetString(await bob.DownloadAsync(remotePointer, token))}");
await desktop.ReceiveAsync(token);

var aliceProfile = await alice.CreateProfileAsync("Alice", token);
var bobProfile = await bob.CreateProfileAsync("Bob", token);
var parameters = GroupSecretParams.Generate();
var operations = new GroupsV2Operations(new ClientZkOperations(server.ZkGroupPublicParams), 32);
var group = operations.CreateNewGroup(parameters, "Local group", new(alice.Id, aliceProfile), [new(bob.Id, bobProfile)]);
var now = DateTimeOffset.UtcNow;
var authorization = await alice.AuthorizeGroupAsync(parameters, now, token);
var created = await alice.Groups.CreateGroupAsync(group, authorization, token);
Console.WriteLine($"Created {created.Group.Title} with {created.Group.Members.Count} members.");

var received = operations.ForGroup(parameters).ReceiveEndorsements(alice.Aci, created.Group, created.Endorsements, now)
    ?? throw new InvalidOperationException("The group service omitted its endorsements.");
var endorsements = new GroupSendEndorsements(received, alice.Certificate, parameters);
var groupMessage = new SignalServiceDataMessage
{
    Timestamp = timestamp + 3,
    Body = "Hello group",
    GroupContext = new(parameters.MasterKey, created.Group.Revision)
};
var groupResults = await alice.Sender.SendGroupDataAsync(Guid.NewGuid(), [bob.Id], groupMessage, endorsements, cancellationToken: token);
ConsoleDevice.EnsureSent(groupResults.Single());
var distribution = await bob.ReceiveAsync(token);
if (!distribution.Content.HasSenderKeyDistributionMessage)
    throw new InvalidOperationException("Expected a sender-key distribution message.");
var groupDelivery = await bob.ReceiveAsync(token);
if (groupDelivery.Metadata.EnvelopeMetadata.CiphertextMessageType != CiphertextMessageType.SenderKey)
    throw new InvalidOperationException("Expected a sender-key message.");
Console.WriteLine($"Bob decrypted the sender-key message: {groupDelivery.Content.DataMessage.Body}");
Console.WriteLine($"The loopback service accepted {server.MultiRecipientRequests} multi-recipient request.");
