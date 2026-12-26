// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceMessageSender.java
// and api/keys/PreKeyRepository.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Keys;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Proto;
using RetryReceipt = LibSignal.Protocol.DecryptionErrorMessage;

namespace LibSignal.Service;

/// <summary>Reports progress through a service message send and its linked-device transcript.</summary>
public enum ServiceSendStage
{
    /// <summary>The sender key is shared with the eligible group devices.</summary>
    SenderKeyShared,
    /// <summary>The first ciphertext for the message is ready.</summary>
    MessageEncrypted,
    /// <summary>The service has accepted the message send.</summary>
    MessageSent,
    /// <summary>The first ciphertext for the linked-device sync is ready.</summary>
    SyncMessageEncrypted,
    /// <summary>The service has accepted the linked-device sync.</summary>
    SyncMessageSent
}

/// <summary>Controls delivery and sealed sender behavior for an individual service message.</summary>
/// <param name="Access">The optional anonymous authorization and sender certificate.</param>
/// <param name="Hint">The hint included in sealed content.</param>
/// <param name="GroupId">The optional group or distribution identifier in the sealed content.</param>
/// <param name="Online">Whether to deliver only to online devices.</param>
/// <param name="Urgent">Whether to request urgent delivery.</param>
/// <param name="Story">Whether the service should treat the envelope as story traffic.</param>
/// <param name="FallbackAccess">An alternative anonymous authorization to try if the first is rejected.</param>
/// <param name="IncludePniSignature">Whether to include proof that the local PNI owns the sending ACI.</param>
/// <param name="StoryRecipients">The distribution manifest to include in a linked-device story transcript.</param>
/// <param name="RecipientUpdate">Whether to sync a recipient update for an existing message.</param>
public sealed record ServiceSendOptions(SealedSenderAccess? Access = null, ContentHint Hint = ContentHint.Default,
    ByteString? GroupId = null, bool Online = false, bool Urgent = true, bool Story = false,
    SealedSenderAccess? FallbackAccess = null, bool IncludePniSignature = false,
    IReadOnlyList<SignalServiceStoryMessageRecipient>? StoryRecipients = null, bool RecipientUpdate = false)
{
    /// <summary>Observes message and transcript progress on the caller's send operation.</summary>
    public Action<ServiceSendStage>? Progress { get; init; }
}

/// <summary>Encrypts and sends individual and sender-key messages using the local account stores.</summary>
public sealed class SignalServiceMessageSender
{
    private const int Attempts = 4;
    private const int MaximumParallelPreKeyFetches = 32;
    private static readonly DeviceId Primary = new(1);
    private readonly ServiceId local;
    private readonly DeviceId device;
    private readonly ISignalServiceAccountDataStore account;
    private readonly ISignalServiceDataStore stores;
    private readonly IServiceMessageTransport transport;
    private readonly IServicePreKeySource keys;
    private readonly AttachmentUploader? uploader;
    private readonly ISignalSessionLock sessionLock;
    private readonly SignalServiceCipher cipher;
    private readonly TimeProvider clock;
    private readonly int maxEnvelopeSize;
    private readonly int maxIncrementalMacs;
    private readonly PushServiceSocket? restFallback;

    /// <summary>Reports when the sender establishes or replaces sessions for an account.</summary>
    public event Action<ServiceId>? SessionsEstablished;

    /// <summary>Creates a sender over the message API, key service and optional attachment uploader.</summary>
    public SignalServiceMessageSender(ISignalServiceDataStore stores, DeviceId device, IServiceMessageTransport transport,
        IServicePreKeySource keys, AttachmentUploader? uploader = null, ISignalSessionLock? sessionLock = null,
        TimeProvider? timeProvider = null, int maxEnvelopeSize = 0, PushServiceSocket? restFallback = null,
        int maxIncrementalMacs = 0)
    {
        local = stores.Aci.ToServiceId();
        this.stores = stores;
        account = stores.AciStore;
        this.device = device;
        this.transport = transport;
        this.keys = keys;
        this.uploader = uploader;
        this.sessionLock = sessionLock ?? SignalSessionLock.ForStore(account);
        clock = timeProvider ?? TimeProvider.System;
        this.maxEnvelopeSize = maxEnvelopeSize;
        this.restFallback = restFallback;
        this.maxIncrementalMacs = maxIncrementalMacs;
        cipher = new SignalServiceCipher(local, device, account, sessionLock: this.sessionLock);
    }

    /// <summary>Cancels outstanding requests on the configured HTTPS fallback socket.</summary>
    public void CancelInFlightRequests() => restFallback?.CancelInFlightRequests();

    /// <summary>Sends a data message and propagates the sent transcript to linked devices if required.</summary>
    public async Task<SendMessageResult> SendDataAsync(ServiceId recipient, SignalServiceDataMessage message,
        ServiceSendOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new();
        var wire = await BuildDataAsync(message, cancellationToken).ConfigureAwait(false);
        return await SendWithTranscriptAsync(recipient, message.Timestamp, new Content { DataMessage = wire },
            options with { GroupId = options.GroupId ?? message.GroupId }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends an edit with its original target timestamp and syncs the edit to linked devices.</summary>
    public async Task<SendMessageResult> SendEditAsync(ServiceId recipient, SignalServiceEditMessage edit,
        ServiceSendOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new();
        var wire = await BuildDataAsync(edit.DataMessage, cancellationToken).ConfigureAwait(false);
        var content = new Content { EditMessage = new EditMessage { DataMessage = wire, TargetSentTimestamp = edit.TargetSentTimestamp } };
        return await SendWithTranscriptAsync(recipient, edit.DataMessage.Timestamp, content,
            options with { GroupId = options.GroupId ?? edit.DataMessage.GroupId }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends a story and syncs it to linked devices.</summary>
    public async Task<SendMessageResult> SendStoryAsync(ServiceId recipient, ulong timestamp, SignalServiceStoryMessage story,
        ServiceSendOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new();
        var wire = await BuildStoryAsync(story, cancellationToken).ConfigureAwait(false);
        return await SendWithTranscriptAsync(recipient, timestamp, new Content { StoryMessage = wire },
            options with { Story = true, GroupId = options.GroupId ?? story.GroupContext?.GroupId }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends an application delivery, read or viewed receipt.</summary>
    public Task<SendMessageResult> SendReceiptAsync(ServiceId recipient, SignalServiceReceiptMessage receipt,
        SealedSenderAccess? access = null, CancellationToken cancellationToken = default, bool includePniSignature = false) =>
        SendContentAsync(recipient, receipt.When, new Content { ReceiptMessage = receipt.ToProto() },
            new(Access: access, Hint: ContentHint.Implicit, Urgent: false, IncludePniSignature: includePniSignature), cancellationToken);

    /// <summary>Sends an online-only typing notification.</summary>
    public Task<SendMessageResult> SendTypingAsync(ServiceId recipient, SignalServiceTypingMessage message,
        SealedSenderAccess? access = null, CancellationToken cancellationToken = default) =>
        SendContentAsync(recipient, message.Timestamp, new Content { TypingMessage = message.ToProto() },
            new(Access: access, Hint: ContentHint.Implicit, GroupId: message.GroupId, Online: true, Urgent: false), cancellationToken);

    /// <summary>Sends a calling payload, optionally scoped to a sealed sender recipient.</summary>
    public Task<SendMessageResult> SendCallAsync(ServiceId recipient, ulong timestamp, SignalServiceCallMessage call,
        ServiceSendOptions? options = null, CancellationToken cancellationToken = default) =>
        SendContentAsync(recipient, timestamp, new Content { CallMessage = call.ToProto() },
            options ?? new(Urgent: call.IsUrgent), cancellationToken);

    /// <summary>Sends a padded null message to establish or refresh a session without a visible message.</summary>
    public Task<SendMessageResult> SendNullAsync(ServiceId recipient, SealedSenderAccess? access = null,
        CancellationToken cancellationToken = default)
        => SendContentAsync(recipient, NowTimestamp(), new Content { NullMessage = CreateNullMessage() },
            new(Access: access, Hint: ContentHint.Implicit, Urgent: false), cancellationToken);

    /// <summary>Sends the verification cover message and syncs verified identity state to linked devices.</summary>
    public async Task<SendMessageResult> SendVerifiedAsync(VerifiedMessage verification, CancellationToken cancellationToken = default)
    {
        var padding = CreateNullMessage();
        ulong timestamp = verification.Timestamp ?? NowTimestamp();
        var result = await SendContentAsync(verification.Destination.ToServiceId(), timestamp,
            new Content { NullMessage = padding }, new(Hint: ContentHint.Implicit, Urgent: false), cancellationToken).ConfigureAwait(false);
        if (result is SendMessageResult.Success { NeedsSync: true })
        {
            var verified = verification.ToProto();
            verified.NullMessage = padding.ToByteString();
            await SendAssociatedSyncAsync(new SyncMessage { Verified = verified }, timestamp, false, [result], cancellationToken).ConfigureAwait(false);
        }
        return result;
    }

    /// <summary>Uploads framed contacts and syncs the resulting attachment pointer to linked devices.</summary>
    public async Task<SendMessageResult> SendContactsAsync(SignalServiceAttachmentStream contacts, bool complete,
        CancellationToken cancellationToken = default)
    {
        if (!account.IsMultiDevice)
            return new SendMessageResult.Success(local, [], false, false, TimeSpan.Zero, null);
        var pointer = await UploadAttachmentAsync(contacts, cancellationToken: cancellationToken).ConfigureAwait(false);
        var sync = new SyncMessage { Contacts = new SyncMessage.Types.Contacts { Blob = pointer.ToProto(), Complete = complete } };
        return await SendSyncAsync(sync, NowTimestamp(), false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Creates a PNI signature over the local ACI identity key, when a PNI is registered.</summary>
    public async Task<PniSignatureMessage?> CreatePniSignatureAsync()
    {
        if (stores.Pni is not { } pni || stores.PniStore is not { } pniStore)
            return null;
        var aciKey = await account.GetIdentityKeyPairAsync().ConfigureAwait(false);
        var pniKey = await pniStore.GetIdentityKeyPairAsync().ConfigureAwait(false);
        return new PniSignatureMessage
        {
            Pni = ByteString.CopyFrom(pni.Uuid.ToByteArray(bigEndian: true)),
            Signature = ByteString.CopyFrom(pniKey.SignAlternateIdentity(aciKey.IdentityKey))
        };
    }

    /// <summary>Sends a padded sync message with the priority of its payload.</summary>
    public Task<SendMessageResult> SendSyncAsync(SignalServiceSyncMessage sync, ulong timestamp,
        CancellationToken cancellationToken = default) => SendSyncAsync(sync, timestamp, sync.IsUrgent, cancellationToken);

    /// <summary>Sends a padded sync message to the local account's other devices with explicit priority.</summary>
    public Task<SendMessageResult> SendSyncAsync(SignalServiceSyncMessage sync, ulong timestamp, bool urgent,
        CancellationToken cancellationToken = default) => account.IsMultiDevice
        ? SendSyncAsync(sync.ToProto(), timestamp, urgent, cancellationToken)
        : Task.FromResult<SendMessageResult>(new SendMessageResult.Success(local, [], false, false, TimeSpan.Zero, null));

    /// <summary>Sends a retry receipt using the plaintext protocol format, optionally inside sealed sender.</summary>
    public Task<SendMessageResult> SendRetryReceiptAsync(ServiceId recipient, ulong timestamp, RetryReceipt receipt,
        SealedSenderAccess? access = null, ByteString? groupId = null, CancellationToken cancellationToken = default) =>
        SendEnvelopeAsync(recipient, timestamp, EnvelopeContent.Plaintext(PlaintextContent.FromDecryptionError(receipt), groupId),
            new(Access: access, Urgent: false), cancellationToken);

    /// <summary>Archives a session after a retry receipt-identified ratchet key matches the active sending chain.</summary>
    public async Task<bool> ApplyRetryReceiptAsync(ServiceId recipient, DeviceId recipientDevice, RetryReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        if (receipt.DeviceId != (uint)device.Value || receipt.RatchetKey is not { } ratchetKey)
            return false;
        var address = recipient.ToProtocolAddress(recipientDevice);
        using var lease = await sessionLock.AcquireAsync(cancellationToken).ConfigureAwait(false);
        var record = await account.LoadSessionAsync(address).ConfigureAwait(false);
        if (record is null || !record.CurrentRatchetKeyMatches(ratchetKey))
            return false;
        await account.ArchiveSessionAsync(address).ConfigureAwait(false);
        await account.ClearSenderKeySharedWithAsync([address]).ConfigureAwait(false);
        return true;
    }

    /// <summary>Resends an application-retained message in response to a retry receipt for the original send.</summary>
    public async Task<SendMessageResult> ResendForRetryAsync(ServiceId recipient, DeviceId recipientDevice,
        RetryReceipt receipt, ulong originalTimestamp, Content original, ServiceSendOptions? options = null,
        Guid? senderKeyDistribution = null, CancellationToken cancellationToken = default)
    {
        if (receipt.DeviceId != (uint)device.Value || receipt.Timestamp.EpochMilliseconds != originalTimestamp)
            throw new ArgumentException("The retry receipt does not identify this device and message.", nameof(receipt));
        options ??= new();
        await ApplyRetryReceiptAsync(recipient, recipientDevice, receipt, cancellationToken).ConfigureAwait(false);
        if (senderKeyDistribution is not null)
        {
            using var lease = await sessionLock.AcquireAsync(cancellationToken).ConfigureAwait(false);
            await account.ClearSenderKeySharedWithAsync([recipient.ToProtocolAddress(recipientDevice)]).ConfigureAwait(false);
            var distribution = await new SignalGroupSessionBuilder(account)
                .CreateAsync(local.ToProtocolAddress(device), senderKeyDistribution.Value).ConfigureAwait(false);
            original = original.Clone();
            original.SenderKeyDistributionMessage = ByteString.CopyFrom(distribution.Serialize());
        }
        return await SendContentAsync(recipient, originalTimestamp, original, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends an already assembled wire content message through session encryption and device reconciliation.</summary>
    public async Task<SendMessageResult> SendContentAsync(ServiceId recipient, ulong timestamp, Content content,
        ServiceSendOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new();
        if (options.IncludePniSignature)
        {
            content = content.Clone();
            content.PniSignatureMessage = await CreatePniSignatureAsync().ConfigureAwait(false);
        }
        return await SendEnvelopeAsync(recipient, timestamp, EnvelopeContent.Encrypted(content, options.Hint, options.GroupId),
            options, cancellationToken, sync: content.SyncMessage is not null).ConfigureAwait(false);
    }

    /// <summary>Encrypts a PNI initialization sync for one specific linked device during a number change.</summary>
    public async Task<ChatDeviceMessage> EncryptPniInitializationAsync(DeviceId destination,
        SyncMessage.Types.PniChangeNumber initialization, CancellationToken cancellationToken = default)
    {
        if (destination == device)
            throw new ArgumentException("The update must be addressed to another device.", nameof(destination));
        var sync = new SyncMessage
        {
            PniChangeNumber = initialization.Clone(),
            Padding = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(1, 513)))
        };
        var content = EnvelopeContent.Encrypted(new Content { SyncMessage = sync }, ContentHint.Implicit);
        CheckSize(content);
        var address = local.ToProtocolAddress(destination);
        using var lease = await sessionLock.AcquireAsync(cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        var record = await account.LoadSessionAsync(address).ConfigureAwait(false);
        if (record?.HasUsableSenderChain(now, SessionUsabilityRequirements.NotStale) != true)
        {
            var bundle = await keys.GetPreKeyAsync(local, destination, cancellationToken).ConfigureAwait(false);
            await InstallBundleAsync(address, bundle, now).ConfigureAwait(false);
        }
        return await cipher.EncryptLockedAsync(address, content, now, null).ConfigureAwait(false);
    }

    internal async Task<DeviceId[]> GetNumberChangeDevicesAsync(DeviceId primary, CancellationToken token)
    {
        if (primary != Primary || device != primary)
            throw new InvalidOperationException("Only the primary device can prepare a number change.");
        using var lease = await sessionLock.AcquireAsync(token).ConfigureAwait(false);
        var sessions = await account.LoadActiveSessionsAsync([local], clock.GetUtcNow()).ConfigureAwait(false);
        return sessions.Keys.Select(address => address.DeviceId).Append(primary).Distinct().Order().ToArray();
    }

    internal Task RepairNumberChangeDevicesAsync(Account.AccountStatusException error, CancellationToken token) =>
        RepairDevicesAsync(local, DeviceIds(error.MismatchedDevices?.ExtraDevices), DeviceIds(error.MismatchedDevices?.MissingDevices),
            DeviceIds(error.StaleDevices?.StaleDevices), token);

    internal bool IsPrimaryFor(Aci aci) => local == aci.ToServiceId() && device == Primary;

    /// <summary>Notifies linked devices that they should refresh the name of the given device.</summary>
    public Task<SendMessageResult> SendDeviceNameChangeAsync(DeviceId changed, CancellationToken cancellationToken = default) =>
        SendSyncAsync(new SyncMessage { DeviceNameChange = new() { DeviceId = changed.Value } },
            NowTimestamp(), false, cancellationToken);

    /// <summary>Notifies linked devices to refresh the account's username and link.</summary>
    public Task<SendMessageResult> SendUsernameChangeAsync(CancellationToken cancellationToken = default) =>
        SendSyncAsync(new SyncMessage { UsernameChange = new() }, NowTimestamp(), false, cancellationToken);

    /// <summary>Sends a sender-key group envelope after distributing keys to every eligible device.</summary>
    public Task<IReadOnlyList<SendMessageResult>> SendGroupAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        ulong timestamp, Content content, Func<IReadOnlyCollection<ServiceId>, SealedSenderAccess> groupAccess,
        Func<ServiceId, SealedSenderAccess?>? individualAccess = null, ServiceSendOptions? options = null,
        IReadOnlyList<ServiceId>? excluded = null, CancellationToken cancellationToken = default) =>
        SendGroupCoreAsync(distributionId, recipients, timestamp, content, groupAccess, individualAccess, options, excluded,
            sendTranscript: true, cancellationToken);

    internal async Task<IReadOnlyList<SendMessageResult>> SendGroupCoreAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        ulong timestamp, Content content, Func<IReadOnlyCollection<ServiceId>, SealedSenderAccess> groupAccess,
        Func<ServiceId, SealedSenderAccess?>? individualAccess, ServiceSendOptions? options,
        IReadOnlyList<ServiceId>? excluded, bool sendTranscript, CancellationToken cancellationToken,
        bool allowEncryptionFallback = false)
    {
        options ??= new();
        CheckSize(content.CalculateSize(), content);
        var working = recipients.Where(recipient => recipient != local).Distinct().ToList();
        var results = new List<SendMessageResult>(working.Count);
        long start = clock.GetTimestamp();
        bool reportedEncryption = false;
        for (int attempt = 0; working.Count > 0 && attempt < Attempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var distributions = await ShareSenderKeyAsync(distributionId, working, options,
                    individualAccess, cancellationToken).ConfigureAwait(false);
                foreach (var failure in distributions.OfType<SendMessageResult.Failure>())
                {
                    working.Remove(failure.Destination);
                    results.Add(failure);
                }
                if (working.Count == 0)
                    break;

                var access = groupAccess(working);
                IReadOnlyDictionary<ProtocolAddress, SessionRecord> sessions;
                byte[] encrypted;
                using (await sessionLock.AcquireAsync(cancellationToken).ConfigureAwait(false))
                {
                    sessions = await account.LoadActiveSessionsAsync(working, clock.GetUtcNow()).ConfigureAwait(false);
                    var destinations = sessions.Keys.Order().ToArray();
                    var shared = await account.GetSenderKeySharedWithAsync(distributionId).ConfigureAwait(false);
                    if (working.Any(recipient => !sessions.ContainsKey(recipient.ToProtocolAddress(Primary))) ||
                        destinations.Any(address => !shared.Contains(address)))
                        continue;
                    try
                    {
                        encrypted = await cipher.EncryptForGroupLockedAsync(distributionId, destinations,
                            destinations.Select(address => sessions[address]).ToArray(), access.SenderCertificate,
                            content, options.Hint, options.GroupId, excluded).ConfigureAwait(false);
                    }
                    catch (SignalProtocolException error) when (allowEncryptionFallback &&
                        error.Error is SignalProtocolError.InvalidRegistrationId or SignalProtocolError.SessionNotFound)
                    {
                        throw new GroupEncryptionFallbackException(error);
                    }
                }

                if (!reportedEncryption)
                {
                    options.Progress?.Invoke(ServiceSendStage.SenderKeyShared);
                    options.Progress?.Invoke(ServiceSendStage.MessageEncrypted);
                    reportedEncryption = true;
                }
                var unregistered = await transport.SendGroupMessageAsync(encrypted, timestamp, access.Authorization,
                    options.Online, options.Urgent, cancellationToken).ConfigureAwait(false);
                options.Progress?.Invoke(ServiceSendStage.MessageSent);
                foreach (var recipient in working)
                {
                    results.Add(unregistered.Contains(recipient)
                        ? new SendMessageResult.Failure(recipient, SendMessageResult.FailureKind.Unregistered)
                        : new SendMessageResult.Success(recipient,
                            sessions.Keys.Where(address => address.Name == recipient.ToString()).Select(address => address.DeviceId).ToArray(),
                            true, account.IsMultiDevice, clock.GetElapsedTime(start), content.Clone()));
                }
                working.Clear();
                break;
            }
            catch (ChatDeviceMismatchException error) when (attempt + 1 < Attempts)
            {
                foreach (var change in error.Accounts)
                {
                    if (!working.Contains(change.Account))
                        throw new InvalidDataException("A group send response referred to an account outside the request.", error);
                    try
                    {
                        await RepairDevicesAsync(change.Account, change.Extra, change.Missing, change.Stale, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (Exception repairError) when (FailureFor(repairError) is { } failure)
                    {
                        working.Remove(change.Account);
                        results.Add(new SendMessageResult.Failure(change.Account, failure, repairError));
                    }
                }
            }
        }

        if (working.Count != 0)
            throw new IOException("Unable to reconcile recipient devices for a group send.");
        if (sendTranscript && account.IsMultiDevice && HasTranscriptContent(content))
            await SendTranscriptAsync(null, timestamp, content, results, options with { Urgent = false }, cancellationToken)
                .ConfigureAwait(false);
        return results;
    }

    /// <summary>Sends a data message to a group using member endorsements for distribution and sealed fan-out.</summary>
    public async Task<IReadOnlyList<SendMessageResult>> SendGroupDataAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        SignalServiceDataMessage message, GroupSendEndorsements endorsements, ServiceSendOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new();
        var data = await BuildDataAsync(message, cancellationToken).ConfigureAwait(false);
        return await SendGroupAsync(distributionId, recipients, message.Timestamp, new Content { DataMessage = data }, endorsements.ForGroup,
            endorsements.ForIndividual, options with { GroupId = options.GroupId ?? message.GroupId },
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends an edit to a group using member endorsements for distribution and sealed fan-out.</summary>
    public async Task<IReadOnlyList<SendMessageResult>> SendGroupEditAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        SignalServiceEditMessage edit, GroupSendEndorsements endorsements, ServiceSendOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new();
        var data = await BuildDataAsync(edit.DataMessage, cancellationToken).ConfigureAwait(false);
        var content = new Content { EditMessage = new EditMessage { DataMessage = data, TargetSentTimestamp = edit.TargetSentTimestamp } };
        return await SendGroupAsync(distributionId, recipients, edit.DataMessage.Timestamp, content, endorsements.ForGroup,
            endorsements.ForIndividual, options with { GroupId = options.GroupId ?? edit.DataMessage.GroupId },
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends online-only group typing through sender-key fan-out.</summary>
    public Task<IReadOnlyList<SendMessageResult>> SendGroupTypingAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        SignalServiceTypingMessage message, GroupSendEndorsements endorsements, CancellationToken cancellationToken = default) =>
        SendGroupAsync(distributionId, recipients, message.Timestamp, new Content { TypingMessage = message.ToProto() },
            endorsements.ForGroup, endorsements.ForIndividual, new(Hint: ContentHint.Implicit, GroupId: message.GroupId, Online: true, Urgent: false),
            cancellationToken: cancellationToken);

    /// <summary>Sends group call signaling through sender-key fan-out.</summary>
    public Task<IReadOnlyList<SendMessageResult>> SendGroupCallAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        SignalServiceCallMessage message, GroupSendEndorsements endorsements, CancellationToken cancellationToken = default) =>
        SendGroupAsync(distributionId, recipients, message.Timestamp ?? NowTimestamp(), new Content { CallMessage = message.ToProto() },
            endorsements.ForGroup, endorsements.ForIndividual, new(Hint: ContentHint.Implicit, GroupId: message.GroupId, Urgent: message.IsUrgent),
            cancellationToken: cancellationToken);

    /// <summary>Sends the same content using separate 1:1 sessions for every recipient.</summary>
    public Task<IReadOnlyList<SendMessageResult>> SendIndividualFanOutAsync(IReadOnlyCollection<ServiceId> recipients,
        ulong timestamp, Content content, Func<ServiceId, SealedSenderAccess?>? access = null,
        ServiceSendOptions? options = null, CancellationToken cancellationToken = default) =>
        SendIndividualFanOutCoreAsync(recipients, timestamp, content, access, options, sendTranscript: true, cancellationToken);

    internal async Task<IReadOnlyList<SendMessageResult>> SendIndividualFanOutCoreAsync(IReadOnlyCollection<ServiceId> recipients,
        ulong timestamp, Content content, Func<ServiceId, SealedSenderAccess?>? access, ServiceSendOptions? options,
        bool sendTranscript, CancellationToken cancellationToken)
    {
        options ??= new();
        var results = new List<SendMessageResult>(recipients.Count);
        var sends = recipients.Select(destination => (Recipient: destination,
            Access: access is null ? options.Access : access(destination))).ToArray();
        await PrefetchSessionsAsync(sends, options.Story, cancellationToken).ConfigureAwait(false);
        bool reportedEncryption = false;
        var progress = options.Progress;
        var recipientOptions = progress is null ? options : options with
        {
            Progress = stage =>
            {
                if (stage == ServiceSendStage.MessageEncrypted && !reportedEncryption)
                {
                    progress(stage);
                    reportedEncryption = true;
                }
            }
        };
        foreach (var (destination, authorization) in sends)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                results.Add(await SendContentAsync(destination, timestamp, content, recipientOptions with { Access = authorization },
                    cancellationToken).ConfigureAwait(false));
            }
            catch (ServiceStatusException error)
            {
                results.Add(new SendMessageResult.Failure(destination, SendMessageResult.FailureKind.ServiceRejected, error));
            }
        }
        if (results.OfType<SendMessageResult.Success>().Any(result => result.Devices.Count != 0))
            progress?.Invoke(ServiceSendStage.MessageSent);
        if (sendTranscript && (account.IsMultiDevice || results.OfType<SendMessageResult.Success>().Any(result => result.NeedsSync)) &&
            HasTranscriptContent(content))
        {
            ServiceId? destination = sends.Length == 1 && content.DataMessage?.GroupV2 is null &&
                content.EditMessage?.DataMessage?.GroupV2 is null && content.StoryMessage?.Group is null
                ? sends[0].Recipient : null;
            await SendTranscriptAsync(destination, timestamp, content, results, options with { Urgent = false }, cancellationToken)
                .ConfigureAwait(false);
        }
        return results;
    }

    /// <summary>Uses the story transport and sender keys for distribution-list or group stories.</summary>
    public async Task<IReadOnlyList<SendMessageResult>> SendGroupStoryAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        ulong timestamp, SignalServiceStoryMessage story, SenderCertificate certificate,
        IReadOnlyList<SignalServiceStoryMessageRecipient> manifest, bool recipientUpdate = false,
        Func<ServiceId, SealedSenderAccess?>? individualAccess = null, CancellationToken cancellationToken = default)
    {
        var content = new Content { StoryMessage = await BuildStoryAsync(story, cancellationToken).ConfigureAwait(false) };
        var options = new ServiceSendOptions(Hint: ContentHint.Implicit, GroupId: story.GroupContext?.GroupId, Urgent: false,
            Story: true, StoryRecipients: manifest, RecipientUpdate: recipientUpdate);
        var results = await SendGroupCoreAsync(distributionId, recipients, timestamp, content,
            _ => SealedSenderAccess.ForStory(certificate), individualAccess, options, excluded: null, sendTranscript: false,
            cancellationToken).ConfigureAwait(false);
        if (account.IsMultiDevice && (manifest.Count != 0 || story.GroupContext is not null))
        {
            var sent = SentTranscripts.ForStory(content.StoryMessage, timestamp, stores.Aci,
                manifest.Select(recipient => recipient.ToProto()), recipientUpdate);
            await SendAssociatedSyncAsync(new SyncMessage { Sent = sent }, timestamp, false, results, cancellationToken)
                .ConfigureAwait(false);
        }
        return results;
    }

    /// <summary>Syncs a story recipient manifest to linked devices, optionally without resending the story.</summary>
    public async Task<SendMessageResult> SendStorySyncAsync(ulong timestamp, SignalServiceStoryMessage? story,
        IReadOnlyList<SignalServiceStoryMessageRecipient> manifest, bool recipientUpdate = false,
        CancellationToken cancellationToken = default)
    {
        if (story is null && (!recipientUpdate || manifest.Count == 0) || manifest.Count == 0 && story?.GroupContext is null)
            throw new ArgumentException("Story sync requires a group context or a recipient manifest.", nameof(manifest));
        if (!account.IsMultiDevice)
            return await SendSyncAsync(new SyncMessage(), timestamp, false, cancellationToken).ConfigureAwait(false);

        var wireStory = story is null ? null : await BuildStoryAsync(story, cancellationToken).ConfigureAwait(false);
        var sent = SentTranscripts.ForStory(wireStory, timestamp, stores.Aci,
            manifest.Select(recipient => recipient.ToProto()), recipientUpdate);
        return await SendSyncAsync(new SyncMessage { Sent = sent }, timestamp, false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Uploads the stream and creates an attachment pointer bound to the transmitted ciphertext.</summary>
    public async Task<SignalServiceAttachmentPointer> UploadAttachmentAsync(SignalServiceAttachmentStream attachment,
        bool incremental = false, CancellationToken cancellationToken = default)
    {
        var service = uploader ?? throw new InvalidOperationException("An attachment uploader is required.");
        incremental |= attachment.IsFastStart;
        var resume = attachment.ResumableUpload;
        byte[] key = resume?.AttachmentKey.ToByteArray() ?? RandomNumberGenerator.GetBytes(AttachmentCipherOutputStream.KeySize);
        ChatUploadForm form;
        long plaintextSize;
        AttachmentDigest digest;
        if (resume is null)
            (form, plaintextSize, digest) = await service.UploadSinglePassAsync(attachment, key, incremental, attachment.Progress,
                cancellationToken).ConfigureAwait(false);
        else
        {
            (plaintextSize, digest) = await service.ResumeSinglePassAsync(resume, attachment, incremental, attachment.Progress,
                cancellationToken).ConfigureAwait(false);
            form = new ChatUploadForm(resume.CdnNumber, resume.CdnKey, resume.Headers, new Uri(resume.ResumeLocation));
        }

        return new()
        {
            CdnNumber = form.Cdn,
            RemoteId = new SignalServiceAttachmentRemoteId.V4(form.Key),
            Key = ByteString.CopyFrom(key),
            Size = checked((uint)plaintextSize),
            Digest = ByteString.CopyFrom(digest.Digest.Span),
            IncrementalDigest = digest.IncrementalDigest is { } mac ? ByteString.CopyFrom(mac.Span) : null,
            IncrementalMacChunkSize = digest.IncrementalMacChunkSize == 0 ? null : checked((uint)digest.IncrementalMacChunkSize),
            ContentType = attachment.ContentType,
            FileName = attachment.FileName,
            Caption = attachment.Caption,
            Preview = attachment.Preview,
            Width = attachment.Width,
            Height = attachment.Height,
            BlurHash = attachment.BlurHash,
            Flags = attachment.Flags,
            Uuid = attachment.Uuid,
            UploadTimestamp = attachment.UploadTimestamp ?? NowTimestamp()
        };
    }

    private async Task<SendMessageResult> SendEnvelopeAsync(ServiceId recipient, ulong timestamp, EnvelopeContent content,
        ServiceSendOptions options, CancellationToken token, Guid? sharedDistribution = null, bool sync = false)
    {
        CheckSize(content);
        var access = options.Access;
        var fallbackAccess = options.FallbackAccess;
        long start = clock.GetTimestamp();
        bool retriedSession = false;
        bool reportedEncryption = false;
        for (int attempt = 0; attempt < Attempts; attempt++)
        {
            try
            {
                var (messages, sessions, established) = await EncryptFanOutAsync(recipient, content, access, options.Story, token)
                    .ConfigureAwait(false);
                if (established)
                    SessionsEstablished?.Invoke(recipient);
                if (messages.Count == 0)
                    return new SendMessageResult.Success(recipient, [], false, false, clock.GetElapsedTime(start), content.GetContent());
                if (!reportedEncryption)
                {
                    options.Progress?.Invoke(sync ? ServiceSendStage.SyncMessageEncrypted : ServiceSendStage.MessageEncrypted);
                    reportedEncryption = true;
                }
                var response = await TransmitAsync(recipient, timestamp, messages, options, access, token).ConfigureAwait(false);
                options.Progress?.Invoke(sync ? ServiceSendStage.SyncMessageSent : ServiceSendStage.MessageSent);
                if (sharedDistribution is { } distribution)
                    await MarkSharedSessionsAsync(recipient, distribution, sessions, messages, token).ConfigureAwait(false);
                return new SendMessageResult.Success(recipient, messages.Select(message => message.DeviceId).ToArray(),
                    response.SentUnidentified, recipient != local && (response.NeedsSync || account.IsMultiDevice),
                    clock.GetElapsedTime(start), content.GetContent());
            }
            catch (MessageStatusException error) when (attempt + 1 < Attempts &&
                (error.MismatchedDevices is not null || error.StaleDevices is not null))
            {
                var mismatch = error.MismatchedDevices;
                try
                {
                    await RepairDevicesAsync(recipient, DeviceIds(mismatch?.ExtraDevices), DeviceIds(mismatch?.MissingDevices),
                        DeviceIds(error.StaleDevices?.StaleDevices), token).ConfigureAwait(false);
                }
                catch (Exception repairError) when (FailureFor(repairError) is { } reason)
                {
                    return new SendMessageResult.Failure(recipient, reason, repairError);
                }
            }
            catch (Exception error) when (access is not null && attempt + 1 < Attempts &&
                (error is MessageStatusException { Failure: MessageSendFailure.Unauthorized } ||
                 error is PreKeyStatusException { Failure: PreKeyFailure.Unauthorized }))
            {
                access = fallbackAccess;
                fallbackAccess = null;
            }
            catch (SignalProtocolException error) when (attempt + 1 < Attempts &&
                error.Error is SignalProtocolError.InvalidSessionStructure or SignalProtocolError.SessionNotFound)
            {
                if (retriedSession && error.Error == SignalProtocolError.SessionNotFound)
                    throw;
                if (retriedSession)
                    await ArchiveRecipientSessionsAsync(recipient, token).ConfigureAwait(false);
                retriedSession = true;
            }
            catch (Exception error) when (FailureFor(error) is { } reason)
            {
                return new SendMessageResult.Failure(recipient, reason, error);
            }
        }
        throw new IOException("Unable to reconcile recipient devices.");
    }

    private async Task ArchiveRecipientSessionsAsync(ServiceId recipient, CancellationToken token)
    {
        using var lease = await sessionLock.AcquireAsync(token).ConfigureAwait(false);
        var addresses = (await account.LoadActiveSessionsAsync([recipient], clock.GetUtcNow()).ConfigureAwait(false)).Keys
            .Append(recipient.ToProtocolAddress(Primary)).Distinct().ToArray();
        foreach (var address in addresses)
            await account.ArchiveSessionAsync(address).ConfigureAwait(false);
        await account.ClearSenderKeySharedWithAsync(addresses).ConfigureAwait(false);
    }

    private async Task<SendMessageResponse> TransmitAsync(ServiceId recipient, ulong timestamp,
        IReadOnlyList<ChatDeviceMessage> messages, ServiceSendOptions options, SealedSenderAccess? access, CancellationToken token)
    {
        try
        {
            return await transport.SendMessageAsync(recipient, timestamp, messages, options.Story, access?.Authorization,
                online: options.Online, urgent: options.Urgent, cancellationToken: token).ConfigureAwait(false);
        }
        catch (Exception error) when (restFallback is not null && (error is ChatDisconnectedException or HttpRequestException ||
            error is ChatResponseException { Kind: ChatFailureKind.Closed or ChatFailureKind.Transport or ChatFailureKind.Timeout }))
        {
            token.ThrowIfCancellationRequested();
            return await restFallback.SendMessageAsync(recipient, timestamp, messages, options.Story, access?.Authorization,
                options.Online, options.Urgent, token).ConfigureAwait(false);
        }
    }

    private async Task<(IReadOnlyList<ChatDeviceMessage> Messages, IReadOnlyDictionary<ProtocolAddress, SessionRecord> Sessions,
        bool Established)>
        EncryptFanOutAsync(ServiceId recipient, EnvelopeContent content,
        SealedSenderAccess? access, bool story, CancellationToken token)
    {
        using var lease = await sessionLock.AcquireAsync(token).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        var sessions = await account.LoadActiveSessionsAsync([recipient], now).ConfigureAwait(false);
        bool established = false;
        if (recipient != local && !sessions.ContainsKey(recipient.ToProtocolAddress(Primary)) ||
            recipient == local && sessions.Keys.All(address => address.DeviceId == device))
        {
            var bundles = await FetchRecipientKeysAsync(recipient, access, story, token).ConfigureAwait(false);
            foreach (var bundle in bundles)
            {
                var address = recipient.ToProtocolAddress(bundle.DeviceId);
                if (!sessions.ContainsKey(address) && (recipient != local || bundle.DeviceId != device))
                {
                    await InstallBundleAsync(address, bundle, now).ConfigureAwait(false);
                    established = true;
                }
            }
            sessions = await account.LoadActiveSessionsAsync([recipient], now).ConfigureAwait(false);
            if (recipient == local && bundles.All(bundle => bundle.DeviceId == device))
                account.IsMultiDevice = false;
        }
        if (recipient != local && !sessions.ContainsKey(recipient.ToProtocolAddress(Primary)))
            throw new SignalProtocolException(SignalProtocolError.InvalidPreKeyId, "No usable prekey bundle for the recipient.");

        var encrypted = new List<ChatDeviceMessage>(sessions.Count);
        foreach (var address in sessions.Keys.Order())
        {
            token.ThrowIfCancellationRequested();
            if (recipient != local || address.DeviceId != device)
                encrypted.Add(await cipher.EncryptLockedAsync(address, content, now, access?.SenderCertificate).ConfigureAwait(false));
        }
        return (encrypted, sessions, established);
    }

    private async Task<IReadOnlyList<PreKeyBundle>> FetchRecipientKeysAsync(ServiceId recipient, SealedSenderAccess? access,
        bool story, CancellationToken token)
    {
        var authorization = story && ReferenceEquals(access?.Authorization, SealedSendAuthorization.Story) ? null : access?.Authorization;
        try
        {
            return await keys.GetPreKeysAsync(recipient, Primary, authorization, token).ConfigureAwait(false);
        }
        catch (PreKeyStatusException error) when (story && authorization is not null && error.Failure == PreKeyFailure.Unauthorized)
        {
            return await keys.GetPreKeysAsync(recipient, Primary, null, token).ConfigureAwait(false);
        }
    }

    private async Task PrefetchSessionsAsync(IReadOnlyCollection<(ServiceId Recipient, SealedSenderAccess? Access)> sends,
        bool story, CancellationToken token)
    {
        var targets = sends.Where(send => send.Recipient != local).DistinctBy(send => send.Recipient).ToArray();
        if (targets.Length == 0)
            return;

        IReadOnlyDictionary<ProtocolAddress, SessionRecord> active;
        using (await sessionLock.AcquireAsync(token).ConfigureAwait(false))
            active = await account.LoadActiveSessionsAsync(targets.Select(send => send.Recipient).ToArray(), clock.GetUtcNow())
                .ConfigureAwait(false);
        var pending = targets.Where(send => !active.ContainsKey(send.Recipient.ToProtocolAddress(Primary))).ToArray();
        if (pending.Length == 0)
            return;
        var fetched = new IReadOnlyList<PreKeyBundle>?[pending.Length];
        await Parallel.ForEachAsync(Enumerable.Range(0, pending.Length),
            new ParallelOptions { CancellationToken = token, MaxDegreeOfParallelism = MaximumParallelPreKeyFetches },
            async (index, cancellation) =>
            {
                var (recipient, authorization) = pending[index];
                try
                {
                    fetched[index] = await FetchRecipientKeysAsync(recipient, authorization, story, cancellation).ConfigureAwait(false);
                }
                catch (Exception error) when (error is IOException or HttpRequestException)
                {
                    // The individual send will handle the failure, including any authorization fallback.
                }
            }).ConfigureAwait(false);

        var established = new List<ServiceId>();
        using (await sessionLock.AcquireAsync(token).ConfigureAwait(false))
        {
            for (int i = 0; i < pending.Length; i++)
            {
                token.ThrowIfCancellationRequested();
                if (fetched[i] is not { Count: > 0 } bundles)
                    continue;
                var recipient = pending[i].Recipient;
                bool installed = false;
                try
                {
                    var now = clock.GetUtcNow();
                    foreach (var bundle in bundles)
                    {
                        var address = recipient.ToProtocolAddress(bundle.DeviceId);
                        var current = await account.LoadSessionAsync(address).ConfigureAwait(false);
                        if (current?.HasUsableSenderChain(now, SessionUsabilityRequirements.NotStale) == true)
                            continue;
                        await InstallBundleAsync(address, bundle, now).ConfigureAwait(false);
                        installed = true;
                    }
                }
                catch (SignalProtocolException error) when (error.Error is SignalProtocolError.UntrustedIdentity or
                    SignalProtocolError.SignatureValidationFailed or SignalProtocolError.InvalidKeyAgreement or
                    SignalProtocolError.BadKemPublicKey or SignalProtocolError.InvalidRegistrationId)
                {
                    continue;
                }
                if (installed)
                    established.Add(recipient);
            }
        }
        foreach (var recipient in established)
            SessionsEstablished?.Invoke(recipient);
    }

    private async Task MarkSharedSessionsAsync(ServiceId recipient, Guid distributionId,
        IReadOnlyDictionary<ProtocolAddress, SessionRecord> sent, IReadOnlyList<ChatDeviceMessage> messages, CancellationToken token)
    {
        using var lease = await sessionLock.AcquireAsync(token).ConfigureAwait(false);
        var current = await account.LoadActiveSessionsAsync([recipient], clock.GetUtcNow()).ConfigureAwait(false);
        var confirmed = messages.Select(message => recipient.ToProtocolAddress(message.DeviceId))
            .Where(address => current.TryGetValue(address, out var session) &&
                session.AliceBaseKey.Span.SequenceEqual(sent[address].AliceBaseKey.Span) &&
                session.RemoteRegistrationId == sent[address].RemoteRegistrationId).ToArray();
        await account.MarkSenderKeySharedWithAsync(distributionId, confirmed).ConfigureAwait(false);
    }

    private async Task RepairDevicesAsync(ServiceId recipient, IReadOnlyCollection<DeviceId> extra, IReadOnlyCollection<DeviceId> missing,
        IReadOnlyCollection<DeviceId> stale, CancellationToken token)
    {
        var invalidated = extra.Concat(stale).Distinct().Select(recipient.ToProtocolAddress).ToArray();
        var refresh = missing.Concat(stale).Except(extra).Where(target => recipient != local || target != device).Distinct().ToArray();
        using (await sessionLock.AcquireAsync(token).ConfigureAwait(false))
        {
            foreach (var address in invalidated)
                await account.ArchiveSessionAsync(address).ConfigureAwait(false);
            await account.ClearSenderKeySharedWithAsync(invalidated.Concat(refresh.Select(recipient.ToProtocolAddress)).Distinct().ToArray())
                .ConfigureAwait(false);
            foreach (var target in refresh)
            {
                var bundle = await keys.GetPreKeyAsync(recipient, target, token).ConfigureAwait(false);
                await InstallBundleAsync(recipient.ToProtocolAddress(target), bundle, clock.GetUtcNow()).ConfigureAwait(false);
            }
        }
        if (refresh.Length > 0)
            SessionsEstablished?.Invoke(recipient);
    }

    private Task InstallBundleAsync(ProtocolAddress address, PreKeyBundle bundle, DateTimeOffset now)
    {
        if (address.DeviceId != bundle.DeviceId)
            throw new InvalidDataException("The prekey bundle belongs to a different device.");
        return new SignalSessionBuilder(local.ToProtocolAddress(device), address, account).ProcessAsync(bundle, now);
    }

    private async Task<IReadOnlyList<SendMessageResult>> ShareSenderKeyAsync(Guid distributionId, IReadOnlyCollection<ServiceId> recipients,
        ServiceSendOptions options, Func<ServiceId, SealedSenderAccess?>? authorize, CancellationToken token)
    {
        ServiceId[] needingKey;
        SenderKeyDistributionMessage distribution;
        using (await sessionLock.AcquireAsync(token).ConfigureAwait(false))
        {
            var sessions = await account.LoadActiveSessionsAsync(recipients, clock.GetUtcNow()).ConfigureAwait(false);
            var shared = await account.GetSenderKeySharedWithAsync(distributionId).ConfigureAwait(false);
            needingKey = recipients.Where(recipient => !sessions.ContainsKey(recipient.ToProtocolAddress(Primary)) ||
                sessions.Keys.Any(address => address.Name == recipient.ToString() && !shared.Contains(address))).ToArray();
            if (needingKey.Length == 0)
                return [];
            distribution = await new SignalGroupSessionBuilder(account).CreateAsync(local.ToProtocolAddress(device), distributionId)
                .ConfigureAwait(false);
        }

        var body = new Content { SenderKeyDistributionMessage = ByteString.CopyFrom(distribution.Serialize()) };
        ulong timestamp = NowTimestamp();
        var results = new List<SendMessageResult>(needingKey.Length);
        bool story = options.Story && options.GroupId is null;
        var sends = needingKey.Select(recipient => (Recipient: recipient, Access: authorize?.Invoke(recipient))).ToArray();
        await PrefetchSessionsAsync(sends, story, token).ConfigureAwait(false);
        foreach (var (recipient, access) in sends)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                results.Add(await SendEnvelopeAsync(recipient, timestamp, EnvelopeContent.Encrypted(body, ContentHint.Implicit, options.GroupId),
                    options with { Access = access, Story = story, Online = false, Progress = null },
                    token, distributionId).ConfigureAwait(false));
            }
            catch (ServiceStatusException error)
            {
                results.Add(new SendMessageResult.Failure(recipient, SendMessageResult.FailureKind.ServiceRejected, error));
            }
        }
        return results;
    }

    private async Task<SendMessageResult> SendWithTranscriptAsync(ServiceId recipient, ulong timestamp, Content content,
        ServiceSendOptions options, CancellationToken token)
    {
        if (recipient == local)
            return await SendTranscriptAsync(recipient, timestamp, content, null, options with { Urgent = false }, token).ConfigureAwait(false);
        var result = await SendContentAsync(recipient, timestamp, content, options, token).ConfigureAwait(false);
        if (result is SendMessageResult.Success { NeedsSync: true } success)
            await SendTranscriptAsync(recipient, timestamp, content, [success], options with { Urgent = false }, token).ConfigureAwait(false);
        return result;
    }

    private async Task<SendMessageResult> SendTranscriptAsync(ServiceId? recipient, ulong timestamp,
        Content content, IReadOnlyList<SendMessageResult>? recipientResults, ServiceSendOptions options, CancellationToken token)
    {
        var sent = SentTranscripts.Build(content, timestamp, recipient, options.RecipientUpdate, NowTimestamp);
        if (recipientResults is null && recipient == local)
            sent.UnidentifiedStatus.Add(new TranscriptDeliveryStatus(local, false, null).ToProto());
        foreach (var delivery in (recipientResults ?? []).OfType<SendMessageResult.Success>())
        {
            var status = new TranscriptDeliveryStatus(delivery.Destination, false,
                delivery.Destination.Kind == ServiceIdKind.Pni &&
                await account.GetIdentityAsync(delivery.Destination.ToProtocolAddress(Primary)).ConfigureAwait(false) is { } identity
                    ? ByteString.CopyFrom(identity.Serialize()) : null);
            sent.UnidentifiedStatus.Add(status.ToProto());
        }
        SentTranscripts.AddStoryRecipients(sent, options.StoryRecipients?.Select(recipient => recipient.ToProto()));
        var sync = new SyncMessage { Sent = sent };
        return recipientResults is null
            ? await SendSyncAsync(sync, timestamp, options.Urgent, token, options.Progress).ConfigureAwait(false)
            : await SendAssociatedSyncAsync(sync, timestamp, options.Urgent, recipientResults, token, options.Progress)
                .ConfigureAwait(false);
    }

    private static bool HasTranscriptContent(Content content) =>
        content.DataMessage is not null || content.EditMessage is not null || content.StoryMessage is not null;

    private async Task<SendMessageResult> SendAssociatedSyncAsync(SyncMessage sync, ulong timestamp, bool urgent,
        IReadOnlyList<SendMessageResult> recipientResults, CancellationToken token, Action<ServiceSendStage>? progress = null)
    {
        SendMessageResult result;
        try
        {
            result = await SendSyncAsync(sync, timestamp, urgent, token, progress).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or HttpRequestException or TimeoutException or SignalProtocolException)
        {
            var reason = FailureFor(error) ?? (error is IOException and not (ServiceStatusException or MalformedServiceResponseException)
                ? SendMessageResult.FailureKind.Network
                : SendMessageResult.FailureKind.ServiceRejected);
            result = new SendMessageResult.Failure(local, reason, error);
        }

        if (result is SendMessageResult.Failure failure)
            throw new LinkedDeviceSyncException(recipientResults, failure,
                cancellation => SendAssociatedSyncAsync(sync, timestamp, urgent, recipientResults, cancellation));
        return result;
    }

    private Task<SendMessageResult> SendSyncAsync(SyncMessage sync, ulong timestamp, bool urgent, CancellationToken token,
        Action<ServiceSendStage>? progress = null)
    {
        token.ThrowIfCancellationRequested();
        if (!account.IsMultiDevice)
            return Task.FromResult<SendMessageResult>(new SendMessageResult.Success(local, [], false, false, TimeSpan.Zero, null));

        sync = sync.Clone();
        sync.Padding = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(1, 513)));
        return SendContentAsync(local, timestamp, new Content { SyncMessage = sync },
            new(Hint: ContentHint.Implicit, Urgent: urgent) { Progress = progress }, token);
    }

    private async Task<DataMessage> BuildDataAsync(SignalServiceDataMessage message, CancellationToken token)
    {
        if (message.Body is { } body && Encoding.UTF8.GetByteCount(body) > SignalServiceMessageLimits.MaxInlineBodySizeBytes)
            throw new InvalidDataException("The inline body exceeds the allowed UTF-8 length.");
        var attachments = message.Attachments.Cast<SignalServiceAttachment?>()
            .Concat(message.Previews.Select(preview => preview.Image))
            .Concat(message.Quote?.Attachments.Select(attachment => attachment.Thumbnail) ?? [])
            .Concat(message.SharedContacts.Select(contact => contact.Avatar?.Attachment))
            .Append(message.Sticker?.Attachment);
        var uploads = await UploadAttachmentsAsync(attachments, token).ConfigureAwait(false);
        var wire = message.ToProto(attachment => uploads[attachment]);
        if (maxIncrementalMacs > 0)
        {
            foreach (var pointer in wire.Attachments.Where(pointer => pointer.HasIncrementalMac).Skip(maxIncrementalMacs))
            {
                pointer.ClearIncrementalMac();
                pointer.ClearChunkSize();
            }
        }
        return wire;
    }

    private async Task<StoryMessage> BuildStoryAsync(SignalServiceStoryMessage story, CancellationToken token)
    {
        var uploads = await UploadAttachmentsAsync([story.FileAttachment, story.TextAttachment?.Preview?.Image], token)
            .ConfigureAwait(false);
        return story.ToProto(attachment => uploads[attachment]);
    }

    private async Task<Dictionary<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>> UploadAttachmentsAsync(
        IEnumerable<SignalServiceAttachment?> attachments, CancellationToken token)
    {
        var result = new Dictionary<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>();
        foreach (var attachment in attachments.OfType<SignalServiceAttachmentStream>().Distinct())
            result.Add(attachment, await UploadAttachmentAsync(attachment, cancellationToken: token).ConfigureAwait(false));
        return result;
    }

    private void CheckSize(EnvelopeContent content)
    {
        if (maxEnvelopeSize > 0 && content.Size > maxEnvelopeSize)
            CheckSize(content.Size, content.GetContent());
    }

    private void CheckSize(int size, Content? content)
    {
        if (maxEnvelopeSize > 0 && size > maxEnvelopeSize)
        {
            string details = content is null ? "" : "\n" + ProtobufSizeTree.Describe(content, nameof(Content));
            throw new InvalidDataException($"The message exceeds the configured envelope size limit ({size} bytes).{details}");
        }
    }

    private ulong NowTimestamp() => checked((ulong)clock.GetUtcNow().ToUnixTimeMilliseconds());

    private static NullMessage CreateNullMessage()
    {
        byte[] random = RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(1, 141));
        return new NullMessage { Padding = new DataMessage { Body = Convert.ToBase64String(random) }.ToByteString() };
    }

    private static DeviceId[] DeviceIds(IReadOnlyCollection<int>? devices) =>
        devices is null ? [] : devices.Select(id => new DeviceId(id)).ToArray();

    private static SendMessageResult.FailureKind? FailureFor(Exception error) => error switch
    {
        MessageStatusException { Failure: MessageSendFailure.UnregisteredRecipient } or
            PreKeyStatusException { Failure: PreKeyFailure.NotFound } => SendMessageResult.FailureKind.Unregistered,
        MessageStatusException { Failure: MessageSendFailure.ProofRequired } or ChatChallengeException =>
            SendMessageResult.FailureKind.ProofRequired,
        MessageStatusException { Failure: MessageSendFailure.RateLimited } or
            PreKeyStatusException { Failure: PreKeyFailure.RateLimited } or ChatResponseException { Kind: ChatFailureKind.RetryLater } =>
            SendMessageResult.FailureKind.RateLimited,
        SignalProtocolException { Error: SignalProtocolError.UntrustedIdentity } => SendMessageResult.FailureKind.Identity,
        SignalProtocolException { Error: SignalProtocolError.InvalidPreKeyId or SignalProtocolError.SignatureValidationFailed } =>
            SendMessageResult.FailureKind.InvalidPreKey,
        ChatDisconnectedException or HttpRequestException or TimeoutException or System.Net.WebSockets.WebSocketException =>
            SendMessageResult.FailureKind.Network,
        ChatResponseException { Kind: ChatFailureKind.Closed or ChatFailureKind.Transport or ChatFailureKind.Timeout or ChatFailureKind.ServerSideError } =>
            SendMessageResult.FailureKind.Network,
        _ => null
    };
}
