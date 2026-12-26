// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/service/GroupMessageService.kt,
// MessageService.kt and MessageSendDependencies.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto;

namespace LibSignal.Service.Message;

/// <summary>A group or story recipient and the preferred access for individual fan-out.</summary>
/// <param name="Account">The destination account or phone identity.</param>
/// <param name="Access">The individual sealed sender access, if available.</param>
public sealed record GroupMessageTarget(ServiceId Account, SealedSenderAccess? Access = null);

/// <summary>Provides the application-owned group send state and renewal callbacks.</summary>
public interface IGroupMessageSendState
{
    /// <summary>Loads the last verified endorsements for this distribution.</summary>
    GroupSendEndorsements? GetEndorsements(Guid distributionId);

    /// <summary>Refreshes the verified endorsements, returning null if unavailable.</summary>
    Task<GroupSendEndorsements?> RefreshEndorsementsAsync(Guid distributionId, CancellationToken cancellationToken);

    /// <summary>Gets the time when the active sender key was created.</summary>
    DateTimeOffset? GetSenderKeyCreationTime(Guid distributionId);

    /// <summary>Clears the current sender key and recorded sharing for this distribution.</summary>
    Task RotateSenderKeyAsync(Guid distributionId, CancellationToken cancellationToken);
}

/// <summary>Chooses sender-key or individual delivery for a group or story message.</summary>
public sealed class GroupMessageService(SignalServiceMessageSender sender, Aci localAccount,
    IGroupMessageSendState state, TimeSpan senderKeyMaxAge, TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Sends a group or story payload and returns the recipient outcomes for constructing the caller's transcript.</summary>
    public async Task<IReadOnlyList<SendMessageResult>> SendAsync(Guid distributionId, IReadOnlyCollection<GroupMessageTarget> audience,
        Content content, ulong timestamp, SenderCertificate certificate, ServiceSendOptions? options = null,
        bool removeSenderKeyMinimum = false, Action<SendMessageResult>? onResult = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new();
        var targets = audience.Where(target => target.Account != localAccount.ToServiceId())
            .DistinctBy(target => target.Account).ToArray();
        if (targets.Length == 0)
            return [];

        var now = clock.GetUtcNow();
        var endorsements = options.Story ? null : state.GetEndorsements(distributionId);
        if (!options.Story && (endorsements is null ||
            endorsements.Received.Expiration <= (ulong)now.AddHours(2).ToUnixTimeSeconds() ||
            targets.Any(target => target.Account.AsAci() is { } aci && !endorsements.Received.Members.ContainsKey(aci))))
        {
            var refreshed = await state.RefreshEndorsementsAsync(distributionId, cancellationToken).ConfigureAwait(false);
            endorsements = refreshed ?? endorsements;
        }
        if (endorsements is not null && endorsements.Received.Expiration <= (ulong)now.ToUnixTimeSeconds())
            endorsements = null;

        var access = targets.ToDictionary(target => target.Account, target => target.Access);
        ServiceId[] senderKeyTargets = targets.Select(target => target.Account).Where(account =>
            account.AsAci() is { } aci && (options.Story || endorsements?.Received.Members.ContainsKey(aci) == true)).ToArray();
        if (!options.Story && senderKeyTargets.Length < 2 && !removeSenderKeyMinimum)
            senderKeyTargets = [];

        var results = new List<SendMessageResult>(targets.Length);
        if (senderKeyTargets.Length != 0)
        {
            if (state.GetSenderKeyCreationTime(distributionId) is { } created && now - created > senderKeyMaxAge)
                await state.RotateSenderKeyAsync(distributionId, cancellationToken).ConfigureAwait(false);

            var authorization = endorsements is null ? null : endorsements with { Certificate = certificate };
            IReadOnlyList<SendMessageResult> sent;
            try
            {
                sent = await sender.SendGroupCoreAsync(distributionId, senderKeyTargets, timestamp, content,
                    options.Story ? _ => SealedSenderAccess.ForStory(certificate) : authorization!.ForGroup,
                    id => authorization?.ForIndividual(id) ?? access[id], options, excluded: null, sendTranscript: false,
                    cancellationToken, allowEncryptionFallback: !options.Story).ConfigureAwait(false);
            }
            catch (GroupEncryptionFallbackException)
            {
                senderKeyTargets = [];
                sent = [];
            }
            results.AddRange(sent);
            foreach (var result in sent)
                onResult?.Invoke(result);
        }

        if (!options.Story)
        {
            var remaining = targets.Select(target => target.Account).Except(senderKeyTargets).ToArray();
            if (remaining.Length > 0)
            {
                var sent = await sender.SendIndividualFanOutCoreAsync(remaining, timestamp, content,
                    id => endorsements?.ForIndividual(id) ?? access[id], options, sendTranscript: false,
                    cancellationToken).ConfigureAwait(false);
                results.AddRange(sent);
                foreach (var result in sent)
                    onResult?.Invoke(result);
            }
        }
        return results;
    }
}

internal sealed class GroupEncryptionFallbackException(SignalProtocolException cause)
    : IOException("Unable to encrypt the group envelope for the selected sessions.", cause);
