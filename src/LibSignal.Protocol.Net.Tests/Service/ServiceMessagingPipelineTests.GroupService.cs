// SPDX-License-Identifier: AGPL-3.0-only
// Exercises lib/network/src/main/java/org/signal/network/service/GroupMessageService.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class ServiceMessagingPipelineTests
{
    /// <summary>Routes endorsed members through sender keys and sends individually to the remaining member.</summary>
    [TestMethod]
    public async Task SplitsGroupSenderKeyAndIndividualDelivery()
    {
        var network = new Network();
        var primary = network.Add();
        var bob = network.Add();
        var carol = network.Add();
        var david = network.Add();
        var linked = network.Add(primary.Identity, device: 2);
        primary.Store.IsMultiDevice = true;
        var state = new GroupSendState(network.Endorse(primary, bob, carol));
        var api = new GroupMessageService(primary.Sender, primary.Identity.Aci, state, TimeSpan.FromDays(7), new FixedClock());
        var observed = new List<SendMessageResult>();
        GroupMessageTarget[] audience = [new(primary.Id), new(bob.Id), new(carol.Id), new(david.Id)];
        var content = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "group payload" } };
        var results = await api.SendAsync(Guid.NewGuid(), audience, content, Timestamp, primary.Certificate,
            onResult: observed.Add);
        CollectionAssert.AreEquivalent(new[] { bob.Id, carol.Id, david.Id }, results.Select(result => result.Destination).ToArray());
        CollectionAssert.AreEquivalent(results.ToArray(), observed);
        Assert.AreEqual(1, state.Refreshes);
        Assert.AreEqual(1, state.Rotations);
        Assert.HasCount(1, network.GroupSends);
        Assert.IsEmpty(linked.Inbox);
        foreach (var target in new[] { bob, carol, david })
        {
            var received = Assert.IsInstanceOfType<LibSignal.Service.ReceivedServiceMessage.Success>(target.Inbox.Last());
            Assert.AreEqual("group payload", received.Content.DataMessage.Body);
            Assert.AreEqual(target == david ? CiphertextMessageType.PreKey : CiphertextMessageType.SenderKey,
                received.Metadata.EnvelopeMetadata.CiphertextMessageType);
        }
    }

    private sealed class GroupSendState(GroupSendEndorsements endorsements) : IGroupMessageSendState
    {
        internal int Rotations { get; private set; }
        internal int Refreshes { get; private set; }

        public GroupSendEndorsements GetEndorsements(Guid distributionId) => endorsements;

        public Task<GroupSendEndorsements?> RefreshEndorsementsAsync(Guid distributionId, CancellationToken cancellationToken)
        {
            Refreshes++;
            return Task.FromResult<GroupSendEndorsements?>(endorsements);
        }

        public DateTimeOffset? GetSenderKeyCreationTime(Guid distributionId) => Now.AddDays(-8);

        public Task RotateSenderKeyAsync(Guid distributionId, CancellationToken cancellationToken)
        {
            Rotations++;
            return Task.CompletedTask;
        }
    }
}
