// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/json/exporter.rs (libsignal v0.110.0).

#nullable enable

using System.IO;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Json;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Checks sanitized frame output and per-frame export error handling.</summary>
[TestClass]
public sealed class BackupExporterTests
{
    /// <summary>Exports zero or one line for the supplied delimited frames.</summary>
    [TestMethod]
    public void EmptyAndSingleFrameBatches()
    {
        var exporter = Exporter(validate: false);
        Assert.HasCount(0, exporter.ExportFrames([]));
        var result = exporter.ExportFrames(Encode(SelfFrame()));
        Assert.HasCount(1, result);
        Assert.IsNull(result[0].Error);
        using var json = JsonDocument.Parse(result[0].Line!);
        Assert.AreEqual(JsonValueKind.Object, json.RootElement.GetProperty("recipient").ValueKind);
    }

    /// <summary>Filters disappearing messages and retains the validation result when requested.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void DisappearingFrameIsFiltered(bool validate)
    {
        var exporter = Exporter(validate);
        var item = validate
            ? new ChatItem { ChatId = 42, AuthorId = 1, DateSent = 2, ExpiresInMs = 3 }
            : new ChatItem { ChatId = 1, AuthorId = 2, DateSent = 3, ExpiresInMs = 1 };
        var result = exporter.ExportFrames(Encode(new Frame { ChatItem = item }));
        Assert.HasCount(1, result);
        Assert.IsNull(result[0].Line);
        Assert.AreEqual(validate, result[0].Error is not null);
    }

    /// <summary>Strips attachments from view-once messages and drops disappearing revisions.</summary>
    [TestMethod]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public void RemovesAttachmentsAndDisappearingRevisions(bool viewOnce, bool hasRevision)
    {
        var exporter = Exporter(validate: false);
        var original = new ChatItem { ChatId = 1, AuthorId = 2, DateSent = 3 };
        if (viewOnce)
            original.ViewOnceMessage = new() { Attachment = new() { WasDownloaded = true } };
        if (hasRevision)
            original.Revisions.Add(new ChatItem { ChatId = 1, AuthorId = 2, DateSent = 4, ExpiresInMs = 5 });
        var result = exporter.ExportFrames(Encode(new Frame { ChatItem = original }));
        Assert.HasCount(1, result);
        Assert.IsNull(result[0].Error);
        using var json = JsonDocument.Parse(result[0].Line!);
        var item = json.RootElement.GetProperty("chatItem");
        if (viewOnce)
            Assert.IsFalse(item.GetProperty("viewOnceMessage").TryGetProperty("attachment", out _));
        if (hasRevision)
            Assert.IsFalse(item.TryGetProperty("revisions", out var revisions) && revisions.GetArrayLength() > 0);
    }

    /// <summary>Reports unknown tags while rendering known fields and continues after an invalid enum.</summary>
    [TestMethod]
    public void UnknownFieldsAndIndependentRenderingFailures()
    {
        var recipient = new Recipient { Id = 10, CallLink = new CallLink { RootKey = ByteString.CopyFrom(new byte[16]),
            ExpirationMs = 1702944000000, Restrictions = CallLink.Types.Restrictions.None } };
        using var withUnknown = new MemoryStream();
        using (var proto = new CodedOutputStream(withUnknown, leaveOpen: true))
        {
            recipient.WriteTo(proto);
            proto.WriteTag(60, WireFormat.WireType.LengthDelimited);
            proto.WriteBytes(ByteString.CopyFromUtf8("unknown"));
        }
        var first = Exporter(validate: true).ExportFrames(Encode(new Frame { Recipient = Recipient.Parser.ParseFrom(withUnknown.ToArray()) }))[0];
        Assert.IsNotNull(first.Error);
        Assert.AreEqual("in frame 0, item.recipient has unknown field with tag 60", first.Error.Message);
        Assert.AreEqual("{\"recipient\":{\"id\":\"10\",\"callLink\":{\"restrictions\":\"NONE\",\"expirationMs\":\"1702944000000\"}}}", first.Line);

        recipient.CallLink.Restrictions = (CallLink.Types.Restrictions)50;
        var batch = Exporter(validate: false).ExportFrames(Encode(new Frame { Recipient = recipient }, SelfFrame()));
        Assert.HasCount(2, batch);
        Assert.IsNull(batch[0].Line);
        Assert.AreEqual("in frame 0, failed to render JSON: Invalid variant 50", batch[0].Error?.Message);
        Assert.AreEqual("{\"recipient\":{\"id\":\"1111111111\",\"self\":{}}}", batch[1].Line);
        Assert.IsNull(batch[1].Error);
    }

    /// <summary>Reports whole-backup completion errors only when export validation is enabled.</summary>
    [TestMethod]
    public void FinishWithoutFrames()
    {
        Assert.IsNull(Exporter(validate: false).Finish());
        Assert.AreEqual(BackupError.BackupCompletion, Exporter(validate: true).Finish()?.Error);
    }

    private static BackupJsonExporter Exporter(bool validate) => new(new BackupInfo
    {
        Version = 1, BackupTimeMs = 1702944000000, MediaRootBackupKey = ByteString.CopyFrom(new byte[32]),
        FirstAppVersion = "1.0.0", CurrentAppVersion = "1.0.0",
    }.ToByteArray(), validate);

    private static Frame SelfFrame() => new() { Recipient = new Recipient { Id = 1111111111, Self = new Self() } };

    private static byte[] Encode(params Frame[] frames)
    {
        using var output = new MemoryStream();
        foreach (var frame in frames)
            frame.WriteDelimitedTo(output);
        return output.ToArray();
    }
}
