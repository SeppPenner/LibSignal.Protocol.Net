// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/signal/core/util/BuildSizeTreeTest.kt (Signal-Android v8.40.2).

#nullable enable

using Google.Protobuf;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the size-only diagnostics for oversized service content.</summary>
[TestClass]
public sealed class ProtobufSizeTreeTests
{
    /// <summary>Includes the root size and omits absent fields.</summary>
    [TestMethod]
    public void EmptyAndAbsentFields()
    {
        Assert.AreEqual("DataMessage(0)", ProtobufSizeTree.Describe(new DataMessage(), "DataMessage"));
        string tree = ProtobufSizeTree.Describe(new DataMessage { Body = "hi" }, "DataMessage");
        Assert.AreEqual("DataMessage(4)\n  body(2)", tree);
    }

    /// <summary>Counts UTF-8 bytes and supports a caller-supplied root name.</summary>
    [TestMethod]
    [DataRow("hello", 5, "DataMessage")]
    [DataRow("\U0001F600", 4, "DataMessage")]
    [DataRow("x", 1, "MyCustomName")]
    public void Utf8Bytes(string body, int size, string root)
    {
        string tree = ProtobufSizeTree.Describe(new DataMessage { Body = body }, root);
        StringAssert.StartsWith(tree, $"{root}(");
        StringAssert.Contains(tree, $"\n  body({size})");
        Assert.DoesNotContain(body, tree);
    }

    /// <summary>Counts a byte string by its raw input length.</summary>
    [TestMethod]
    public void BytesField()
    {
        var message = new DataMessage { ProfileKey = ByteString.CopyFrom(new byte[100]) };
        StringAssert.Contains(ProtobufSizeTree.Describe(message, "DataMessage"), "\n  profileKey(100)");
    }

    /// <summary>Includes repeated message count, total payload size and indexed elements.</summary>
    [TestMethod]
    public void RepeatedMessageFields()
    {
        var first = new BodyRange { Start = 0, Length = 5 };
        var second = new BodyRange { Start = 10, Length = 3 };
        var message = new DataMessage { BodyRanges = { first, second } };
        string tree = ProtobufSizeTree.Describe(message, "DataMessage");
        StringAssert.Contains(tree, $"\n  bodyRanges[2]({first.CalculateSize() + second.CalculateSize()})");
        StringAssert.Contains(tree, $"\n    bodyRanges[0]({first.CalculateSize()})");
        StringAssert.Contains(tree, $"\n    bodyRanges[1]({second.CalculateSize()})");
    }

    /// <summary>Reports nested protobuf size, multiple top-level fields and each depth.</summary>
    [TestMethod]
    [DataRow("test", 4)]
    [DataRow("hi", 2)]
    [DataRow("hello world", 11)]
    public void NestedContentFields(string body, int size)
    {
        var message = new Content
        {
            DataMessage = new DataMessage
            {
                Body = body,
                GroupV2 = new GroupContextV2
                {
                    MasterKey = ByteString.CopyFrom(new byte[32]),
                    GroupChange = ByteString.CopyFrom(new byte[50]),
                    Revision = 5,
                },
            },
            PniSignatureMessage = new PniSignatureMessage(),
        };
        string tree = ProtobufSizeTree.Describe(message, "Content");
        StringAssert.StartsWith(tree, $"Content({message.CalculateSize()})");
        StringAssert.Contains(tree, $"\n  dataMessage({message.DataMessage.CalculateSize()})");
        StringAssert.Contains(tree, $"\n    body({size})");
        StringAssert.Contains(tree, "\n    groupV2(");
        StringAssert.Contains(tree, "\n      masterKey(32)");
        StringAssert.Contains(tree, "\n      groupChange(50)");
        StringAssert.Contains(tree, "\n  pniSignatureMessage(0)");
    }
}
