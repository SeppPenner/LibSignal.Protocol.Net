// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/v1/chunked/states/serialize.rs, src/v1/chunked/send_ek/serialize.rs and src/v1/chunked/send_ct/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using LibSignal.Spqr.Encoding;
using LibSignal.Spqr.Proto;
using LibSignal.Spqr.V1.Unchunked;
using Kem = LibSignal.Crypto.MlKem.MlKem768Incremental;
using C = LibSignal.Spqr.Proto.V1State.Types.Chunked.Types;

namespace LibSignal.Spqr.V1.Chunked;

internal abstract partial record ChunkedState
{
    internal V1State ToProto() => this switch
    {
        KeysUnsampled state => new V1State
        {
            KeysUnsampled = new C.KeysUnsampled
            {
                Uc = state.Uc,
            }
        },
        KeysSampled state => new V1State
        {
            KeysSampled = new C.KeysSampled
            {
                Uc = state.Uc,
                SendingHdr = state.SendingHdr.ToProto(),
            }
        },
        HeaderSent state => new V1State
        {
            HeaderSent = new C.HeaderSent
            {
                Uc = state.Uc,
                SendingEk = state.SendingEk.ToProto(),
                ReceivingCt1 = state.ReceivingCt1.ToProto(),
            }
        },
        Ct1Received state => new V1State
        {
            Ct1Received = new C.Ct1Received
            {
                Uc = state.Uc,
                SendingEk = state.SendingEk.ToProto(),
            }
        },
        EkSentCt1Received state => new V1State
        {
            EkSentCt1Received = new C.EkSentCt1Received
            {
                Uc = state.Uc,
                ReceivingCt2 = state.ReceivingCt2.ToProto(),
            }
        },
        NoHeaderReceived state => new V1State
        {
            NoHeaderReceived = new C.NoHeaderReceived
            {
                Uc = state.Uc,
                ReceivingHdr = state.ReceivingHdr.ToProto(),
            }
        },
        HeaderReceived state => new V1State
        {
            HeaderReceived = new C.HeaderReceived
            {
                Uc = state.Uc,
                ReceivingEk = state.ReceivingEk.ToProto(),
            }
        },
        Ct1Sampled state => new V1State
        {
            Ct1Sampled = new C.Ct1Sampled
            {
                Uc = state.Uc,
                SendingCt1 = state.SendingCt1.ToProto(),
                ReceivingEk = state.ReceivingEk.ToProto(),
            }
        },
        EkReceivedCt1Sampled state => new V1State
        {
            EkReceivedCt1Sampled = new C.EkReceivedCt1Sampled
            {
                Uc = state.Uc,
                SendingCt1 = state.SendingCt1.ToProto(),
            }
        },
        Ct1Acknowledged state => new V1State
        {
            Ct1Acknowledged = new C.Ct1Acknowledged
            {
                Uc = state.Uc,
                ReceivingEk = state.ReceivingEk.ToProto(),
            }
        },
        Ct2Sampled state => new V1State
        {
            Ct2Sampled = new C.Ct2Sampled
            {
                Uc = state.Uc,
                SendingCt2 = state.SendingCt2.ToProto(),
            }
        },
        _ => throw new InvalidOperationException()
    };

    internal static ChunkedState FromProto(V1State proto) => proto.InnerStateCase switch
    {
        V1State.InnerStateOneofCase.KeysUnsampled => new KeysUnsampled(
            SendEk.Decode(proto.KeysUnsampled.Uc)),
        V1State.InnerStateOneofCase.KeysSampled => new KeysSampled(
            SendEk.Decode(proto.KeysSampled.Uc),
            ReadEncoder(proto.KeysSampled.SendingHdr)),
        V1State.InnerStateOneofCase.HeaderSent => new HeaderSent(
            SendEk.Decode(proto.HeaderSent.Uc),
            ReadEncoder(proto.HeaderSent.SendingEk),
            ReadDecoder(proto.HeaderSent.ReceivingCt1, Kem.Ciphertext1Size)),
        V1State.InnerStateOneofCase.Ct1Received => new Ct1Received(
            SendEk.Decode(proto.Ct1Received.Uc),
            ReadEncoder(proto.Ct1Received.SendingEk)),
        V1State.InnerStateOneofCase.EkSentCt1Received => new EkSentCt1Received(
            SendEk.Decode(proto.EkSentCt1Received.Uc),
            ReadDecoder(proto.EkSentCt1Received.ReceivingCt2, Ciphertext2WithMac)),
        V1State.InnerStateOneofCase.NoHeaderReceived => new NoHeaderReceived(
            SendCt.Decode(proto.NoHeaderReceived.Uc),
            ReadDecoder(proto.NoHeaderReceived.ReceivingHdr, HeaderWithMac)),
        V1State.InnerStateOneofCase.HeaderReceived => new HeaderReceived(
            SendCt.Decode(proto.HeaderReceived.Uc),
            ReadDecoder(proto.HeaderReceived.ReceivingEk, Kem.EncapsulationKeySize)),
        V1State.InnerStateOneofCase.Ct1Sampled => new Ct1Sampled(
            SendCt.Decode(proto.Ct1Sampled.Uc),
            ReadEncoder(proto.Ct1Sampled.SendingCt1),
            ReadDecoder(proto.Ct1Sampled.ReceivingEk, Kem.EncapsulationKeySize)),
        V1State.InnerStateOneofCase.EkReceivedCt1Sampled => new EkReceivedCt1Sampled(
            SendCt.Decode(proto.EkReceivedCt1Sampled.Uc),
            ReadEncoder(proto.EkReceivedCt1Sampled.SendingCt1)),
        V1State.InnerStateOneofCase.Ct1Acknowledged => new Ct1Acknowledged(
            SendCt.Decode(proto.Ct1Acknowledged.Uc),
            ReadDecoder(proto.Ct1Acknowledged.ReceivingEk, Kem.EncapsulationKeySize)),
        V1State.InnerStateOneofCase.Ct2Sampled => new Ct2Sampled(
            SendCt.Decode(proto.Ct2Sampled.Uc),
            ReadEncoder(proto.Ct2Sampled.SendingCt2)),
        _ => throw new SpqrException(Error.StateDecode)
    };

    private static Encoding.PolynomialEncoder ReadEncoder(Proto.PolynomialEncoder? proto)
    {
        try
        {
            return Encoding.PolynomialEncoder.FromProto(Serialization.Required(proto));
        }
        catch (SpqrException exception) when (exception.Kind == Error.EncodingDecoding)
        {
            throw new SpqrException(Error.StateDecode, inner: exception);
        }
    }

    private static Encoding.PolynomialDecoder ReadDecoder(Proto.PolynomialDecoder? proto, int length)
    {
        if (proto is null || proto.PtsNeeded != length / 2)
            throw new SpqrException(Error.StateDecode);
        try
        {
            return Encoding.PolynomialDecoder.FromProto(proto);
        }
        catch (SpqrException exception) when (exception.Kind == Error.EncodingDecoding)
        {
            throw new SpqrException(Error.StateDecode, inner: exception);
        }
    }
}
