// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/v1/chunked/states.rs, src/v1/chunked/send_ek.rs and src/v1/chunked/send_ct.rs (spqr v1.7.1).

#nullable enable

using System;
using LibSignal.Spqr.Encoding;
using LibSignal.Spqr.V1.Unchunked;
using Kem = LibSignal.Crypto.MlKem.MlKem768Incremental;
using U = LibSignal.Spqr.Proto.V1State.Types.Unchunked.Types;

namespace LibSignal.Spqr.V1.Chunked;

internal abstract partial record ChunkedState(ulong Epoch)
{
    private const int HeaderWithMac = Kem.HeaderSize + Authenticator.MacSize;
    private const int Ciphertext2WithMac = Kem.Ciphertext2Size + Authenticator.MacSize;

    internal sealed record KeysUnsampled(U.KeysUnsampled Uc)
        : ChunkedState(Uc.Epoch);

    internal sealed record KeysSampled(U.HeaderSent Uc, PolynomialEncoder SendingHdr)
        : ChunkedState(Uc.Epoch);

    internal sealed record HeaderSent(U.EkSent Uc, PolynomialEncoder SendingEk, PolynomialDecoder ReceivingCt1)
        : ChunkedState(Uc.Epoch);

    internal sealed record Ct1Received(U.EkSentCt1Received Uc, PolynomialEncoder SendingEk)
        : ChunkedState(Uc.Epoch);

    internal sealed record EkSentCt1Received(U.EkSentCt1Received Uc, PolynomialDecoder ReceivingCt2)
        : ChunkedState(Uc.Epoch);

    internal sealed record NoHeaderReceived(U.NoHeaderReceived Uc, PolynomialDecoder ReceivingHdr)
        : ChunkedState(Uc.Epoch);

    internal sealed record HeaderReceived(U.HeaderReceived Uc, PolynomialDecoder ReceivingEk)
        : ChunkedState(Uc.Epoch);

    internal sealed record Ct1Sampled(U.Ct1Sent Uc, PolynomialEncoder SendingCt1, PolynomialDecoder ReceivingEk)
        : ChunkedState(Uc.Epoch);

    internal sealed record EkReceivedCt1Sampled(U.Ct1SentEkReceived Uc, PolynomialEncoder SendingCt1)
        : ChunkedState(Uc.Epoch);

    internal sealed record Ct1Acknowledged(U.Ct1Sent Uc, PolynomialDecoder ReceivingEk)
        : ChunkedState(Uc.Epoch);

    internal sealed record Ct2Sampled(U.Ct2Sent Uc, PolynomialEncoder SendingCt2)
        : ChunkedState(Uc.Epoch);

    internal static ChunkedState Initial(Direction direction, ReadOnlySpan<byte> key) => direction switch
    {
        Direction.A2B => new KeysUnsampled(SendEk.Initial(key)),
        Direction.B2A => new NoHeaderReceived(SendCt.Initial(key), PolynomialDecoder.Create(HeaderWithMac)),
        _ => throw new ArgumentOutOfRangeException(nameof(direction))
    };

    internal bool IsVulnerable => this is not (KeysUnsampled or NoHeaderReceived or HeaderReceived);

    internal (ChunkedState State, RatchetMessage Message, EpochSecret? Key) Send(ISpqrRandom rng)
    {
        switch (this)
        {
            case KeysUnsampled state:
                var (headerSent, header, mac) = SendEk.SendHeader(state.Uc, rng);
                var sampled = new KeysSampled(headerSent, PolynomialEncoder.Create(SendCt.Join(header, mac)));
                return sampled.Send(rng);
            case KeysSampled state:
                return (state, new RatchetMessage(Epoch, Payload.Header, state.SendingHdr.NextChunk()), null);
            case HeaderSent state:
                return (state, new RatchetMessage(Epoch, Payload.Ek, state.SendingEk.NextChunk()), null);
            case Ct1Received state:
                return (state, new RatchetMessage(Epoch, Payload.EkCt1Ack, state.SendingEk.NextChunk()), null);
            case EkSentCt1Received:
                return (this, new RatchetMessage(Epoch, Payload.Ct1Ack), null);
            case HeaderReceived state:
                var (ct1Sent, ct1, key) = SendCt.SendCt1(state.Uc, rng);
                var sendingCt1 = PolynomialEncoder.Create(ct1);
                var ct1Sampled = new Ct1Sampled(ct1Sent, sendingCt1, state.ReceivingEk);
                return (ct1Sampled, new RatchetMessage(Epoch, Payload.Ct1, sendingCt1.NextChunk()), key);
            case Ct1Sampled state:
                return (state, new RatchetMessage(Epoch, Payload.Ct1, state.SendingCt1.NextChunk()), null);
            case EkReceivedCt1Sampled state:
                return (state, new RatchetMessage(Epoch, Payload.Ct1, state.SendingCt1.NextChunk()), null);
            case Ct2Sampled state:
                return (state, new RatchetMessage(Epoch, Payload.Ct2, state.SendingCt2.NextChunk()), null);
            case NoHeaderReceived or Ct1Acknowledged:
                return (this, new RatchetMessage(Epoch, Payload.None), null);
            default:
                throw new InvalidOperationException();
        }
    }

    internal (ChunkedState State, EpochSecret? Key) Recv(RatchetMessage message)
    {
        if (message.Epoch < Epoch)
            return (this, null);
        if (message.Epoch > Epoch)
        {
            if (this is Ct2Sampled completed && message.Epoch - Epoch == 1)
                return (new KeysUnsampled(SendCt.RecvNextEpoch(completed.Uc, message.Epoch)), null);
            throw new SpqrException(Error.EpochOutOfRange, message.Epoch);
        }

        switch (this, message.Payload)
        {
            case (KeysSampled state, Payload.Ct1):
                var receivingCt1 = PolynomialDecoder.Create(Kem.Ciphertext1Size);
                receivingCt1.AddChunk(message.Chunk!.Value);
                var (ekSent, ek) = SendEk.SendKey(state.Uc);
                return (new HeaderSent(ekSent, PolynomialEncoder.Create(ek.Span), receivingCt1), null);
            case (HeaderSent state, Payload.Ct1):
                state.ReceivingCt1.AddChunk(message.Chunk!.Value);
                var ct1 = state.ReceivingCt1.DecodedMessage();
                return ct1 is null ? (state, null) : (new Ct1Received(SendEk.RecvCt1(state.Uc, ct1), state.SendingEk), null);
            case (Ct1Received state, Payload.Ct2):
                var receivingCt2 = PolynomialDecoder.Create(Ciphertext2WithMac);
                receivingCt2.AddChunk(message.Chunk!.Value);
                return (new EkSentCt1Received(state.Uc, receivingCt2), null);
            case (EkSentCt1Received state, Payload.Ct2):
                state.ReceivingCt2.AddChunk(message.Chunk!.Value);
                var ct2 = state.ReceivingCt2.DecodedMessage();
                if (ct2 is null)
                    return (state, null);
                var (next, key) = SendEk.RecvCt2(state.Uc, ct2.AsSpan(0, Kem.Ciphertext2Size),
                    ct2.AsSpan(Kem.Ciphertext2Size));
                return (new NoHeaderReceived(next, PolynomialDecoder.Create(HeaderWithMac)), key);
            case (NoHeaderReceived state, Payload.Header):
                state.ReceivingHdr.AddChunk(message.Chunk!.Value);
                var header = state.ReceivingHdr.DecodedMessage();
                if (header is null)
                    return (state, null);
                var received = SendCt.RecvHeader(state.Uc, header.AsSpan(0, Kem.HeaderSize),
                    header.AsSpan(Kem.HeaderSize));
                return (new HeaderReceived(received, PolynomialDecoder.Create(Kem.EncapsulationKeySize)), null);
            case (Ct1Sampled state, Payload.Ek or Payload.EkCt1Ack):
                return (RecvEk(state, message.Chunk!.Value, message.Payload == Payload.EkCt1Ack), null);
            case (EkReceivedCt1Sampled state, Payload.Ct1Ack or Payload.EkCt1Ack):
                return (MakeCt2(state.Uc), null);
            case (Ct1Acknowledged state, Payload.Ek or Payload.EkCt1Ack):
                state.ReceivingEk.AddChunk(message.Chunk!.Value);
                var decoded = state.ReceivingEk.DecodedMessage();
                return decoded is null ? (state, null) : (MakeCt2(SendCt.RecvEk(state.Uc, decoded)), null);
            default:
                return (this, null);
        }
    }

    private static ChunkedState RecvEk(Ct1Sampled state, Chunk chunk, bool acknowledged)
    {
        state.ReceivingEk.AddChunk(chunk);
        var ek = state.ReceivingEk.DecodedMessage();
        if (ek is null)
            return acknowledged ? new Ct1Acknowledged(state.Uc, state.ReceivingEk) : state;

        var both = SendCt.RecvEk(state.Uc, ek);
        return acknowledged ? MakeCt2(both) : new EkReceivedCt1Sampled(both, state.SendingCt1);
    }

    private static Ct2Sampled MakeCt2(U.Ct1SentEkReceived state)
    {
        var (next, ciphertext, mac) = SendCt.SendCt2(state);
        return new Ct2Sampled(next, PolynomialEncoder.Create(SendCt.Join(ciphertext, mac)));
    }
}
