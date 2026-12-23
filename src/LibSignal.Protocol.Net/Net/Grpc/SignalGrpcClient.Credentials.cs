// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/credentials.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using Credentials = LibSignal.Net.Grpc.Credentials;

namespace LibSignal.Net;

/// <summary>Delivery certificates for authenticated sealed sender messages.</summary>
/// <param name="WithoutPhoneNumber">The certificate that omits an E.164 phone number.</param>
/// <param name="WithPhoneNumber">The certificate containing the account's phone number, when present.</param>
public sealed record SenderCertificates(SenderCertificate WithoutPhoneNumber, SenderCertificate? WithPhoneNumber);

/// <summary>The phone number on the server's delivery certificate differs from the expected account number.</summary>
public sealed class SenderCertificatePhoneNumberMismatchException : IOException
{
    internal SenderCertificatePhoneNumberMismatchException() : base("The delivery certificate has a different account phone number.") { }
}

public sealed partial class SignalGrpcClient
{
    /// <summary>Classifies previously issued SVR credentials for the given phone number.</summary>
    public async Task<IReadOnlyDictionary<string, Credentials.AuthCheckResult>> CheckSvrCredentialsAsync(string number,
        IEnumerable<string> passwords, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(passwords);
        var request = new Credentials.CheckSvrCredentialsRequest { Number = number };
        request.Passwords.AddRange(passwords);
        var response = await CheckSvrCredentialsAsync(request, cancellationToken).ConfigureAwait(false);
        foreach (Credentials.AuthCheckResult result in response.Matches.Values)
        {
            if (result == Credentials.AuthCheckResult.Unspecified || !Enum.IsDefined(result))
                throw new InvalidDataException("Invalid SVR credential match result.");
        }
        return new ReadOnlyDictionary<string, Credentials.AuthCheckResult>(response.Matches);
    }

    /// <summary>Fetches both sender certificates and validates their identity, expiry and trust roots.</summary>
    public async Task<SenderCertificates> GetSenderCertificatesAsync(Aci aci, DeviceId deviceId, string? e164,
        IReadOnlyList<PublicKey> trustRoots, Timestamp now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(trustRoots);
        Timestamp validationTime = now.AddMilliseconds(3600000);
        var response = await GetDeliveryCertificateAsync(new Credentials.GetDeliveryCertificateRequest(),
            cancellationToken).ConfigureAwait(false);
        SenderCertificate withoutPhone = Validate(response.CertificateWithoutE164);
        if (withoutPhone.SenderE164 is not null)
            throw new InvalidDataException("Sealed sender certificate reveals a phone number.");
        SenderCertificate? withPhone = response.CertificateWithE164.IsEmpty ? null : Validate(response.CertificateWithE164);
        if (withPhone is not null && withPhone.SenderE164 is null)
            throw new InvalidDataException("Sender certificate has no phone number.");
        if (!string.Equals(withPhone?.SenderE164, e164, StringComparison.Ordinal))
            throw new SenderCertificatePhoneNumberMismatchException();
        return new SenderCertificates(withoutPhone, withPhone);

        SenderCertificate Validate(ByteString bytes)
        {
            SenderCertificate certificate;
            try
            {
                certificate = SenderCertificate.Deserialize(bytes.Span);
            }
            catch (Exception error) when (error is SignalProtocolException or InvalidProtocolBufferException or CryptographicException)
            {
                throw new InvalidDataException("Invalid sender certificate.", error);
            }
            if (Aci.Parse(certificate.SenderUuid) != aci)
                throw new InvalidDataException("Sender certificate is for another account.");
            if (certificate.SenderDeviceId != deviceId)
                throw new InvalidDataException("Sender certificate is for another device.");
            if (!certificate.ValidateWithTrustRoots(trustRoots, validationTime))
                throw new InvalidDataException("Sender certificate is untrusted or about to expire.");
            return certificate;
        }
    }
}
