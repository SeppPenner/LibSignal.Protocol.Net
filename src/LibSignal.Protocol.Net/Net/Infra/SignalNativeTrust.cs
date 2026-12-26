// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/certs.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Net.Security;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using X509CertificateParser = Org.BouncyCastle.X509.X509CertificateParser;

namespace LibSignal.Net;

internal static class SignalNativeTrust
{
    internal static readonly byte[][] DistrustedSpkis =
    [
        Convert.FromHexString("3076301006072a8648ce3d020106052b8104002203620004e79ed9c04a9773c4735e51111da85ac2bd5e64ab374b80e12cbc2038ec1e4f0e3b812fc9859e1e67afb04e2f8bc97f7485ba65aa911ee8a4e45b62d5cc03d56be678b3c38cb4dc937ca2460e238453c892935d29d44f91e15606b63ccedab468"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b81040022036200043a7a7862c8c44d324ddd69033a6782c0efeefe4055e68a123fa0371ba3bd9194514ee172a433e3630f02bd188037d9e5149f9b77db94a281df987b2fea888b74bdfe8fda4c1099ee6ca19566fe3ef0e5f6b09a556ccc8ba50561df1b2a441d01"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b810400220362000425dba85a64d397da0b1052e9ea546e487befea9c9d9d68a0c5eadcfeef75a69bb5d6fc01f42bfbca6eb40bcd64c0767e36ffd05d97a813c5aa0c6c9530e79cf5f0866468f13806420aa5c851840b1e252540e790e4b654c3852ed64af1e8657d"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b81040022036200042d56e829a6fb82c64a4697d960af951e9067ae91f926d34306da48a8aaeb7869b6a67e6d27426e0442aa03b36e1988dff636514ee1cf07f5ba4b3ff2a06645ae7d31d5866ad31aa3d246eb0b3177ee99cb7566c516ce74808a668f91f0c47fca"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b8104002203620004aabb0fb0666acfcf01fad52bfcfd4c2bf2cb3c3497de73950e5819b61fe695098741c8c491439b34a0431caffe5bf9b4c1c8e8ae0001f9f4dc8ad82c59f3639e96cd6c3d4db0cefec26c3d62517b37761372743f8e8add77b10064f2abe5e050"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b8104002203620004b9f0e0634702a69ca6aadd443cfd62c41b9ba4b20924697d7974e7691a126fb96afb3e34c2fd3bc5f483061f265dc2a58436347323510436b28f04f3862363067980e2503e02532d6546235a7165a259a1ef496f741b5fdee7787208e4b8faef"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b810400220362000473897aa0eb3cfdca8b12402ffaf0abc4e1212baf8dee778ac9ee2d6db83fac280c5e05638ae7a2acd71c322a8e361cdeb9f69c4302b9dd8d73d1cc6caab2cc0aee4e216ce979dd518a4af4b626e5684cdd658037ed0c854e4cc12f4cf8646d0d"),
        Convert.FromHexString("3076301006072a8648ce3d020106052b8104002203620004138251cd52ac9298c1c8aad977321deb97e709bd0b4ca0aca55dc8ad51dcfc9d1589a1597e3a5120e1efd631c63e1835cacae29869a62e1631e8a28181ab56616dc45d918abc09f3ab0e63cf792aa4dced7387be37bba569549f1c02b270ed67"),
    ];

    internal static readonly byte[][] DistrustedHashes =
    [
        Convert.FromHexString("ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105"),
        Convert.FromHexString("49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f"),
        Convert.FromHexString("e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41"),
        Convert.FromHexString("5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0"),
        Convert.FromHexString("ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6"),
        Convert.FromHexString("92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30"),
        Convert.FromHexString("43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b"),
        Convert.FromHexString("63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8"),
    ];

    private static readonly Lazy<AsymmetricKeyParameter[]> DistrustedKeys =
        new(() => DistrustedSpkis.Select(PublicKeyFactory.CreateKey).ToArray());

    internal static bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        ValidateChain(certificate, chain, errors, DistrustedHashes, DistrustedKeys);

    internal static bool ValidateChain(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors,
        byte[][] distrustedHashes, Lazy<AsymmetricKeyParameter[]> distrustedKeys)
    {
        if (errors != SslPolicyErrors.None || certificate is null || chain is null)
            return false;
        foreach (X509ChainElement element in chain.ChainElements)
            if (IsDistrusted(element.Certificate, distrustedHashes, distrustedKeys))
                return false;
        return true;
    }

    internal static bool IsDistrusted(X509Certificate2 certificate, byte[][] hashes, Lazy<AsymmetricKeyParameter[]> keys)
    {
        if (certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true) == "Open Whisper Systems" &&
            new BigInteger(certificate.GetSerialNumber(), isUnsigned: true) == 4098)
            return true;

        byte[] digest = SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());
        if (hashes.Any(hash => hash.AsSpan().SequenceEqual(digest)))
            return true;

        // Only ECDSA certificates can have been signed by one of these EC keys.
        if (certificate.SignatureAlgorithm.Value?.StartsWith("1.2.840.10045.4.", StringComparison.Ordinal) != true)
            return false;
        var parsed = new X509CertificateParser().ReadCertificate(certificate.RawData);
        return keys.Value.Any(parsed.IsSignatureValid);
    }
}
