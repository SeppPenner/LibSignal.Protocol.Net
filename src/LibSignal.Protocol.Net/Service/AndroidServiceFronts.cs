// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/push/SignalServiceNetworkAccess.kt,
// DomainFrontingTrustStore.java and DomainFrontingDigicertTrustStore.java (Signal-Android v8.40.2).
// Fastly uses okhttp/src/commonJvmAndroid/kotlin/okhttp3/ConnectionSpec.kt (OkHttp 5.3.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using LibSignal.Net;

namespace LibSignal.Service;

internal static class AndroidServiceFronts
{
    private const string GoogleReflector = "reflector-nrgwuv7kwq-uc.a.run.app";
    private const string FastlyRootsResource = "Service.Certificates.AndroidFastly.pem";

    private static readonly TlsCipherSuite[] GoogleMailAndPlaySuites =
    [
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA
    ];

    private static readonly TlsCipherSuite[] GoogleMapsSuites =
    [
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA
    ];

    private static readonly TlsCipherSuite[] FastlySuites =
    [
        TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA
    ];

    private static readonly byte[][] GoogleRoots = SignalTlsPolicy.ReadGoogleRoots();
    private static readonly SignalTlsPolicy GoogleMailAndPlay = new(GoogleRoots, SslProtocols.Tls12, GoogleMailAndPlaySuites);
    private static readonly SignalTlsPolicy GoogleMaps = new(GoogleRoots, SslProtocols.Tls12, GoogleMapsSuites);
    private static readonly Lazy<SignalTlsPolicy> FastlyTrust = new(LoadFastlyTrust);
    private static readonly (string Name, SignalTlsPolicy Tls)[] GoogleNames =
    [
        ("www.google.com", GoogleMailAndPlay),
        ("android.clients.google.com", GoogleMailAndPlay),
        ("clients3.google.com", GoogleMaps),
        ("clients4.google.com", GoogleMaps),
        ("googlemail.com", GoogleMailAndPlay)
    ];

    private static readonly string[] FastlyNames = ["github.githubassets.com", "pinterest.com", "www.redditstatic.com"];

    internal static IReadOnlyList<SignalCensorshipRoutes.Route> Routes(int? callingCode, string googlePath, string fastlyHost)
    {
        if (callingCode is int code && UsesFastlyOnly(code))
            return Array.AsReadOnly(FastlyNames.Select(Fastly).ToArray());

        var routes = new List<SignalCensorshipRoutes.Route>();
        string? countryDomain = callingCode is int country ? GoogleCountryDomain(country) : null;
        if (countryDomain is not null)
            routes.Add(Google(countryDomain, GoogleMailAndPlay));

        routes.AddRange(GoogleNames.Select(front => Google(front.Name, front.Tls)));
        if (countryDomain is null)
            routes.AddRange(FastlyNames.Select(Fastly));

        return routes.AsReadOnly();

        SignalCensorshipRoutes.Route Google(string host, SignalTlsPolicy tls) =>
            new(new SignalCensorshipRoutes.Front(host, GoogleReflector, googlePath, tls));

        SignalCensorshipRoutes.Route Fastly(string host) =>
            new(new SignalCensorshipRoutes.Front(host, fastlyHost, "", FastlyTrust.Value));
    }

    internal static string? GoogleCountryDomain(int callingCode) => callingCode switch
    {
        20 => "www.google.com.eg",
        971 => "www.google.ae",
        968 => "www.google.com.om",
        974 => "www.google.com.qa",
        998 => "www.google.co.uz",
        58 => "www.google.co.ve",
        92 => "www.google.com.pk",
        _ => null
    };

    internal static bool UsesFastlyOnly(int callingCode) => callingCode is 98 or 53;

    private static SignalTlsPolicy LoadFastlyTrust()
    {
        using Stream stream = typeof(AndroidServiceFronts).Assembly.GetManifestResourceStream(FastlyRootsResource)
            ?? throw new InvalidOperationException("The Android Fastly trust anchors are missing.");
        using var reader = new StreamReader(stream);
        var certificates = new X509Certificate2Collection();
        certificates.ImportFromPem(reader.ReadToEnd());
        try
        {
            return new SignalTlsPolicy(certificates.Select(certificate => certificate.RawData).ToArray(),
                SslProtocols.Tls12 | SslProtocols.Tls13, FastlySuites);
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
                certificate.Dispose();
        }
    }
}
