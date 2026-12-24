// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/services/DonationsService.java
// and api/donations/DonationPermitProvider.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Service.Payments;

/// <summary>Obtains a single-use permit for a donation request.</summary>
/// <param name="cancellationToken">Cancels acquisition of the permit.</param>
/// <returns>The base64 permit or a failure describing why it could not be obtained.</returns>
public delegate Task<NetworkResult<string>> DonationPermitProvider(CancellationToken cancellationToken);

/// <summary>Obtains donation permits and caches localized payment configuration.</summary>
public sealed class DonationsService
{
    private readonly DonationsApi api;
    private readonly DonationPermitProvider permitProvider;
    private readonly TimeProvider clock;
    private readonly CachedResponse<SubscriptionsConfiguration> configuration = new();
    private readonly CachedResponse<BankMandate> mandate = new();

    /// <summary>Creates a service over the supplied donation endpoints and permit provider.</summary>
    public DonationsService(DonationsApi api, DonationPermitProvider permitProvider, TimeProvider? clock = null)
    {
        this.api = api ?? throw new ArgumentNullException(nameof(api));
        this.permitProvider = permitProvider ?? throw new ArgumentNullException(nameof(permitProvider));
        this.clock = clock ?? TimeProvider.System;
    }

    /// <summary>Obtains a permit and creates a subscriber.</summary>
    public async Task CreateSubscriberAsync(SubscriberId subscriberId, CancellationToken cancellationToken = default)
    {
        string permit = await GetPermitAsync(cancellationToken).ConfigureAwait(false);
        await api.CreateSubscriberAsync(subscriberId, permit, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Obtains a permit and creates a one-time Stripe intent with an amount in minor currency units.</summary>
    public async Task<StripeClientSecret> CreateStripeOneTimePaymentIntentAsync(string currencyCode, string paymentMethod,
        long amount, long level, CancellationToken cancellationToken = default)
    {
        string permit = await GetPermitAsync(cancellationToken).ConfigureAwait(false);
        return await api.CreateStripeOneTimePaymentIntentAsync(currencyCode, paymentMethod, amount, level, permit,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Obtains a permit and creates a Stripe payment method for a subscription.</summary>
    public async Task<StripeClientSecret> CreateStripeSubscriptionPaymentMethodAsync(SubscriberId subscriberId, string type,
        CancellationToken cancellationToken = default)
    {
        string permit = await GetPermitAsync(cancellationToken).ConfigureAwait(false);
        return await api.CreateStripeSubscriptionPaymentMethodAsync(subscriberId, type, permit, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Gets donation configuration, cached for one hour per selected locale.</summary>
    public Task<SubscriptionsConfiguration> GetDonationsConfigurationAsync(CultureInfo culture,
        CancellationToken cancellationToken = default) =>
        configuration.GetAsync((culture, null), TimeSpan.FromHours(1), clock,
            token => api.GetDonationsConfigurationAsync(culture, token), cancellationToken);

    /// <summary>Gets a bank mandate, cached for one day for the selected locale and transfer type.</summary>
    public Task<BankMandate> GetBankMandateAsync(CultureInfo culture, string bankTransferType,
        CancellationToken cancellationToken = default) =>
        mandate.GetAsync((culture, bankTransferType), TimeSpan.FromDays(1), clock,
            token => api.GetBankMandateAsync(culture, bankTransferType, token), cancellationToken);

    private async Task<string> GetPermitAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        return (await permitProvider(token).ConfigureAwait(false)).GetValueOrThrow();
    }

    private sealed class CachedResponse<T> where T : class
    {
        private readonly SemaphoreSlim mutex = new(1, 1);
        private (CultureInfo Culture, string? TransferType) context;
        private DateTimeOffset expiresAt;
        private T? value;

        internal async Task<T> GetAsync((CultureInfo Culture, string? TransferType) key, TimeSpan ttl, TimeProvider clock,
            Func<CancellationToken, Task<T>> fetch, CancellationToken token)
        {
            await mutex.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (value is not null && context == key && clock.GetUtcNow() <= expiresAt)
                    return value;
                value = await fetch(token).ConfigureAwait(false);
                context = key;
                expiresAt = clock.GetUtcNow() + ttl;
                return value;
            }
            finally
            {
                mutex.Release();
            }
        }
    }
}
