// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/NetworkResultUtil.kt,
// api/NetworkResultExtensions.kt and internal/websocket/DefaultResponseMapper.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;

namespace LibSignal.Service;

/// <summary>The outcome of a service API call when the caller wants to inspect failures as values.</summary>
/// <typeparam name="T">The type of the successful result.</typeparam>
public abstract record NetworkResult<T>
{
    private static readonly ConditionalWeakTable<NetworkResult<T>, NetworkResultErrorHandlers> ErrorHandlers = new();

    private NetworkResult() { }

    /// <summary>A successfully decoded response.</summary>
    /// <param name="Value">The decoded value.</param>
    public sealed record Success(T Value) : NetworkResult<T>;

    /// <summary>A response with a status rejected by the endpoint.</summary>
    /// <param name="Error">The status, headers and body returned by the endpoint.</param>
    public sealed record StatusCodeError(ServiceStatusException Error) : NetworkResult<T>;

    /// <summary>A connection, transfer or timeout failure.</summary>
    /// <param name="Error">The transport exception.</param>
    public sealed record NetworkError(Exception Error) : NetworkResult<T>;

    /// <summary>A response that could not be decoded or validated.</summary>
    /// <param name="Error">The application exception.</param>
    public sealed record ApplicationError(Exception Error) : NetworkResult<T>;

    /// <summary>Returns the value or rethrows the recorded failure.</summary>
    public T GetValueOrThrow() => this switch
    {
        Success result => result.Value,
        StatusCodeError failure => Rethrow(failure.Error),
        NetworkError failure => Rethrow(failure.Error),
        ApplicationError failure => Rethrow(failure.Error),
        _ => throw new InvalidOperationException()
    };

    /// <summary>Transforms a successful value and preserves any existing failure.</summary>
    /// <remarks>An exception from the transformation becomes an application error. Cancellation propagates.</remarks>
    public NetworkResult<TResult> Map<TResult>(Func<T, TResult> transform)
    {
        ArgumentNullException.ThrowIfNull(transform);
        if (this is not Success success)
            return Propagate<TResult>();
        ErrorHandlers.TryGetValue(this, out var handlers);
        TResult transformed;
        try
        {
            transformed = transform(success.Value);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            handlers?.Application?.Invoke(error);
            return new NetworkResult<TResult>.ApplicationError(error);
        }

        NetworkResult<TResult> mapped = new NetworkResult<TResult>.Success(transformed);
        if (handlers is not null)
            NetworkResult<TResult>.ErrorHandlers.Add(mapped, handlers);
        return mapped;
    }

    /// <summary>Runs a second result-producing operation only when this one succeeded.</summary>
    public Task<NetworkResult<TResult>> ThenAsync<TResult>(Func<T, CancellationToken, Task<NetworkResult<TResult>>> next,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(next);
        cancellationToken.ThrowIfCancellationRequested();
        if (this is not Success success)
            return Task.FromResult(Propagate<TResult>());
        var operation = next(success.Value, cancellationToken);
        return ErrorHandlers.TryGetValue(this, out var handlers) ? ObserveThenAsync(operation, handlers) : operation;
    }

    /// <summary>Runs a callback for the successful value and returns this result.</summary>
    public NetworkResult<T> RunIfSuccessful(Action<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (this is Success success)
            action(success.Value);
        return this;
    }

    /// <summary>Observes the current status failure or a status failure from subsequent operations in the returned chain.</summary>
    public NetworkResult<T> RunOnStatusCodeError(Action<ServiceStatusException> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (this is StatusCodeError failure)
            action(failure.Error);
        if (this is not Success)
            return this;
        ErrorHandlers.TryGetValue(this, out var previous);
        return WithErrorHandlers(new(CombineHandlers(previous?.Status, action), previous?.Application));
    }

    /// <summary>Observes the current application failure or an application failure from subsequent operations in the returned chain.</summary>
    public NetworkResult<T> RunOnApplicationError(Action<Exception> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (this is ApplicationError failure)
            action(failure.Error);
        if (this is not Success)
            return this;
        ErrorHandlers.TryGetValue(this, out var previous);
        return WithErrorHandlers(new(previous?.Status, CombineHandlers(previous?.Application, action)));
    }

    /// <summary>Runs a Task-based service call and captures its service and transport failures.</summary>
    /// <remarks>Cancellation and programming errors propagate to the caller.</remarks>
    public static Task<NetworkResult<T>> CaptureAsync(Func<CancellationToken, Task<T>> call,
        CancellationToken cancellationToken = default) => CaptureAsync(call, false, cancellationToken);

    /// <summary>Runs a fetch and captures service, transport and other application exceptions as results.</summary>
    /// <remarks>Cancellation requested through the supplied token propagates to the caller.</remarks>
    public static Task<NetworkResult<T>> FromFetchAsync(Func<CancellationToken, Task<T>> call,
        CancellationToken cancellationToken = default) => CaptureAsync(call, true, cancellationToken);

    private static async Task<NetworkResult<T>> CaptureAsync(Func<CancellationToken, Task<T>> call,
        bool captureApplicationErrors, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        try
        {
            return new Success(await call(cancellationToken).ConfigureAwait(false));
        }
        catch (ServiceStatusException error)
        {
            return new StatusCodeError(error);
        }
        catch (LibSignal.Net.ChatResponseException error)
        {
            return new StatusCodeError(new ServiceStatusException(error.Response));
        }
        catch (Exception error) when (error is MalformedServiceResponseException or JsonException or
            InvalidProtocolBufferException or InvalidDataException)
        {
            return new ApplicationError(error);
        }
        catch (Exception error) when (error is IOException or HttpRequestException or WebSocketException or TimeoutException ||
            error is OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            return new NetworkError(error);
        }
        catch (Exception error) when (captureApplicationErrors && error is not OperationCanceledException)
        {
            return new ApplicationError(error);
        }
    }

    private NetworkResult<T> WithErrorHandlers(NetworkResultErrorHandlers handlers)
    {
        // Callbacks belong to a chain and do not participate in result equality.
        NetworkResult<T> result = this with { };
        ErrorHandlers.Add(result, handlers);
        return result;
    }

    private static async Task<NetworkResult<TResult>> ObserveThenAsync<TResult>(Task<NetworkResult<TResult>> operation,
        NetworkResultErrorHandlers handlers)
    {
        var result = await operation.ConfigureAwait(false);
        if (result is NetworkResult<TResult>.StatusCodeError status)
            handlers.Status?.Invoke(status.Error);
        else if (result is NetworkResult<TResult>.ApplicationError application)
            handlers.Application?.Invoke(application.Error);
        else if (result is NetworkResult<TResult>.Success)
        {
            NetworkResult<TResult>.ErrorHandlers.TryGetValue(result, out var inner);
            return result.WithErrorHandlers(new(CombineHandlers(inner?.Status, handlers.Status),
                CombineHandlers(inner?.Application, handlers.Application)));
        }
        return result;
    }

    private static Action<TError>? CombineHandlers<TError>(Action<TError>? first, Action<TError>? second) =>
        (Action<TError>?)Delegate.Combine((first?.GetInvocationList() ?? []).Concat(second?.GetInvocationList() ?? []).Distinct().ToArray());

    private static T Rethrow(Exception error)
    {
        ExceptionDispatchInfo.Throw(error);
        throw new InvalidOperationException();
    }

    private NetworkResult<TResult> Propagate<TResult>() => this switch
    {
        StatusCodeError failure => new NetworkResult<TResult>.StatusCodeError(failure.Error),
        NetworkError failure => new NetworkResult<TResult>.NetworkError(failure.Error),
        ApplicationError failure => new NetworkResult<TResult>.ApplicationError(failure.Error),
        _ => throw new InvalidOperationException()
    };
}

internal sealed record NetworkResultErrorHandlers(Action<ServiceStatusException>? Status, Action<Exception>? Application);

/// <summary>A service response with missing or malformed data.</summary>
public sealed class MalformedServiceResponseException : IOException
{
    internal MalformedServiceResponseException(string message, Exception? inner = null) : base(message, inner) { }
}
