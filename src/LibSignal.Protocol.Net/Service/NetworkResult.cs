// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/NetworkResultUtil.kt,
// api/NetworkResultExtensions.kt and internal/websocket/DefaultResponseMapper.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Net.Http;
using System.Net.WebSockets;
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
    public NetworkResult<TResult> Map<TResult>(Func<T, TResult> transform)
    {
        ArgumentNullException.ThrowIfNull(transform);
        return this is Success success ? new NetworkResult<TResult>.Success(transform(success.Value))
            : Propagate<TResult>();
    }

    /// <summary>Runs a second result-producing operation only when this one succeeded.</summary>
    public Task<NetworkResult<TResult>> ThenAsync<TResult>(Func<T, CancellationToken, Task<NetworkResult<TResult>>> next,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(next);
        cancellationToken.ThrowIfCancellationRequested();
        return this is Success success ? next(success.Value, cancellationToken)
            : Task.FromResult(Propagate<TResult>());
    }

    /// <summary>Runs a Task-based service call and captures its service and transport failures.</summary>
    /// <remarks>Cancellation and programming errors propagate to the caller.</remarks>
    public static async Task<NetworkResult<T>> CaptureAsync(Func<CancellationToken, Task<T>> call,
        CancellationToken cancellationToken = default)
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
    }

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

/// <summary>A service response with missing or malformed data.</summary>
public sealed class MalformedServiceResponseException : IOException
{
    internal MalformedServiceResponseException(string message, Exception? inner = null) : base(message, inner) { }
}
