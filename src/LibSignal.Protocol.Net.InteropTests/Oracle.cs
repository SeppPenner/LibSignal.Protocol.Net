// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Protocol.Net.InteropTests
{
    internal sealed class Oracle : IDisposable
    {
        private const string Setup = "Install Node.js, make sure node is on PATH, and run npm ci --prefix interop from the repository root.";
        private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);
        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
        {
            RespectRequiredConstructorParameters = true
        };

        private readonly Process process;
        private readonly Task<string> stderr;
        private readonly SemaphoreSlim requests = new(1);
        private bool transportFailed;

        private Oracle(Process process)
        {
            this.process = process;
            stderr = process.StandardError.ReadToEndAsync();
        }

        internal static Oracle Instance { get; private set; }

        internal static async Task startAsync()
        {
            string root = findRepoRoot();
            string interop = Path.Combine(root, "interop");
            string package = Path.Combine(interop, "node_modules", "@signalapp", "libsignal-client", "package.json");
            if (!File.Exists(package))
            {
                throw new InvalidOperationException($"The official libsignal package is missing. {Setup}");
            }

            var startInfo = new ProcessStartInfo("node")
            {
                WorkingDirectory = root,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardInputEncoding = new UTF8Encoding(false),
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            startInfo.ArgumentList.Add(Path.Combine(interop, "oracle.mjs"));

            Process process;
            try
            {
                process = Process.Start(startInfo)
                    ?? throw new InvalidOperationException("Node.js did not start.");
            }
            catch (Win32Exception exception)
            {
                throw new InvalidOperationException($"Could not start Node.js. {Setup}", exception);
            }

            var oracle = new Oracle(process);
            try
            {
                await oracle.callAsync("ping");
                Instance = oracle;
            }
            catch (Exception exception)
            {
                oracle.Dispose();
                throw new InvalidOperationException($"The libsignal oracle failed to start. {Setup}{oracle.diagnostics()}", exception);
            }
        }

        internal static void stop()
        {
            Instance?.Dispose();
            Instance = null;
        }

        internal Task<JsonElement> callAsync(string operation, object args = null)
        {
            return callAsync<JsonElement>(operation, args);
        }

        internal async Task<T> callAsync<T>(string operation, object args = null)
        {
            string request = JsonSerializer.Serialize(new { op = operation, args = args ?? new { } }, JsonOptions);
            await requests.WaitAsync();
            try
            {
                if (transportFailed)
                {
                    throw new InvalidOperationException($"The libsignal oracle connection has closed.{diagnostics()}");
                }

                JsonDocument response;
                try
                {
                    response = JsonDocument.Parse(await exchangeAsync(request).WaitAsync(RequestTimeout));
                }
                catch (Exception exception) when (exception is IOException or TimeoutException or JsonException)
                {
                    transportFailed = true;
                    terminate();
                    throw new InvalidOperationException($"The libsignal oracle could not complete {operation}.{diagnostics()}", exception);
                }

                using (response)
                {
                    JsonElement reply = response.RootElement;
                    if (!reply.GetProperty("ok").GetBoolean())
                    {
                        throw new OracleException(operation, reply.GetProperty("errorType").GetString(),
                            reply.GetProperty("error").GetString());
                    }

                    return reply.GetProperty("result").Deserialize<T>(JsonOptions);
                }
            }
            finally
            {
                requests.Release();
            }
        }

        private async Task<string> exchangeAsync(string request)
        {
            await process.StandardInput.WriteLineAsync(request);
            await process.StandardInput.FlushAsync();
            return await process.StandardOutput.ReadLineAsync()
                ?? throw new EndOfStreamException("Node.js closed the response pipe.");
        }

        private string diagnostics()
        {
            return stderr.IsCompletedSuccessfully && !string.IsNullOrWhiteSpace(stderr.Result)
                ? Environment.NewLine + stderr.Result.TrimEnd()
                : string.Empty;
        }

        private void terminate()
        {
            if (!process.HasExited)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException) when (process.HasExited)
                {
                    // The process exited before it could be stopped.
                }
            }
            process.WaitForExit(2000);
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            try
            {
                if (!transportFailed && !process.HasExited)
                {
                    process.StandardInput.Close();
                }
            }
            finally
            {
                try
                {
                    if (!process.WaitForExit(2000))
                    {
                        terminate();
                    }
                }
                finally
                {
                    process.Dispose();
                    requests.Dispose();
                }
            }
        }

        private static string findRepoRoot()
        {
            foreach (string start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
            {
                for (DirectoryInfo directory = new(start); directory != null; directory = directory.Parent)
                {
                    if (File.Exists(Path.Combine(directory.FullName, "interop", "oracle.mjs")))
                    {
                        return directory.FullName;
                    }
                }
            }

            throw new DirectoryNotFoundException(
                $"Could not find interop/oracle.mjs above the test output or working directory. {Setup}");
        }
    }

    internal sealed class OracleException(string operation, string errorType, string error)
        : Exception($"libsignal {operation} ({errorType}): {error}");
}
