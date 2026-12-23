// SPDX-License-Identifier: AGPL-3.0-only

using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests
{
    /// <summary>
    /// Manages the shared official libsignal process for the interop tests.
    /// </summary>
    [TestClass]
    public class InteropTestAssembly
    {
        /// <summary>
        /// Starts the Node.js oracle and checks that it can answer requests.
        /// </summary>
        /// <param name="context">The MSTest assembly context.</param>
        [AssemblyInitialize]
        public static Task startOracle(TestContext context) => Oracle.startAsync();

        /// <summary>
        /// Stops the oracle after all interop tests complete.
        /// </summary>
        [AssemblyCleanup]
        public static void stopOracle() => Oracle.stop();
    }
}
