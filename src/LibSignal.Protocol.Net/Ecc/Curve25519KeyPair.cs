namespace libaxolotl_csharp.ecc
{
	/// <summary>
	/// A plain container for a Curve25519 public and private key, kept from the libaxolotl-csharp port. The
	/// library itself uses <see cref="libsignal.ecc.Curve25519KeyPair"/> and <see cref="libsignal.ecc.ECKeyPair"/>.
	/// </summary>
	public class Curve25519KeyPair
	{
		/// <summary>
		/// The 32 byte Curve25519 public key.
		/// </summary>
		public byte[] PublicKey;
		/// <summary>
		/// The 32 byte Curve25519 private key.
		/// </summary>
		public byte[] PrivateKey;
	}
}