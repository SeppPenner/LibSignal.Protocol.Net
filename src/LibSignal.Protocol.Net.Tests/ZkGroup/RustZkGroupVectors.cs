// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/tests/integration_tests.rs, rust/zkgroup/src/crypto/uid_encryption.rs and rust/zkgroup/src/crypto/profile_key_encryption.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.ZkGroup.Tests;

/// <summary>Matches deterministic byte fixtures from the Rust zkgroup suite.</summary>
[TestClass]
public sealed class RustZkGroupVectors
{
    private const string AuthV1 =
        "000cde979737ed30bbeb16362e4e076945ce02069f727b0ed4c3c33c011e82546e1cdf081fbdf37c03a851ad060bdcbf" +
        "6378cb4cb16dc3154d08de5439b5323203729d1841b517033af2fd177d30491c138ae723655734f6e5cc01c00696f4e9" +
        "2096d8c33df26ba2a820d42e9735d30f8eeef96d399079073c099f7035523bfe716638659319d3c36ad34c00ef8850f6" +
        "63c4d93030235074312a8878b6a5c5df4fbc7d32935278bfa5996b44ab75d6f06f4c30b98640ad5de74742656c897756" +
        "7de000000000000000fde69f82ad2dcb4909650ac6b2573841af568fef822b32b45f625a764691a704d11b6f38526146" +
        "8117ead57fa623338e21c66ed846ab65809fcac158066d8e0e444077b99540d886e7dc09555dd6faea2cd3697f1e089f" +
        "82d54e5d0fe4a185008b5cbc3979391ad71686bc03be7b00ea7e42c08d9f1d75c3a56c27ae2467b80636c0b5343eda7c" +
        "d578ba88ddb7a0766568477fed63cf531862122c6c15b4a707973d41782cfc0ef4fe6c3115988a2e339015938d2df0a5" +
        "d30237a2592cc10c05a9e4ef6b695bca99736b1a49ea39606a381ecfb05efe60d28b54823ec5a3680c765de9df4cfa54" +
        "87f360e29e99343e91811baec331c4680985e608ca5d408e21725c6aa1b61d5a8b48d75f4aaa9a3cbe88d3e0f1a54319" +
        "081f77c72c8f52547440e20100";

    private const string AuthV4 =
        "035e3e79afda8dc0d489fcf7c78f71e1502f2e06e8aeb20149046f85b3004d3f7f982d57dfad49cd1e6c335755cef4cc" +
        "5e8d3de1eb4f5e8f24d71cf9f2220ae750f47181d71aaabbd48a1916813ec08eea935eb013395bf72f9139da8ef4f953" +
        "0d05000000000000007a080544e6ee8ee2ff0dc298f18841103a9f9ec38631df8682e241755f86f74e26301872f4f32a" +
        "9bb80f5b17651c0c83253a8013532384061a1febf79e58e60fa215b31da678305fa2a271655e35824630d0804680ec0b" +
        "f29b1c775652683c3a5cec537c3514df730f267371d909f29cc6252af30afe3ea846c0cf56478bdc5b7a7f983ea7c24e" +
        "cef4b371286a6414b2c38a57a7f59a9df33e430736c1a2ca14e00000000000000015416082ff7e3a741a4c3c31be3c95" +
        "d4a31f2cf742685e0b17cd7f7205230e0e4e67b4b6ed45e705de13a1cb7170897bb32c9db6f9a1108fddfc7fae9eb2ca" +
        "0c5fc3d8ccbd79d992eeed333626a1f0c37f0b25625955611e5ba33c782c50550045923582280cd93c3e9555b4e36eec" +
        "20993f60b6aeb9ddb7f2856c4659546f037b33534a0292c77a501a70796f24ff37c8311bdfea8bb6c78f909563fe6e3b" +
        "0386f36adc92090694ebb106a837bac046ad26e2472ee16408e9fd84269fd78c00c5dde91fcf202a6afad3441b9e2a34" +
        "f4831d5bf560c81b38d951cb7c88e4d701765de9df4cfa5487f360e29e99343e91811baec331c4680985e608ca5d408e" +
        "21725c6aa1b61d5a8b48d75f4aaa9a3cbe88d3e0f1a54319081f77c72c8f525474de749a0fef17b06bbce74ca5d0f7a0" +
        "c45f443a1901f1e3e016d3548e50a2fa19ce6b27ac467ed9c9f5018b2a4456b6c2b1a91454422fdd473c9636a8459e1c" +
        "170060c77b02000000";

    private const string ProfileV1 =
        "00c4d19bca1ae844585168869da4133e0e0bb59f2ce17b7ac65bff5da9610eca103429d8022a94bae2b5b1057b5595b8" +
        "ad70bfc2d0e1ad662cb75e6bae0782be6f00e3db793bc28561f0196c2e74da6f303fa8bcb70c94096671b73f7b3a95fb" +
        "002200d5b9180fa0ef7d3014d01344145b4d38480d72ff25c24294e305e5705072e0d32cc4e84f5caf31486089a4b934" +
        "c80c92eba43472ff23a5af93c397535d33801f0e6fc6eb2ee0d117f03bb4fd38a8b9c88d94708131f38742ca804a3cfc" +
        "4f9476bc2d03f53d17001c36478afbe9cc535a224b2df6b2b08bef06cbc7d4dc42ccfc3459f7ac5c4419ae9f3c8a161d" +
        "554d047778943216240858da3b1101984c40010000000000007a01eea6b2adad14d71ab8b8e411bef3c596e954b70e40" +
        "31570cb1abd7e932083241f1caca3116708fa4319fbbdfe351376c23644ae09a42f0155db4996c9d0c7ffc8521c1914c" +
        "0e1a20ae51e65df64dd5e6e5985b3d9d31732046d2d77f9c08aaccf056b84026073976eec6164cbdaee5d9e76e497f0c" +
        "290af681cabd5c5101282abb26c3680d6087ce053310fe8a94f59d8ae23caac5fc0ed0c379888abf028a6f29f89d4fe2" +
        "acc1706341b2245ba1885bca57e1e27ccf7ed79371500965009f960c2ba00fad3e93383b87ce119cac0b3360eb99284c" +
        "e78e2cbed680f7960373e0ab75c190254160c2353614109489e653c9b2e1c93f92c7c5ad583d987a04bd3541b24485c3" +
        "3ea49bac43c87c4ab3efde2e2d7ec10a40be544199f925b20b2c55542bc56410571e41cd8e0286f609a66768b5061ccb" +
        "4777af32309928dd09765de9df4cfa5487f360e29e99343e91811baec331c4680985e608ca5d408e21725c6aa1b61d5a" +
        "8b48d75f4aaa9a3cbe88d3e0f1a54319081f77c72c8f52547448c03ab4afbf6b8fb0e126c037a0ad4094600dd0e0634d" +
        "76f88c21087f3cfb485a89bc1e3abc4c95041d1d170eccf02933ec5393d4be1dc573f83c33d3b9a746";

    private const string ProfileV2 =
        "01e0f49cef4f25c31d1bfdc4a328fd508d2222b6decee2a253cf71e8821e97cc3f86824f79b1884b43c67f854717b1a4" +
        "7f56c8ff50a1c07fddbf4f6e857027d548583b54079dd61d54cdd39cd4acae5f8b3bbfa2bb6b3502b69b36da77addddc" +
        "145ef254a16f2baec1e3d7e8dc80730bc608fcd0e4d8cfef3330a496380c7ac648686b9c5b914d0a77ee84848aa970b2" +
        "404450179b4022eef003387f6bdbcba30344cadfd5e3f1677caa2c785f4fefe042a1b2adf4f4b8fa6023e41d704bda90" +
        "1d3a697904770ac46e0e304cf19f91ce9ab0ed1ccad8a6febd72313455f139b9222e9a30a2265c6cd22ee5b907fc9596" +
        "7417a0d8ca338a5ee4d51bba78039c314e4001000000000000749d54772b8137e570157c068a5cfebb464b6c1133c72d" +
        "9abfda72db421cd00561ac4eecb94313c6912013e32c322ea36743b01814fe919ca84b9aea9c78b10ba021506f7ad8c6" +
        "625e87e07ce32b559036af6b67e2c0383a643cb93cdc2b9800e90588a18fcc449cd466c28c6db73507d8282dd00808b5" +
        "927fee3336ed0a2202dfb1e176fece6a4104caa2a866c475209967638ea2f1466847da7301a77b9007dfb332a30e9bbf" +
        "ae8a8398165ec9dd4778214e0d6ed35a34071bdf3b3b19510ff2a617bc53eb0e6b0ddc501db027bb47e4f4127d7a0104" +
        "945f3d3dc7ec1741038b9b80e2c7f131c519ee26ffcb7cb9d3556cd35a12bef1d4b376fc513197ba00ce8f012a0b3741" +
        "64222ba79a39e74e150813474ca6f87ba705c0f06e7b7068039c5edd9dd1a5ab6793ac211989907686b45650221187d4" +
        "d59ae492679f3b4308765de9df4cfa5487f360e29e99343e91811baec331c4680985e608ca5d408e21725c6aa1b61d5a" +
        "8b48d75f4aaa9a3cbe88d3e0f1a54319081f77c72c8f52547448c03ab4afbf6b8fb0e126c037a0ad4094600dd0e0634d" +
        "76f88c21087f3cfb485a89bc1e3abc4c95041d1d170eccf02933ec5393d4be1dc573f83c33d3b9a746";

    private const string ProfileV3 =
        "02fc58a4f2c9bd736238abfc28890c8b2363d084bee430692f05ee559bd37dea3378949e72b271fe0d815b6d90803510" +
        "6cd670b45892df40780c62c37fae106c41be38371fe042a4d4f697db112972d79204b3d48d1253d3231c22926e107f66" +
        "1d40897cb7fdb4777c1680a57008655db71efaac1f69cd9ddf8cda33b226662d7ba443416281508fcdbb026d63f83168" +
        "470a83e12803a6d2ee2c907343f2f6b063fe6bf0f17a032fabe61e77e904dfe7d3042125728c1984c86a094a0e3991ba" +
        "554c1ebf604c14a8b13c384c5c01909656c114b24f9d3615d3b14bde7ce9cf126aca3e073e804b2016f7c5affa158a3a" +
        "68ed9024c6880ecb441a346e7e91aedd6240010000000000002e70f27fb3f4c58cb40dfe58ce1d122312969426abb0bb" +
        "b820bfbc5ff61d400a419d5ddb7c30c546427273d4fca3096ee4dd2fd03ccbbd26304ffcfe54fef50db8538177ebc611" +
        "17a222253b4d4189f795abbde3b3d8a0a72d97b7750e0394010a01b474c3e942ef1ee807e17421689c6ca793c4f30b09" +
        "c989b8a9679aee130eb034f64a34dbcaf12616970d2c8d58ca715bf5c4d42475fa6a1b82ba31574e072506652253e86c" +
        "d783e30e1c06d2e861ba864a5373759472b31c5b26a8e46d062b8b5da2ec0a3ba499648e80f307728b7815aa60d167a0" +
        "a9d01c2d2cbfb0a60ddc9dfc5343564b5f021fd1adba6d2a389e7c331bfffeed2a5d1887634323840574e49255a62d9e" +
        "00ffc21f56afbb12fb9660e185f979223ec714c01e403a3a0a3276d0ef78182f12c092f5237befe3f0afea7693370788" +
        "f854ec697e44c9bd02765de9df4cfa5487f360e29e99343e91811baec331c4680985e608ca5d408e21725c6aa1b61d5a" +
        "8b48d75f4aaa9a3cbe88d3e0f1a54319081f77c72c8f52547448c03ab4afbf6b8fb0e126c037a0ad4094600dd0e0634d" +
        "76f88c21087f3cfb485a89bc1e3abc4c95041d1d170eccf02933ec5393d4be1dc573f83c33d3b9a74680691600000000" +
        "00";

    private const string ProfileV4 =
        "03fc58a4f2c9bd736238abfc28890c8b2363d084bee430692f05ee559bd37dea3378949e72b271fe0d815b6d90803510" +
        "6cd670b45892df40780c62c37fae106c41be38371fe042a4d4f697db112972d79204b3d48d1253d3231c22926e107f66" +
        "1d40897cb7fdb4777c1680a57008655db71efaac1f69cd9ddf8cda33b226662d7ba443416281508fcdbb026d63f83168" +
        "470a83e12803a6d2ee2c907343f2f6b063fe6bf0f17a032fabe61e77e904dfe7d3042125728c1984c86a094a0e3991ba" +
        "554c1ebf604c14a8b13c384c5c01909656c114b24f9d3615d3b14bde7ce9cf126aca3e073e804b2016f7c5affa158a3a" +
        "68ed9024c6880ecb441a346e7e91aedd6240010000000000006b4403e6adc3322acd34eea13fcc1ae971aab14386fa9b" +
        "4d85ba0490dfca2f0d21de78e92719ad40a6a49d7549551a4bc6f7e4e4f0da81e9d6cc054da9529e053d1360b9d83e3a" +
        "b9d3c8a9b7d3b07e2bab0979f3912c4bb41f621bf7685ee607fc147670196e009a9cd92b0fb525ca9b8e8fdf4c332732" +
        "c02ccbcf57b5c19f001df37a5104d367f0f3f5cc0d9a2bd299e1f37872d7580b05596eadd5dec3e80366ab47357205c4" +
        "07bbcac49540a1fd69f36d308d0fdb72d0273f0c7a0d92220fe25daba5885a162bf238495463971c61b380084b7f79ad" +
        "817d6f343e254722019da9ad32e72f2d864074023096cb8dd615b6fbbb47c6bef0926290a68403340e0a4dfb961e5b90" +
        "02fc104e480823f12178cb91fafd51eb5dc9eb9fec4e6f7c0a130f31eb84cc70be9e5fd0bfb7d279590bdb49e7a4fe3b" +
        "156a922fc73f78a50e765de9df4cfa5487f360e29e99343e91811baec331c4680985e608ca5d408e21725c6aa1b61d5a" +
        "8b48d75f4aaa9a3cbe88d3e0f1a54319081f77c72c8f52547448c03ab4afbf6b8fb0e126c037a0ad4094600dd0e0634d" +
        "76f88c21087f3cfb485a89bc1e3abc4c95041d1d170eccf02933ec5393d4be1dc573f83c33d3b9a74680691600000000" +
        "00";

    private const string Signature =
        "87d354564d35ef91edba851e0815612e864c227a0471d50c270698604406d003a55473f576cf241fc6b41c6b16e5e63b" +
        "333c02fe4a33858022fdd7a4ab367b06";

    private const string UidEncryption =
        "f89ee7705a66036b908db884211b773ac543ee35c4a3086220fc3e1e35b4234cfa1d2eea2cc2f4b4c42cff39a9dceb57" +
        "293b5f8770ca60f9e9b74447bfd3bd3d";

    private const string ProfileEncryption =
        "5618cb4c7d721e012b22f077ef1264f6b143bb597a1d665a70aa84245f246d20badb97474a56f4b5361aeca9d118b700" +
        "4e140971990aab2af2432d3f8f7d213a";

    private const ulong Day = 86400;

    /// <summary>Matches the deterministic version-four authentication presentation.</summary>
    [TestMethod]
    public void AuthenticationPresentation()
    {
        var server = ServerSecretParams.Generate(Sequence(0));
        var group = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(Sequence(100)));
        var aci = new Aci(new Guid(Sequence(0, 16), bigEndian: true));
        var pni = new Pni(new Guid(Sequence(100, 16), bigEndian: true));
        const ulong redemption = 123456 * Day;
        var response = AuthCredentialWithPniResponse.Issue(server, aci, pni, redemption, Sequence(200));
        var credential = response.Receive(server.GetPublicParams(), aci, pni, redemption);
        var presentation = credential.Present(server.GetPublicParams(), group, Sequence(3));
        CollectionAssert.AreEqual(Convert.FromHexString(AuthV4), presentation.Serialize());
        CollectionAssert.AreEqual(group.EncryptServiceId(pni.ToServiceId()).Serialize(), presentation.PniCiphertext.Serialize());
        Assert.HasCount(425, response.Serialize());
        Assert.HasCount(265, credential.Serialize());

        var parsed = AuthCredentialPresentation.Deserialize(presentation.Serialize());
        var publicParams = group.GetPublicParams();
        Assert.IsTrue(parsed.Verify(server, publicParams, redemption - Day));
        Assert.IsTrue(parsed.Verify(server, publicParams, redemption + 2 * Day));
        Assert.IsFalse(parsed.Verify(server, publicParams, redemption - Day - 1));
        Assert.IsFalse(parsed.Verify(server, publicParams, redemption + 2 * Day + 1));
        Assert.ThrowsExactly<FormatException>(() => AuthCredentialPresentation.Deserialize(Convert.FromHexString(AuthV1)));
    }

    /// <summary>Matches the upstream expiring profile credential presentation and wire lengths.</summary>
    [TestMethod]
    public void ExpiringProfilePresentation()
    {
        var server = ServerSecretParams.Generate(Sequence(0));
        var publicParams = server.GetPublicParams();
        var group = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(Sequence(100)));
        var aci = new Aci(new Guid(Sequence(0, 16), bigEndian: true));
        var profileKey = new ProfileKey(Sequence(100));
        var commitment = profileKey.GetCommitment(aci);
        var context = ProfileKeyCredentialRequestContext.Create(aci, profileKey, Sequence(1));
        const ulong expires = 17 * Day;
        var response = context.Request.Issue(server, aci, commitment, expires, Sequence(2));
        var credential = context.Receive(publicParams, response, expires - 2 * Day);
        var presentation = credential.Present(publicParams, group, Sequence(3));
        CollectionAssert.AreEqual(Convert.FromHexString(ProfileV4), presentation.Serialize());
        Assert.HasCount(97, commitment.Serialize());
        Assert.HasCount(153, credential.Serialize());
        Assert.HasCount(329, context.Request.Serialize());
        Assert.HasCount(473, context.Serialize());
        Assert.HasCount(497, response.Serialize());

        var parsed = ProfileKeyCredentialPresentation.Deserialize(presentation.Serialize());
        Assert.IsTrue(parsed.Verify(server, group.GetPublicParams(), expires - 5));
        Assert.IsFalse(parsed.Verify(server, group.GetPublicParams(), expires));
        Assert.IsFalse(parsed.Verify(server, group.GetPublicParams(), expires + 5));
        CollectionAssert.AreEqual(profileKey.Serialize(), group.DecryptProfileKey(parsed.ProfileKeyCiphertext, aci).Serialize());
    }

    /// <summary>Preserves historical profile ciphertexts when decoding or converting presentations.</summary>
    [TestMethod]
    [DataRow(ProfileV1)]
    [DataRow(ProfileV2)]
    [DataRow(ProfileV3)]
    public void HistoricalProfilePresentation(string value)
    {
        var server = ServerSecretParams.Generate(Sequence(0));
        var group = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(Sequence(100)));
        var fixture = Convert.FromHexString(value);
        var original = ProfileKeyCredentialPresentation.Deserialize(fixture);
        CollectionAssert.AreEqual(fixture, original.Serialize());
        Assert.IsFalse(original.Verify(server, group.GetPublicParams(), 0));

        var converted = original.ToStructurallyValidLegacyPresentation();
        Assert.HasCount(713, converted);
        var legacy = ProfileKeyCredentialPresentation.Deserialize(converted);
        CollectionAssert.AreEqual(original.UidCiphertext.Serialize(), legacy.UidCiphertext.Serialize());
        CollectionAssert.AreEqual(original.ProfileKeyCiphertext.Serialize(), legacy.ProfileKeyCiphertext.Serialize());
    }

    /// <summary>Matches the upstream notary signature and unpadded blob vectors.</summary>
    [TestMethod]
    public void SignatureAndBlob()
    {
        var server = ServerSecretParams.Generate(Sequence(0));
        var signature = server.Sign(Sequence(100), Sequence(200));
        CollectionAssert.AreEqual(Convert.FromHexString(Signature), signature);
        Assert.IsTrue(server.GetPublicParams().VerifySignature(Sequence(100), signature));

        var group = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(Sequence(100)));
        var plaintext = Convert.FromHexString("0102030405060708111213141516171819");
        var expected = Convert.FromHexString("e95807b190d478d7be3a77b22927132eeba51c739cd5707317f73e591a915fff1f20a302692afdc7087f10196000");
        CollectionAssert.AreEqual(expected, group.EncryptBlob(plaintext, Sequence(200)));
        CollectionAssert.AreEqual(plaintext, group.DecryptBlob(expected));
    }

    /// <summary>Matches deterministic UID and profile-key ciphertexts and decrypts their decoded forms.</summary>
    [TestMethod]
    public void AttributeCiphertexts()
    {
        var aci = new Aci(new Guid(Sequence(0, 16), bigEndian: true));
        using var uidSho = ZkGroupSho.Create("Test_Uid_Encryption"u8, Sequence(0));
        var uid = AttributeKeyPair.Derive(Uid.Domain, uidSho);
        var uidCiphertext = uid.Encrypt(Uid.FromServiceId(aci.ToServiceId()).Points);
        CollectionAssert.AreEqual(Convert.FromHexString(UidEncryption), Bincode.Serialize(uidCiphertext.Write));
        Assert.AreEqual(aci.ToServiceId(), Uid.Decrypt(uid, uidCiphertext));

        aci = new(new Guid(Sequence(100, 16), bigEndian: true));
        using var keySho = ZkGroupSho.Create("Test_Profile_Key_Encryption"u8, Sequence(100));
        var key = AttributeKeyPair.Derive(ProfileKeyPoints.Domain, keySho);
        var profile = new ProfileKey(Sequence(100));
        var profileCiphertext = key.Encrypt(profile.ToPoints(aci));
        CollectionAssert.AreEqual(Convert.FromHexString(ProfileEncryption), Bincode.Serialize(profileCiphertext.Write));
        CollectionAssert.AreEqual(profile.Serialize(), ProfileKeyPoints.Decrypt(key, profileCiphertext, aci).Serialize());
    }

    /// <summary>Accepts a single matching profile key candidate, including the all-zero profile key.</summary>
    [TestMethod]
    [DataRow("--------", false)]
    [DataRow("01234567", true)]
    [DataRow("f1234567", false)]
    [DataRow("0-------", true)]
    [DataRow("---0----", true)]
    [DataRow("0-234567", true)]
    [DataRow("-1234567", false)]
    [DataRow("-12-456-", false)]
    [DataRow("-0-0----", false)]
    [DataRow("10101111", false)]
    public void ProfileKeyCandidates(string input, bool valid)
    {
        var aci = new Aci(new Guid(Sequence(0, 16), bigEndian: true));
        var profile = new ProfileKey(new byte[32]);
        var expected = profile.ToPoints(aci).First;
        var candidates = input.Select(value => value == '-' ? default : new RistrettoPoint.Preimage(
            FieldElement.FromBytes(Repeated(value == 'f' ? byte.MaxValue : (byte)(value - '0'))), ulong.MaxValue)).ToArray();
        if (valid)
            CollectionAssert.AreEqual(profile.Serialize(), ProfileKeyPoints.Recover(aci, expected, candidates).Serialize());
        else
            Assert.ThrowsExactly<CryptographicException>(() => ProfileKeyPoints.Recover(aci, expected, candidates));
    }

    private static byte[] Sequence(int start, int count = 32) => Enumerable.Range(start, count).Select(i => (byte)i).ToArray();

    private static byte[] Repeated(byte value)
    {
        var bytes = new byte[32];
        Array.Fill(bytes, value);
        return bytes;
    }
}
