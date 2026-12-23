# ML-KEM and Kyber known answers

The four `nistkats_*.json` files are unmodified fixtures from the libcrux-ml-kem 0.0.13 release
tag, commit `764247886d3fdd0868e9f3af5fc8120c2debfd94`. The crates.io archive omits the test
directory. These fixtures contain 100 cases each and use SHA3-256 digests for the keys and
ciphertext, with the full shared secret. The upstream fixtures are distributed under the
[libcrux Apache-2.0 license](LICENSE-libcrux.txt).
[Upstream KAT directory](https://github.com/cryspen/libcrux/tree/764247886d3fdd0868e9f3af5fc8120c2debfd94/libcrux-ml-kem/tests/kats)

`libcrux_incremental_768.json` contains SHA-256 digests captured by running the published
`libcrux-ml-kem = "=0.0.13"` crate with `std`, `incremental` and `mlkem768` enabled. Each
64-byte seed repeats `seedByte` and each 32-byte message repeats `randomnessByte`. The digests
cover `KeyPairBytes::from_seed`, `KeyPairCompressedBytes::from_seed`, the state from
`encapsulate1`, both ciphertext parts and the shared secret. Enabling `simd256` produced
identical fixtures on Windows x64.

The Kyber1024 rejection test also compares with the published crate. It uses a 64-byte seed of
`0x22`, a 32-byte encapsulation input of `0x33` and flips bit 7 of the final ciphertext byte
before calling `kyber1024::decapsulate`.
