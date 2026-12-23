# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## der-rattle

[der-rattle](https://github.com/jiayaoqijia/der-rattle/tree/af9d8a05fcf2c69ccd9d4b5bb77e43b7cd9e6b1f) at commit
`af9d8a05fcf2c69ccd9d4b5bb77e43b7cd9e6b1f`, by the same author, under GPL-3.0. Rattle has no package manager, so the
packages are copied with their proofs, as they are.

| Files here | From there | Changes |
|:--|:--|:--|
| `der/` | `der/` | None |
| `spki/` | `spki/` | None |
| `.bazelrc`, `.bazelversion`, `.gitattributes`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/`, `docs/logo.svg` | the same | Adapted |
| `tests/vector_test/src/main.rs`, `tests/vector_test/proofs/Lib.antt`, `bench/proofs/Lib.antt` | the same | Adapted to the types here |

der-rattle's own sources, and the terms of the crates `der`, `const-oid` and `spki` that it follows, are in its
[THIRD_PARTY.md](https://github.com/jiayaoqijia/der-rattle/blob/af9d8a05fcf2c69ccd9d4b5bb77e43b7cd9e6b1f/THIRD_PARTY.md); their licenses are in [`licenses/der`](licenses/der),
[`licenses/const-oid`](licenses/const-oid) and [`licenses/spki`](licenses/spki).

## The Rust crate `x509-cert`

[`x509-cert`](https://github.com/RustCrypto/formats/tree/master/x509-cert) 0.3.2 is by the RustCrypto Developers,
under the [Apache License 2.0](licenses/x509-cert/LICENSE-APACHE) or the [MIT license](licenses/x509-cert/LICENSE-MIT),
as you choose. It has no NOTICE file.

| Files | Follow |
|:--|:--|
| `x509/src/lib.rt` | The names and fields of `Certificate`, `TbsCertificate`, `Version`, `SerialNumber`, `Validity`, `Time`, `Name`, `RelativeDistinguishedName`, `AttributeTypeAndValue`, `Extension`, `BasicConstraints`, `SubjectKeyIdentifier` and `ExtendedKeyUsage` |

The code is new. `tests/oracle` and `bench/rust` depend on the crate, and `cargo` downloads it. No copy of it is in this
repository. The oracle reads the certificates of the crate's tests from the copy that `cargo` fetched, and none of
them is in this repository either.

## RFC 5280 and X.690

The definitions in `x509/specs` follow the ASN.1 of Certificate, TBSCertificate, Name, Validity, Extension and
BasicConstraints in RFC 5280, and DER as ITU-T Recommendation X.690 gives it. Nothing is copied from them.
