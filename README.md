<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">x509-cert-rattle</h1>

<p align="center">
  <strong>X.509 certificates in DER, read and written, with each certificate proved to have one encoding</strong>
  <br />
  The Rust crate <a href="https://github.com/RustCrypto/formats/tree/master/x509-cert"><code>x509-cert</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20x509--cert%200.3.2-72%2C000%20cases-blue" alt="tested against x509-cert 0.3.2: 72,000 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/RustCrypto/formats/tree/master/x509-cert"><img src="https://img.shields.io/badge/port%20of-x509--cert-dea584?logo=rust&amp;logoColor=white" alt="port of: x509-cert" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and nobody
> has audited this code for security.

> [!CAUTION]
> **Reading a certificate isn't checking it.** `Certificate::from_der` says which certificate the bytes are, and
> nothing more. It doesn't verify the signature, build or check a chain, look at the dates, match a name, or apply
> what the extensions mean, such as BasicConstraints or KeyUsage. A certificate that this library reads may be forged,
> expired or revoked.

> [!IMPORTANT]
> **Proved:** that every certificate has one encoding. A definition written from RFC 5280 and X.690 says what bytes a
> value has. `to_der` writes exactly those bytes. `from_der` gives `Ok x` exactly when the input is the encoding of
> `x`, and an error for every other input. DEFAULT fields are left out when they have the default, as DER asks, and
> reading refuses them when they are written out: a version of v1, a `critical` of FALSE, a `cA` of FALSE. This holds
> for `Certificate`, `TbsCertificate`, `Version`, `SerialNumber` (at most 21 bytes of content),
> `Validity` with `Time` (UTCTime or GeneralizedTime), `Name` as a SEQUENCE OF `RelativeDistinguishedName`, SETs OF
> `AttributeTypeAndValue` in DER's order, `Extension` and the list of extensions, and the extensions
> `BasicConstraints`, `SubjectKeyIdentifier`, `ExtendedKeyUsage`, `SubjectAltName` and `IssuerAltName` with
> `GeneralName`, `KeyUsage` (a named BIT STRING, so with no zero bits at its end), `AuthorityKeyIdentifier` and
> `AuthorityInfoAccess`. `get_extension` gives the extension of a type when there is exactly one, and an error when
> there are two or more. A lemma says that the bytes under the signature are `to_der` of the `TbsCertificate` that was
> read, and that two certificates with the same bytes are the same. They rest on
> [der-rattle](https://github.com/jiayaoqijia/der-rattle)'s proved `der` and `spki`, which come with this repository.
> Nothing panics, and every loop ends.
> **Only tested:** which kind of error comes back. The proofs say that the input is refused; the kind may differ from
> the crate's, and does in 781 of 33,064 refusals in the tests.
> **Missing:** the extensions CRLDistributionPoints, CertificatePolicies, NameConstraints and the rest of RFC 5280's;
> the GeneralNames x400Address and ediPartyName, which are refused; the owned types and profiles of the crate;
> certificate requests (PKCS #10) and CRLs; the builder that signs; and PEM, which
> [pem-rattle](https://github.com/jiayaoqijia/pem-rattle) reads. The [whole list](#what-is-missing) is below.
> **Limits:** lengths of 32 bits, as in `der`; object identifiers of at most 39 bytes, as in `const-oid`.
> **Timing:** a certificate is public data, and nothing here tries to hide it.
> **Growth:** measured, not proved: for each construct tried, reading and writing take time in proportion to the
> input, about twice as long for twice the input. The [table](#growth) has the ratios.
> **Speed:** faster than the crate in each of the six operations measured, by 1.3 to 3.2 times. The crate's types own
> their bytes and these borrow them, so this isn't like for like.

An X.509 certificate binds a public key to a name, and is how TLS, code signing and S/MIME know whose key is whose.
Its bytes are DER, and the signature is over the DER of the TBSCertificate, so a reader that took two encodings of one
certificate could be made to see two different certificates under one signature. `x509-cert` of RustCrypto is the
crate that reads and writes them in pure Rust. Here its main types come with a proof that what they read and what
they write are one and the same, byte for byte.

```rust
use der::{Decode, Encode, ObjectIdentifier};
use x509::{BasicConstraints, Certificate, GeneralName, SubjectAltName, Version};

let der = certificate.to_der().unwrap();                       // the bytes of RFC 5280's definition
let back = Certificate::from_der(&der).unwrap();               // the one certificate with those bytes
let tbs = &back.tbs_certificate;
let v3 = match tbs.version { Version::V3 => true, _ => false };
let ca = BasicConstraints::from_der(&[0x30, 0x03, 0x01, 0x01, 0xff]).unwrap();  // cA TRUE, no path length
assert!(BasicConstraints::from_der(&[0x30, 0x03, 0x01, 0x01, 0x00]).is_err());  // cA FALSE is the DEFAULT

let san = tbs.get_extension(&ObjectIdentifier::new("2.5.29.17").unwrap()).unwrap().unwrap();  // there once
for name in &SubjectAltName::from_der(san.extn_value.as_bytes()).unwrap() {
    if let GeneralName::DnsName(dns) = name {
        println!("dNSName: {}", core::str::from_utf8(dns.as_bytes()).unwrap());
    }
}
```

| Claim | Basis |
|:--|:--|
| `to_der` writes the encoding that the definition gives, or an error if it would be 2<sup>32</sup> bytes or more | **Proved** |
| `from_der` gives `Ok x` only if the input is the encoding of `x`, and `x` is the only value with that encoding | **Proved** |
| `from_der` gives an error only if the input is the encoding of no value | **Proved** |
| A DEFAULT field with its default value takes no bytes, and is refused when it is written out | **Proved** |
| `get_extension` gives the one extension of a type, `None` if there is none, and an error if there are more | **Proved** |
| The bytes that the signature covers are `to_der` of the `TbsCertificate` that was read | **Proved**, a lemma |
| Nothing panics, every call ends, and nothing reads or writes memory that it shouldn't | **Proved** |
| The signature, the chain and the dates are checked | **No.** Nothing here checks them |
| The kind of each error is the one that the crate gives | **Tested**; it differs in 781 of 33,064 refusals |
| It reads the certificates of the crate's own tests as the crate does, and writes them back alike | **Tested**, 22 certificates and 4,400 damaged copies |
| It reads and writes what the Rust crate does, for every DER input | **Tested**, in 72,422 cases |
| It is faster than the Rust crate, by 1.3 to 3.2 times | **Measured**, on one busy machine |

**Related work.** [safdafang/rattle-x509](https://github.com/safdafang/rattle-x509) reads X.509 v3 certificates in Rattle and
checks Ed25519 chains, [PraxisGrove/rattle-x509](https://github.com/PraxisGrove/rattle-x509) reads PEM and DER and checks
chains by RFC 5280, and [rustls-webpki-rattle](https://github.com/jiayaoqijia/rustls-webpki-rattle) matches DNS names. This
library has the types of `x509-cert`, reads and writes them, and proves that each certificate has one encoding. It checks
no signature and no chain.

The Rust crate is widely used. On 23 December 2026, crates.io counted 85.7 million downloads of `x509-cert`.

## Features

- **One encoding per certificate, proved.** Each type has a definition of its encoding in
  [`x509/specs`](x509/specs/Lib.antt), written from the ASN.1 of RFC 5280 and with no word about readers or buffers.
  Every reader is proved to accept exactly those bytes.
- **The whole certificate:** `Certificate` with its `TbsCertificate`, signature algorithm and signature;
  `TbsCertificate` with its ten fields, the optional ones included: the version under `[0] EXPLICIT`, the unique IDs
  under `[1]` and `[2] IMPLICIT`, the extensions under `[3] EXPLICIT`.
- **DEFAULT as DER asks.** v1, a `critical` of FALSE and a `cA` of FALSE aren't written, and reading one that is
  written out is an error, `Noncanonical`.
- **Names:** `Name` as an RDNSequence, each `RelativeDistinguishedName` a SET OF `AttributeTypeAndValue` in DER's order,
  with values of any tag.
- **Times:** `Validity` with two `Time`s, each a UTCTime or a GeneralizedTime, as `der` checks them.
- **Extensions:** `Extension` with its OID, `critical` and value, the list of them, and to read the values
  `BasicConstraints`, `SubjectKeyIdentifier`, `ExtendedKeyUsage`, `KeyUsage`, `AuthorityKeyIdentifier`, and
  `SubjectAltName`, `IssuerAltName` and `AuthorityInfoAccessSyntax` with their `GeneralName`s.
- **GeneralName,** the name that HTTPS matches a host against: otherName, rfc822Name, dNSName, directoryName, URI,
  iPAddress and registeredID, each under its own tag, IMPLICIT or, for directoryName, EXPLICIT. The IA5 strings are
  checked to be IA5. A dNSName comes as it stands in the certificate, NUL bytes and wildcards included: matching it
  against a host is up to you, and [rustls-webpki-rattle](https://github.com/jiayaoqijia/rustls-webpki-rattle) has a
  proved comparison.
- **KeyUsage** as a named BIT STRING: DER leaves no zero bit at its end, so `03 02 07 80` is digitalSignature and
  `03 02 00 80` is refused. `contains(KeyUsage::KEY_CERT_SIGN)` asks for one bit.
- **One extension of a type:** `TbsCertificate::get_extension(oid)` is `None`, the one extension, or an error when
  the OID is there twice, which RFC 5280 forbids.
- **Theorems for your proofs,** in [`x509/specs/Lemmas`](x509/specs/Lemmas): that two certificates with the same
  bytes are equal, that the TBSCertificate's bytes are inside the certificate's as they are, that v1 and FALSE take no
  bytes, and what an extension that isn't critical is made of. The [example](example) uses them to show that what a
  signature covers is the `TbsCertificate` that was read.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3, [Bazelisk](https://bazel.build/install/bazelisk) installed as `bazel`,
and [rustup](https://rustup.rs). Rattle has no package manager and no binary release, so the first lines build its
compiler from source. That takes four to six hours, needs 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository, beside it
git clone https://github.com/jiayaoqijia/x509-cert-rattle.git
cd x509-cert-rattle

# Check every proof, and run the example
bazel build //...
bazel run //example

# Write what the Rust crate gives for 72,000 values, damaged encodings and the certificates of its own tests.
# This needs only Rust.
(cd tests/oracle && cargo run --release -q -- ../../build/vectors/vectors.txt 2000)

# Compare the proved program with it
bazel run //tests/vector_test -- $PWD/build/vectors/vectors.txt
```

The first build also checks the proofs of Rattle's standard library, which took about a quarter of an hour on 8 cores.
The proofs of `der` take about ten minutes more, and those of `x509` about fifteen.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "x509_cert_rattle")
local_path_override(module_name = "x509_cert_rattle", path = "../x509-cert-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@x509_cert_rattle//der",
        "@x509_cert_rattle//spki",
        "@x509_cert_rattle//x509",
    ],
    o3 = True,
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on the
definitions in [`x509/specs/Lib.antt`](x509/specs/Lib.antt), on top of those of `der` and `spki`, shortened here:

```
certificate c   = tlv SEQUENCE (tbs c.tbs_certificate ++ algorithm c.signature_algorithm ++ bit_string c.signature)

tbs t           = tlv SEQUENCE (version t.version ++ integer t.serial_number ++ algorithm t.signature
                                ++ name t.issuer ++ validity t.validity ++ name t.subject
                                ++ spki t.subject_public_key_info
                                ++ optional (implicit 1 bit_string) t.issuer_unique_id
                                ++ optional (implicit 2 bit_string) t.subject_unique_id
                                ++ optional (explicit 3 extensions) t.extensions)

version V1      = []                                -- the DEFAULT isn't written
version V2      = explicit 0 (integer 1)            version V3 = explicit 0 (integer 2)
serial s        = an INTEGER of minimal bytes, at most 21 of them
validity v      = tlv SEQUENCE (time v.not_before ++ time v.not_after)    -- time: UTCTime or GeneralizedTime
name n          = tlv SEQUENCE (all_of rdn n)       rdn = tlv SET (all_of atv items), sorted in DER's order
atv a           = tlv SEQUENCE (oid a.oid ++ any a.value)

extensions es   = tlv SEQUENCE (all_of extension es)
extension e     = tlv SEQUENCE (oid e.extn_id ++ critical e.critical ++ octets e.extn_value)
critical true   = 01 01 FF                          critical false = []
basic b         = tlv SEQUENCE (critical b.ca ++ optional integer b.path_len_constraint)

general_name g  = tlv (tag g) (content g)
  tag: otherName [0] constructed, rfc822Name [1], dNSName [2], directoryName [4] constructed, URI [6],
       iPAddress [7], registeredID [8]; the content is the IMPLICIT value, or for directoryName the Name
alt_names ns    = tlv SEQUENCE (all_of general_name ns)
key_usage k     = bit_string k.bits, where the last named bit is 1    -- 03 02 05 a0: bits 0 and 2
aki a           = tlv SEQUENCE (optional (implicit 0 octets) a.key_identifier
                                ++ optional (implicit 1 alt_names) a.authority_cert_issuer
                                ++ optional (implicit 2 integer) a.authority_cert_serial_number)
access d        = tlv SEQUENCE (oid d.access_method ++ general_name d.access_location)
```

Each type says which values it has (`fits`) and what bytes each has (`encoding`). The contracts are those of der's
traits `Encode` and `Decode`, and every type's implementation here is proved against them:

```rust
pub trait Decode<'a>: Encode + Drop {
    ghost fits: { Self → Type 0 };

    final fn from_der(bytes: &'a [u8]) -> Result<Self>
        ensures found { (it : _) → result ≡ Ok it → Self-Decode.fits it × (bytes.now ≡ Self-Encode.encoding it) }
        ensures only {
            (it : _) → result ≡ Ok it → (other : _) → Self-Decode.fits other → bytes.now ≡ Self-Encode.encoding other → it ≡ other
        }
        ensures missing {
            (error : _) → result ≡ Err error → (it : _) → Self-Decode.fits it → bytes.now ≢ Self-Encode.encoding it
        };
}

pub trait Encode {
    ghost encoding: { Self → List ℕ };

    final fn to_der(&self) -> Result<Vec<u8>>
        ensures ok { (it : _) → result ≡ Ok it → (it ≡ Self-Encode.encoding self.now) × (length it < 2 ^ 32) }
        ensures error { (error : _) → result ≡ Err error → 2 ^ 32 ≤ length (Self-Encode.encoding self.now) };
}
```

The optional and DEFAULT fields are read by functions of their own, whose contracts have the same three clauses
found, only and missing as `decode`: the field is absent exactly when the next bytes don't begin with its tag, and then
the reader doesn't move.

```mermaid
flowchart LR
    src["<b>x509/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>x509/specs</b><br/>the encodings, from RFC 5280"] --> rattle
    der["<b>der, spki</b><br/>proved, from der-rattle"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>x509/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `Certificate`, `TbsCertificate`: `from_der`, `decode`, `to_der`, `encode`, `encoded_len` | Found, only and missing, for RFC 5280's definition; the bytes of the definition, and their length |
| `Version` (read and written inside `TbsCertificate`) | v1 is absent; v2 and v3 are `[0] EXPLICIT INTEGER`; an explicit 0 is refused, and so is any other number (which error comes back is only tested) |
| `SerialNumber` | A minimal INTEGER of at most 21 bytes; a longer one is refused |
| `Validity`, `Time` | Two times, each a valid UTCTime or GeneralizedTime; a `Time` is UTCTime exactly when that tag begins it |
| `Name`, `RelativeDistinguishedName`, `AttributeTypeAndValue` | A SEQUENCE OF SETs OF pairs; a SET out of DER's order is refused |
| `Extension`, `Vec<Extension>` | `critical` is absent exactly when it is FALSE; an explicit FALSE is refused |
| `BasicConstraints` | The same for `cA`; `pathLenConstraint` an optional INTEGER below 256 |
| `SubjectKeyIdentifier`, `ExtendedKeyUsage` | As der's OCTET STRING and SEQUENCE OF OBJECT IDENTIFIER |
| `GeneralName`, `SubjectAltName`, `IssuerAltName`, `OtherName` | Seven kinds, each under its tag; x400Address, ediPartyName and every other tag refused as `TagUnexpected` |
| `KeyUsage`: `from_der`, `to_der`, `contains` | A BIT STRING of at most 9 bits whose last bit is 1, or empty; `contains(i)` is bit `i` |
| `AuthorityKeyIdentifier` | Three optional fields, each present exactly when its tag `[0]`, `[1]` or `[2]` is next |
| `AuthorityInfoAccessSyntax`, `AccessDescription` | A SEQUENCE OF pairs of an OID and a `GeneralName` |
| `TbsCertificate::get_extension` | `Ok(None)` if no extension has the OID, `Ok(Some(e))` if `e` is the only one, an error if two or more have it |
| Lemmas `certificate_unique`, `tbs_inside` | Equal bytes are equal certificates; the certificate's bytes hold `to_der` of its TBSCertificate |

After an error the reader is where it was. Nothing panics, and every call ends. No function here calls itself, and what
a reader allocates is at most the length of its input; that holds by how the code is written, and isn't a claim of the
proofs.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: about 250 lines in [`x509/specs`](x509/specs/Lib.antt), and those of
  [`der/specs`](der/specs) and [`spki/specs`](spki/specs/Lib.antt) below them. If a definition said something that
  RFC 5280 doesn't, the proofs would hold and the encoding would be wrong. The oracle's 72,422 cases and the crate's
  22 certificates are what speak for them.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how long a call takes, which kind of error comes back, or whether a certificate is
genuine. A program can still end because it has no stack or heap left.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones:

| Part | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `x509` | 899 | 480 | 2,484 |
| `der`, from der-rattle | 2,811 | 945 | 2,155 |
| `spki`, from der-rattle | 106 | 62 | 260 |

Most of the work was in the optional and DEFAULT fields. `der`'s `decode_optional` says that the field is absent when
its tag isn't next, but a field that follows it needs more: that the bytes it reads aren't the start of the one before.
So each such field is read by a function that looks at the tag itself, with a contract that says so, and the proof of
the next field rules out each tag that could have come first. The TBSCertificate has ten fields, three of them
optional, so its proof follows the reader through 10 steps and the lengths through 9 sums; a small script writes that
part. The lemma that no two certificates have the same content is built from those of the fields, one after the other.

The extensions came after. A `GeneralName` is a CHOICE of seven tags, so its reader looks at the tag once, and the
proof that no other kind could have those bytes goes through the tag's number and its constructed bit. KeyUsage's
definition had to say what DER asks of a named BIT STRING, that no zero bit ends it, and `contains` is proved against
that definition. `get_extension` is a loop over the list with an invariant that the extensions of the OID so far are
the one found, if any.

## Design

**A struct is its fields, one after the other.** Each type is read with `SequenceRef` and a reader over its content,
field by field, and ends with `finish`, so that a byte after the last field is an error. Writing computes the length
first and allocates once.

**DEFAULT is checked where it is read.** A `critical` or a `cA` is read only when a BOOLEAN tag is next, and an
explicit FALSE is an error; a version is read only when `[0]` is next, and an explicit v1 is an error.

**Values that borrow.** The OIDs are owned, as in `der`; everything else, the serial number, the attribute values,
the keys, the signature and the extension values, is a slice of the input.

**A `Time` is a choice of two tags.** It is UTCTime when that tag is next, and otherwise GeneralizedTime or an error.
The profile of RFC 5280 that says which to use for which year is up to the writer, and isn't checked here.

## API

| Part | Available |
|:--|:--|
| Certificate | `Certificate` (`tbs_certificate`, `signature_algorithm`, `signature`), `TbsCertificate` (all ten fields) |
| Fields | `Version` (`V1`, `V2`, `V3`), `SerialNumber` (`value`), `Validity` (`not_before`, `not_after`), `Time` (`Utc`, `General`) |
| Names | `Name`, `RelativeDistinguishedName`, `AttributeTypeAndValue` (`oid`, `value`) |
| Extensions | `Extension` (`extn_id`, `critical`, `extn_value`), `TbsCertificate::get_extension`, `BasicConstraints` (`ca`, `path_len_constraint`), `SubjectKeyIdentifier`, `ExtendedKeyUsage`, `KeyUsage` (`bits`, `contains`, `DIGITAL_SIGNATURE` to `DECIPHER_ONLY`), `AuthorityKeyIdentifier` (`key_identifier`, `authority_cert_issuer`, `authority_cert_serial_number`), `AuthorityInfoAccessSyntax`, `AccessDescription` (`access_method`, `access_location`) |
| Names in extensions | `GeneralName` (`OtherName`, `Rfc822Name`, `DnsName`, `DirectoryName`, `UniformResourceIdentifier`, `IpAddress`, `RegisteredId`), `GeneralNames`, `SubjectAltName`, `IssuerAltName`, `OtherName` (`type_id`, `value`) |
| Traits | `Decode` (`decode`, `from_der`), `Encode` (`encode`, `encoded_len`, `to_der`), from `der` |
| Below | everything of `der` and `spki`, as in [der-rattle](https://github.com/jiayaoqijia/der-rattle#api) |

### What is missing

- The extensions CRLDistributionPoints, CertificatePolicies, PolicyMappings, NameConstraints, PolicyConstraints,
  InhibitAnyPolicy, SubjectDirectoryAttributes and the others of `x509_cert::ext::pkix` that aren't listed above.
  Their values can be read as `extn_value` bytes, and parsed with `der`.
- The GeneralNames x400Address and ediPartyName.
- What the extensions mean: nothing here matches a host name against a dNSName or applies a KeyUsage. A dNSName is
  given as it stands in the certificate, NUL bytes and wildcards such as `*.example.test` included, and comparing it
  with a host is up to the caller; [rustls-webpki-rattle](https://github.com/jiayaoqijia/rustls-webpki-rattle) has a
  proved comparison.
- The owned types and the profiles (`Rfc5280`, `Raw`) of the crate, and its accessor methods; here the fields are
  public.
- Certificate requests (PKCS #10), CRLs, the `builder` that signs, `load_pem_chain`, and `hash`.
- The name helpers: `Name` from a string, `DirectoryString`, and typed attributes.
- PEM. [pem-rattle](https://github.com/jiayaoqijia/pem-rattle) reads it, proved, and the bytes that it gives go into
  `from_der` here. It takes one block with CRLF line endings and lines of 64 characters.
- Checking a certificate in any way. See the box at the top.

### What is different

- `SerialNumber` holds an `IntRef`, a slice of the input. Its length is checked to be at most 21 bytes when read, and
  it isn't rewritten.
- `Time` writes the tag that it was given, and doesn't choose UTCTime or GeneralizedTime by the year.
- There is no `Profile` parameter. The types behave as one profile, the strict one.
- Every input that isn't DER is refused, DEFAULT fields written out included.
- A `GeneralName` of the kinds x400Address and ediPartyName is refused, as an error `TagUnexpected`.
- `KeyUsage` holds its BIT STRING and has `contains(bit)`, where the crate has a set of flags.
- `get_extension` gives the `Extension`, and the caller reads its value with the type's `from_der`; the crate's `get`
  reads it too.

## Use it with an AI model

[`skills/x509-cert-rattle`](skills/x509-cert-rattle/SKILL.md) is a skill for Claude Code and other tools that read
[Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/x509-cert-rattle
/plugin install x509-cert-rattle@x509-cert-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
mkdir -p ~/.claude/skills
cp -r skills/x509-cert-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Read a certificate, find its BasicConstraints extension, and prove that the `cA` you report is the one whose
> encoding is in the certificate.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`x509/src`](x509/src) | The code, with its contracts |
| [`x509/specs`](x509/specs) | The encodings of the types, and the [theorems for users](x509/specs/Lemmas) |
| [`x509/proofs`](x509/proofs) | The proofs |
| [`der`](der), [`spki`](spki) | DER and SubjectPublicKeyInfo, with their specs and proofs, from der-rattle |
| [`example`](example) | A certificate built, written and read back, and some encodings that DER refuses |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes what the Rust crate gives |
| [`tests/vector_test`](tests/vector_test) | The proved program that compares |
| [`bench`](bench) | The benchmarks, here and in Rust |
| [`bench/growth`](bench/growth) | How the time grows with the input |
| [`licenses`](licenses) | The licenses of `x509-cert`, `der`, `const-oid` and `spki` |

## Tests

The [oracle](tests/oracle/src/main.rs) takes 17 types, from `AttributeTypeAndValue` to `Certificate`, and for each it
writes 2,000 random values with the Rust crate `x509-cert` 0.3.2, and 2,000 encodings damaged: a byte changed, cut off,
added or removed, a length in the long form, a tag changed, a DEFAULT written out. It also reads the 22 certificates
of the crate's own tests that are DER, from the copy that `cargo` fetched, and 200 damaged copies of each. An input that
isn't DER is marked so. The proved program reads each input and compares: a value has to come back with the same
bytes, and a refused input has to be refused.

72,422 cases: 39,358 values read and written alike, 22 of them whole certificates from the crate's tests, and 33,064
inputs refused, 781 of them with another kind of error than the crate's. None fails.

<details>
<summary><b>Planted bugs</b></summary>

A contract that is too weak can still be proved. So bugs were planted in the proved code, one at a time, and the build
had to refuse each. All 18 were refused. The 15 in the table count: each was refused, with every answer written by
hand left in place, by a goal of a contract left open, or by a proof that fails over values. After each, the
originals were restored.

| Planted bug | Refused at |
|---|---|
| AttributeTypeAndValue: the OID counted twice in the length | the result of `value_len` |
| Time: a GeneralizedTime read as a UTCTime | the clauses of `decode` for `Time`, over the tag |
| `write_critical`: TRUE written as 00 | the result of `write_critical`, over the byte |
| `read_version`: 1 read as v3 | the clauses found and only of `read_version` |
| `read_version`: v1 written out is taken | the clause found of `read_version` |
| SerialNumber: 22 bytes taken | the clauses of `decode` for `SerialNumber` |
| `read_bits`: the unique ID's tag looked for as constructed | the clause missing of `read_bits`, over the tag |
| `read_extensions`: the extensions looked for under `[2]` | the clause missing of `read_extensions`, over the tag |
| TbsCertificate: the subject written for the issuer | the result of `encode_value`, over the field |
| TbsCertificate: the issuer counted for the subject in the length | the result of `value_len`, over a length |
| Certificate: every input refused | the clauses of `decode` for `Certificate` |
| Certificate: the algorithm written for the signature | the result of `encode_value`, over a tag |
| `read_small`: the BOOLEAN tag looked for | the clauses only and missing of `read_small` |
| `read_default_false`: FALSE written out is taken | the clause found of `read_default_false` |
| `small_len`: one byte for no path length | the clause ok of `small_len` |

Three were refused only because an answer written by hand no longer fitted the changed code, so they don't count:
bytes after the last field allowed, in `Validity` and in `Certificate`, and an explicit FALSE allowed in `Extension`.

For the extensions, 36 more were planted, and all were refused. The 24 below count; the always-wrong one is the
KeyUsage reader that refuses every input.

| Planted bug | Refused at |
|---|---|
| `kind_of`: `[5]` taken for directoryName | the result of `kind_of` |
| `kind`: a universal tag taken for otherName | the result of `kind` |
| GeneralName: a dNSName written under `[1]` | the clauses of `encode` for `GeneralName` |
| GeneralName: an iPAddress counted as EXPLICIT | the clause ok of `encoded_len` for `GeneralName` |
| OtherName: the value written under `[1]` | the result of `encode_value`, over the tag byte |
| OtherName: the value looked for under `[1]` | the clauses of `decode_value` for `OtherName` |
| `named`: decipherOnly read from a zero byte | the result of `named` |
| `named`: a zero last bit allowed | the result of `named` |
| KeyUsage: the bits counted from the low end in `contains` | the result of `contains` |
| KeyUsage: zero bits at the end allowed | the clauses of `decode` for `KeyUsage` |
| KeyUsage: every input refused | the clauses of `decode` for `KeyUsage` |
| `same_id`: equal identifiers taken as different | the result of `same_id` |
| `get_extension`: a second extension of the type allowed | the invariant of its loop |
| `get_extension`: the extension found forgotten | the invariant of its loop |
| `read_implicit`: the tag looked for with the other form | the clause missing of `read_implicit` |
| `read_names`: the tag looked for as primitive | the clause missing of `read_names` |
| SerialNumber under a tag: 22 bytes allowed | the clauses of `decode_value` for `SerialNumber` |
| AuthorityKeyIdentifier: the issuer written under `[2]` | the result of `encode_value`, over the tag number |
| AuthorityKeyIdentifier: the key identifier counted for the serial number | the result of `value_len` |
| AuthorityKeyIdentifier: the key identifier looked for under `[1]` | the clauses of `decode` when the key identifier or the issuer is refused |
| AuthorityKeyIdentifier: the issuer looked for under `[2]` | the clauses of `decode` when the issuer is refused |
| AccessDescription: the method counted for the location | the result of `value_len` |

Ten were refused only because an answer written by hand no longer fitted, and one because a goal was renamed, so
they don't count; one, a URI counted under `[7]`, has the same length as under `[6]` and is no bug.

</details>

## Benchmarks

One call, and the lower the better. `Rust` is `x509-cert` 0.3.2 and `der` 0.8.3 compiled by rustc 1.97 with LTO.
Rattle always assumes a processor with AVX2, and the last column lets rustc assume it too.

| Operation | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| `Certificate::from_der`, 600 bytes | 1.35 µs | 3.28 µs | 3.21 µs |
| `Certificate::to_der`, the same | 1.09 µs | 1.46 µs | 1.46 µs |
| `Name::from_der`, three RDNs | 257 ns | 596 ns | 628 ns |
| `Validity::from_der` | 102 ns | 238 ns | 239 ns |
| `Extension::from_der`, BasicConstraints | 55.3 ns | 177 ns | 180 ns |
| `BasicConstraints::from_der` | 36.8 ns | 84.6 ns | 90.7 ns |

Measured on an Intel Xeon at 2.2 GHz with 32 cores, while other programs kept it busy, so the numbers vary from run to
run. Each is the least of 3 runs, all in one session. The certificate is one of 600 bytes with an RSA-sized signature and four extensions, made up for the benchmark.
The crate's `Certificate` owns its parts and copies them when it reads, and this one borrows them from the input, so
part of the difference is that and not the code.

`cargo run --release --manifest-path bench/rust/Cargo.toml` and `bazel run //bench` time the same operations.

### Growth

A certificate comes from strangers, so the time to read one should grow with its length and no faster. Each input
below is n copies of one small piece, read and written at n, 2n and 4n. The ratios are those of each doubling: near 2
is a time in proportion to the input, and near 4 would be its square. None is above 2.22. `bazel run //bench/growth`
prints the table, and the pkcs8 rows come from the same program built in
[der-rattle](https://github.com/jiayaoqijia/der-rattle/tree/af9d8a0), where `pkcs8` is.

| Input | n | bytes for n | read n / 2n / 4n, µs | ratios | write n / 2n / 4n, µs | ratios |
|:--|--:|--:|--:|--:|--:|--:|
| extensions in a list | 50,000 | 650,005 | 2,562 / 5,210 / 11,133 | 2.03, 2.13 | 1,085 / 2,380 / 4,861 | 2.19, 2.04 |
| dNSNames in a SubjectAltName | 50,000 | 1,200,005 | 2,006 / 4,299 / 8,308 | 2.14, 1.93 | 1,357 / 2,877 / 6,249 | 2.12, 2.17 |
| attributes in one RDN, a SET OF in DER's order | 50,000 | 650,010 | 3,549 / 6,764 / 14,656 | 1.90, 2.16 | 2,771 / 5,065 / 11,262 | 1.82, 2.22 |
| RDNs in a Name | 200,000 | 3,000,005 | 28,917 / 59,668 / 123,992 | 2.06, 2.07 | 23,697 / 48,896 / 98,548 | 2.06, 2.01 |
| SEQUENCEs nested in an attribute's `AnyRef` value | 200,000 | 983,427 | 0.1 / 0.1 / 0.1 | 1.02, 1.01 | 73 / 158 / 338 | 2.16, 2.13 |
| spki: SEQUENCEs nested in the parameters | 200,000 | 983,431 | 0.1 / 0.1 / 0.1 | 1.03, 1.03 | 75 / 158 / 338 | 2.12, 2.13 |
| spki: bytes of the key | 1,000,000 | 1,000,018 | 0.0 / 0.0 / 0.1 | 1.00, 1.05 | 79 / 161 / 336 | 2.03, 2.08 |
| der: bytes of an OID, refused past 39; written as `AnyRef` | 1,000,000 | 1,000,005 | 0.0 / 0.0 / 0.0 | 0.85, 1.02 | 77 / 159 / 334 | 2.06, 2.09 |
| pkcs8: bytes of the private key | 1,000,000 | 1,000,020 | 0.1 / 0.1 / 0.1 | 0.99, 1.01 | 79 / 160 / 335 | 2.01, 2.09 |
| pkcs8: SEQUENCEs nested in the parameters | 200,000 | 983,433 | 0.1 / 0.1 / 0.1 | 1.05, 0.95 | 76 / 160 / 335 | 2.09, 2.09 |

An `AnyRef`, a key and the bytes of a refused OID are read without looking inside, so reading them takes the same time
at every length, and writing them is a copy. A SET OF is checked to be in DER's order by comparing each element with
the one before it, so that is in proportion too. Each time is the least of 21 runs, on the busy machine of the table
above. A second run, in a fresh clone, gave ratios from 1.00 to 2.18 but for one pair, writing dNSNames, at 3.82 and
then 1.26: 4.83 for four times the input, so the load of the machine and not the code.

## FAQ

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Does it check that a certificate is valid?

No. It reads and writes the bytes, and proves that they stand for one certificate. Verifying the signature with the
issuer's key, building a chain to a root you trust, checking the dates against the clock, matching the name, and
applying what BasicConstraints, KeyUsage and the other extensions say are all left to the program that uses it.

### What does "one encoding" buy me?

A signature covers the DER of the TBSCertificate. If a reader took two encodings of one certificate, two programs could
see two certificates under one signature, or one program could see the same certificate as two. Here every input
stands for at most one certificate, and writing it back gives the same bytes.

### Is the kind of error proved?

No. The proofs say when there is an error, and that there is no value then. Which kind of error comes back is tested
against the crate, and differs in 781 of 33,064 refusals.

### How do I read a certificate file?

Most such files are PEM: base64 between `-----BEGIN CERTIFICATE-----` and `-----END CERTIFICATE-----`.
[pem-rattle](https://github.com/jiayaoqijia/pem-rattle) reads that text form and gives the bytes, and those go into
`Certificate::from_der` here. A `.der` or `.cer` file is DER already and goes in as it is.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `x509-cert` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //x509:x509.dev` is faster than a build and lists the goals
that are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/x509-cert-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does. RustSec
lists no advisory for the Rust crate.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

x509-cert-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study,
change and share it. If you distribute a program that contains it, that program has to be under a compatible license,
with its source.

The interface follows [`x509-cert`](https://github.com/RustCrypto/formats/tree/master/x509-cert) by the RustCrypto
Developers, which is under the [Apache License 2.0](licenses/x509-cert/LICENSE-APACHE) or the
[MIT license](licenses/x509-cert/LICENSE-MIT). Its authors have no part in this port. The definitions follow RFC 5280
and ITU-T X.690. `der` and `spki` come from [der-rattle](https://github.com/jiayaoqijia/der-rattle).
[THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
