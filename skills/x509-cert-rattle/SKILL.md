---
name: x509-cert-rattle
description: "Use x509-cert-rattle, the proved X.509 certificate reader and writer for Rattle, after the Rust crate `x509-cert` 0.3.2. Use when Rattle code (.rt files) has to read or write an X.509 certificate or its parts in DER (TBSCertificate, Name, Validity, extensions, BasicConstraints), when porting Rust code that uses `x509-cert`, or when a proof has to say which certificate some bytes stand for. It does not verify certificates. For research only: it has had no audit."
license: GPL-3.0-only
---

# x509-cert-rattle

X.509 certificates in strict DER for Rattle, after the Rust crate `x509-cert` 0.3.2, on top of der-rattle's `der` and
`spki`. Every type has a proved promise: `to_der` writes the encoding that a definition from RFC 5280 gives, and
`from_der` gives `Ok x` exactly when the input is the encoding of `x`. DEFAULT fields are left out, and refused when
written out. Your own proofs can build on that.

## Before you use it

- **Reading a certificate isn't checking it.** Nothing here verifies a signature, builds a chain, looks at the dates,
  matches a name or applies an extension's meaning. Tell the user so if they seem to expect it, and don't describe
  code that only calls `from_der` as validation.
- Nobody has audited the code, and Rattle is a research preview. Say so if the user wants it for production.
- The kind of an error is only tested against the crate, not proved.
- KeyUsage, SubjectAltName, AuthorityKeyIdentifier and the other extensions are missing; their `extn_value` bytes can
  be parsed with `der` by hand.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `x509-cert-rattle`. If there is none, clone
   `https://github.com/jiayaoqijia/x509-cert-rattle.git` beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "x509_cert_rattle")
   local_path_override(module_name = "x509_cert_rattle", path = "../x509-cert-rattle")
   ```

3. Add `"@x509_cert_rattle//x509"`, `"@x509_cert_rattle//der"` and `"@x509_cert_rattle//spki"` to the `deps` of the
   target in `BUILD.bazel`, beside `"@rattle//library/std"`. Don't also depend on another copy of `der`.

[`example`](../../example) builds a certificate, writes it, reads it back and finds its BasicConstraints. Copy from it.

## Call it

```rattle
use der::{Decode, Encode};
use x509::{BasicConstraints, Certificate, Version};

let cert = Certificate::from_der(bytes)?;               // the whole input, or an error
let tbs = &cert.tbs_certificate;
for extension in tbs.extensions.as_ref().unwrap() {     // None when the certificate has no extensions
    if extension.extn_id.as_bytes() == basic_id.as_bytes() {
        let basic = BasicConstraints::from_der(extension.extn_value.as_bytes())?;
    }
}
let again = cert.to_der()?;                             // the same bytes
```

- **Types:** `Certificate { tbs_certificate, signature_algorithm, signature }`, `TbsCertificate` with `version`,
  `serial_number`, `signature`, `issuer`, `validity`, `subject`, `subject_public_key_info`, `issuer_unique_id`,
  `subject_unique_id`, `extensions: Option<Vec<Extension>>`. The fields are public; there are no accessor methods.
- **Names:** `Name` is `Vec<RelativeDistinguishedName>`, each a `SetOfVec<AttributeTypeAndValue { oid, value: AnyRef }>`.
- **Times:** `Validity { not_before, not_after }`, each `Time::Utc(UtcTime)` or `Time::General(GeneralizedTime)`.
- **Extensions:** `Extension { extn_id, critical: bool, extn_value: OctetStringRef }`, `BasicConstraints { ca,
  path_len_constraint: Option<u8> }`, `SubjectKeyIdentifier` (an `OctetStringRef`), `ExtendedKeyUsage`
  (`Vec<ObjectIdentifier>`).
- `ObjectIdentifier` has no `==`: compare `as_bytes()`.
- Most values borrow from the input; only OIDs, `Vec` and `SetOfVec` own memory.

## Prove with it

In a contract, `Rattle.x509.specs` has the definitions: `certificate_encoding`, `tbs_encoding`, `tbs_content`,
`name_encoding`, `validity_encoding`, `extension_encoding`, `extension_content`, `basic_encoding`,
`critical_encoding`, `version_encoding`, with a `_fits` beside each. `Rattle.x509.specs.Lemmas.Defaults` has
`v1_absent`, `false_absent` and `plain_extension`, which say that a DEFAULT takes no bytes.

After `let r = Certificate::from_der(bytes)`, the goal's facts say: with `Ok it`, `fits it` and `bytes ≡ encoding it`,
and every other value with that encoding is `it`; with `Err`, no value fitting has that encoding. Don't unfold `tlv`;
use the lemmas of [`der/specs/Lemmas`](../../der/specs/Lemmas), such as `tlv_parts` and `tlv_some`.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library and der, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
