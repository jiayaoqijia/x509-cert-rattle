# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Every certificate has one encoding.** [`x509/specs`](x509/specs/Lib.antt) defines, for each type, which values it
has (`fits`) and the bytes of each (`encoding`), from the ASN.1 of RFC 5280 and on top of the definitions of
[`der/specs`](der/specs) and [`spki/specs`](spki/specs/Lib.antt). Each type implements der's traits `Encode` and
`Decode`, whose contracts say:

- `encode` appends the value's encoding, and `to_der` gives it, or an error if it would be 2<sup>32</sup> bytes or
  more. `encoded_len` gives its length.
- `decode` and `from_der` give `Ok x` only if the input begins with (for `from_der`: is) the encoding of `x`, and no
  other value's encoding begins it. They give an error only if no value's encoding begins it. After an error, the
  reader is where it was.
- So no two values have one encoding, and each input stands for at most one value.

This holds for `Certificate`, `TbsCertificate`, `SerialNumber`, `Validity`, `Time`, `Name` and its
`RelativeDistinguishedName` and `AttributeTypeAndValue`, `Extension`, `Vec<Extension>`, `BasicConstraints`,
`SubjectKeyIdentifier` and `ExtendedKeyUsage`; and for `Version` inside `TbsCertificate`.

**DEFAULT fields.** A version of v1, a `critical` of FALSE and a `cA` of FALSE have no bytes, and an input that writes
them out is the encoding of no value, so it is refused.

**Nothing panics, and everything ends.**

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate here has an `unsafe` block, calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| **Is the certificate genuine, current, or allowed to do what it says?** | **Nothing.** Reading isn't checking: no signature, no chain, no dates, no names, no meaning of extensions |
| **Which kind of error comes back?** | **Only tested.** The proofs say when there is an error and that no value fits then, not which `ErrorKind`. In the tests it differs from the crate's in 79 of 22,468 refusals |
| Do the definitions say what RFC 5280 and X.690 say? | Read them; about 150 lines here, and those of `der` and `spki`. The oracle's 52,422 cases agree with the Rust crate, and so do the 22 certificates of its tests |
| Does it behave as the Rust crate does? | 52,422 cases: 29,954 values read and written alike, 22,468 inputs refused. Every input that isn't DER is refused |
| Is memory bounded by the input? | **Written so.** No function calls itself, and a reader allocates at most the length of its input. Not a claim of the proofs |
| Does a call take the same time for every input? | **Not tried.** A certificate is public data |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions**, about 150 lines in [`x509/specs`](x509/specs), and those of `der` and `spki` below them.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions** of what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
