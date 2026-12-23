# Security

**Don't use this in production.** It is a research project, nobody has audited it, and only the newest commit on `main`
gets fixes.

## Report a bug

Please report security bugs [privately on GitHub](https://github.com/jiayaoqijia/x509-cert-rattle/security/advisories/new),
and not in a public issue. Say which commit you used, and give the input or the code that shows the bug.

These count as security bugs:

- Undefined behaviour in a program that Rattle has verified, such as a read outside an array.
- A result that breaks a function's contract.
- A value that differs from that of the Rust crates `x509-cert` 0.3.2 or `der` 0.8.3 for an input that is
  DER, if the [README](README.md#what-is-different) doesn't name it.
- An input that this library reads although it isn't DER, or a value that it writes with other bytes than DER's.
- A contract that is proved but says the wrong thing or too little, or a proof that rests on an axiom.
- A definition that doesn't say what X.690 or RFC 5280 says.

These are known, so they need no report:

- The kind of an error can differ from the crate's; the [tests](README.md#tests) count where.
- Nothing here tries to take the same time for every input. DER is for public data.
- A program can end because it has no stack or heap left.
- Reading a certificate doesn't check it: not its signature, its chain, its dates or its extensions' meaning.

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
