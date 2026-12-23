// Copyright 2026 The x509-cert-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// How the time to read and write grows with the input. Each input is made of n copies of one small piece, for n, 2n
// and 4n; a ratio near 2 for each doubling is a time in proportion to the input, and one near 4 would be its square.

use std::hint::black_box;
use std::time::Instant;

use der::{AnyRef, Decode, Encode, ObjectIdentifier};
use spki::SubjectPublicKeyInfoRef;
use x509::{Extension, Name, SubjectAltName};

const RUNS: usize = 21;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(tag);
    let size = content.len();
    if size < 0x80 {
        bytes.push(size as u8);
    } else if size < 0x100 {
        bytes.push(0x81);
        bytes.push(size as u8);
    } else if size < 0x10000 {
        bytes.push(0x82);
        bytes.push((size >> 8) as u8);
        bytes.push(size as u8);
    } else {
        bytes.push(0x83);
        bytes.push((size >> 16) as u8);
        bytes.push((size >> 8) as u8);
        bytes.push(size as u8);
    }
    bytes.extend_from_slice(content);
    bytes
}

fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// Four bytes that grow with i, so that the pieces are apart and in DER's order
fn counter(i: usize) -> Vec<u8> {
    vec![(i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8]
}

// The least time of the runs, in nanoseconds
fn best<F: FnMut()>(mut run: F) -> u64 {
    let mut least = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        run();
        least = least.min(start.elapsed().as_nanos() as u64);
    }
    least
}

// A time in microseconds, with one decimal
fn micros(nanos: u64) -> String {
    format!("{}.{}", nanos / 1000, nanos % 1000 / 100)
}

// How many times longer b took than a, with two decimals
fn ratio(a: u64, b: u64) -> String {
    let r = if a == 0 { 0 } else { b * 100 / a };
    format!("{}.{:02}", r / 100, r % 100)
}

fn row(what: &str, n: usize, bytes: usize, read: &[u64], write: &[u64]) {
    println!(
        "| {} | {} | {} | {} / {} / {} | {}, {} | {} / {} / {} | {}, {} |",
        what, n, bytes, micros(read[0]), micros(read[1]), micros(read[2]), ratio(read[0], read[1]),
        ratio(read[1], read[2]), micros(write[0]), micros(write[1]), micros(write[2]), ratio(write[0], write[1]),
        ratio(write[1], write[2])
    );
}

fn extensions(n: usize) -> Vec<u8> {
    let mut parts = Vec::new();
    for i in 0..n {
        parts.push(tlv(0x30, &join(&[tlv(0x06, &[0x2a, 0x03, 0x04]), tlv(0x04, &counter(i))])));
    }
    tlv(0x30, &join(&parts))
}

fn alt_names(n: usize) -> Vec<u8> {
    let mut parts = Vec::new();
    for i in 0..n {
        let mut host = b"h".to_vec();
        for b in counter(i) {
            host.push(b'a' + (b >> 4));
            host.push(b'a' + (b & 15));
        }
        host.extend_from_slice(b".example.test");
        parts.push(tlv(0x82, &host));
    }
    tlv(0x30, &join(&parts))
}

fn attribute(i: usize) -> Vec<u8> {
    tlv(0x30, &join(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x04, &counter(i))]))
}

/// One RDN, a SET OF n attributes in DER's order
fn one_rdn(n: usize) -> Vec<u8> {
    let mut parts = Vec::new();
    for i in 0..n {
        parts.push(attribute(i));
    }
    tlv(0x30, &tlv(0x31, &join(&parts)))
}

/// n RDNs of one attribute each
fn rdns(n: usize) -> Vec<u8> {
    let mut parts = Vec::new();
    for i in 0..n {
        parts.push(tlv(0x31, &attribute(i)));
    }
    tlv(0x30, &join(&parts))
}

/// An attribute whose value is n SEQUENCEs one inside the other
fn nested(n: usize) -> Vec<u8> {
    let value = nest(n);
    tlv(0x30, &tlv(0x31, &tlv(0x30, &join(&[tlv(0x06, &[0x55, 0x04, 0x03]), value]))))
}

/// An OID of n bytes, each arc 127; one longer than 39 bytes is refused
fn oid(n: usize) -> Vec<u8> {
    let mut arcs = vec![0x2a];
    for _ in 1..n {
        arcs.push(0x7f);
    }
    tlv(0x06, &arcs)
}

/// A SubjectPublicKeyInfo whose algorithm's parameters are n SEQUENCEs one inside the other
fn nested_key(n: usize) -> Vec<u8> {
    let value = nest(n);
    let algorithm = tlv(0x30, &join(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), value]));
    tlv(0x30, &join(&[algorithm, tlv(0x03, &[0x00, 0x04, 0x01])]))
}

/// A SubjectPublicKeyInfo with a key of n bytes
fn long_key(n: usize) -> Vec<u8> {
    let algorithm = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
    let mut bits = vec![0x00];
    for i in 0..n {
        bits.push(i as u8);
    }
    tlv(0x30, &join(&[algorithm, tlv(0x03, &bits)]))
}

/// n SEQUENCEs one inside the other around a NULL, built from the outside in
fn nest(n: usize) -> Vec<u8> {
    let mut sizes = Vec::new();
    let mut size = 2;
    for _ in 0..n {
        sizes.push(size);
        size += if size < 0x80 { 2 } else if size < 0x100 { 3 } else if size < 0x10000 { 4 } else { 5 };
    }
    let mut out = Vec::new();
    for &inner in sizes.iter().rev() {
        out.push(0x30);
        if inner < 0x80 {
            out.push(inner as u8);
        } else if inner < 0x100 {
            out.push(0x81);
            out.push(inner as u8);
        } else if inner < 0x10000 {
            out.push(0x82);
            out.push((inner >> 8) as u8);
            out.push(inner as u8);
        } else {
            out.push(0x83);
            out.push((inner >> 16) as u8);
            out.push((inner >> 8) as u8);
            out.push(inner as u8);
        }
    }
    out.push(0x05);
    out.push(0x00);
    out
}

fn sizes(n: usize) -> [usize; 3] {
    [n, 2 * n, 4 * n]
}

fn main() {
    println!("| Input | n | bytes for n | read n / 2n / 4n, µs | ratios | write n / 2n / 4n, µs | ratios |");
    println!("|:--|--:|--:|--:|--:|--:|--:|");

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(50000) {
        let input = extensions(n);
        read.push(best(|| { black_box(Vec::<Extension>::from_der(black_box(&input)).unwrap()); }));
        let value = Vec::<Extension>::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("extensions in a list", 50000, extensions(50000).len(), &read, &write);

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(50000) {
        let input = alt_names(n);
        read.push(best(|| { black_box(SubjectAltName::from_der(black_box(&input)).unwrap()); }));
        let value = SubjectAltName::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("dNSNames in a SubjectAltName", 50000, alt_names(50000).len(), &read, &write);

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(50000) {
        let input = one_rdn(n);
        read.push(best(|| { black_box(Name::from_der(black_box(&input)).unwrap()); }));
        let value = Name::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("attributes in one RDN, a SET OF in order", 50000, one_rdn(50000).len(), &read, &write);

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(200000) {
        let input = rdns(n);
        read.push(best(|| { black_box(Name::from_der(black_box(&input)).unwrap()); }));
        let value = Name::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("RDNs in a Name", 200000, rdns(200000).len(), &read, &write);

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(200000) {
        let input = nested(n);
        read.push(best(|| { black_box(Name::from_der(black_box(&input)).unwrap()); }));
        let value = Name::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("SEQUENCEs nested in an AnyRef value", 200000, nested(200000).len(), &read, &write);

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(200000) {
        let input = nested_key(n);
        read.push(best(|| { black_box(SubjectPublicKeyInfoRef::from_der(black_box(&input)).unwrap()); }));
        let value = SubjectPublicKeyInfoRef::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("spki: SEQUENCEs nested in the parameters", 200000, nested_key(200000).len(), &read, &write);

    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(1000000) {
        let input = long_key(n);
        read.push(best(|| { black_box(SubjectPublicKeyInfoRef::from_der(black_box(&input)).unwrap()); }));
        let value = SubjectPublicKeyInfoRef::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&value).to_der().unwrap()); }));
    }
    row("spki: bytes of the key", 1000000, long_key(1000000).len(), &read, &write);

    // An OID is at most 39 bytes; a longer one is refused, and the time to refuse it is what grows
    let (mut read, mut write) = (Vec::new(), Vec::new());
    for n in sizes(1000000) {
        let input = oid(n);
        read.push(best(|| { black_box(ObjectIdentifier::from_der(black_box(&input)).is_err()); }));
        let any = AnyRef::from_der(&input).unwrap();
        write.push(best(|| { black_box(black_box(&any).to_der().unwrap()); }));
    }
    row("bytes of an OID (refused past 39; written as AnyRef)", 1000000, oid(1000000).len(), &read, &write);
}
