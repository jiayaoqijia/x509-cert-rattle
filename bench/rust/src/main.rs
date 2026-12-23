// Copyright 2026 The x509-cert-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times reading and writing a certificate and some of its parts with the Rust crate. bench/src/times.rs has the same
// with this library.

use std::hint::black_box;
use std::time::Instant;

use der::{Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::time::Validity;
use x509_cert::Certificate;

const COUNT: usize = 1000;
const RUNS: usize = 51;

// The least time of all runs, for one call.
fn report<F: FnMut()>(name: &str, mut all: F) {
    let mut best = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        all();
        best = best.min(start.elapsed().as_nanos() as u64);
    }
    let nanos = best * 100 / COUNT as u64;
    println!("{:<44} {:>6}.{:02} ns", name, nanos / 100, nanos % 100);
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(tag);
    let size = content.len();
    if size < 0x80 {
        bytes.push(size as u8);
    } else if size < 0x100 {
        bytes.push(0x81);
        bytes.push(size as u8);
    } else {
        bytes.push(0x82);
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

fn name(common: &[u8]) -> Vec<u8> {
    let cn = tlv(0x30, &join(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, common)]));
    let o = tlv(0x30, &join(&[tlv(0x06, &[0x55, 0x04, 0x0a]), tlv(0x13, b"Example Org")]));
    let c = tlv(0x30, &join(&[tlv(0x06, &[0x55, 0x04, 0x06]), tlv(0x13, b"NZ")]));
    tlv(0x30, &join(&[tlv(0x31, &c), tlv(0x31, &o), tlv(0x31, &cn)]))
}

fn validity() -> Vec<u8> {
    tlv(0x30, &join(&[tlv(0x17, b"260101000000Z"), tlv(0x18, b"20510101000000Z")]))
}

fn basic() -> Vec<u8> {
    tlv(0x30, &join(&[vec![0x01, 0x01, 0xff], vec![0x02, 0x01, 0x00]]))
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let flag = if critical { vec![0x01, 0x01, 0xff] } else { Vec::new() };
    tlv(0x30, &join(&[tlv(0x06, oid), flag, tlv(0x04, value)]))
}

/// A certificate of about 600 bytes, with an RSA-sized signature and four extensions. The bytes are made up.
fn certificate() -> Vec<u8> {
    let algorithm = tlv(0x30, &join(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), vec![0x05, 0x00]]));
    let key = tlv(0x30, &join(&[tlv(0x30, &join(&[tlv(0x06, &[0x2b, 0x65, 0x70])])), tlv(0x03, &[0u8; 33])]));
    let extensions = tlv(0x30, &join(&[
        extension(&[0x55, 0x1d, 0x13], true, &basic()),
        extension(&[0x55, 0x1d, 0x0e], false, &tlv(0x04, &[0x11u8; 20])),
        extension(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x01, 0x06]),
        extension(&[0x55, 0x1d, 0x25], false, &tlv(0x30, &tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]))),
    ]));
    let tbs = tlv(0x30, &join(&[
        tlv(0xa0, &[0x02, 0x01, 0x02]),
        tlv(0x02, &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        algorithm.clone(),
        name(b"Example CA"),
        validity(),
        name(b"example.test"),
        key,
        tlv(0xa3, &extensions),
    ]));
    let mut signature = vec![0u8];
    signature.extend_from_slice(&[0x5au8; 256]);
    tlv(0x30, &join(&[tbs, algorithm, tlv(0x03, &signature)]))
}

pub fn all() {
    let der = certificate();
    let inputs: Vec<Vec<u8>> = (0..COUNT).map(|_| der.clone()).collect();
    report("Certificate from_der", || {
        for input in &inputs {
            black_box(<Certificate>::from_der(black_box(input)).unwrap());
        }
    });
    let read: Vec<Certificate> = inputs.iter().map(|input| <Certificate>::from_der(input).unwrap()).collect();
    report("Certificate to_der", || {
        for certificate in &read {
            black_box(black_box(certificate).to_der().unwrap());
        }
    });
    let names: Vec<Vec<u8>> = (0..COUNT).map(|_| name(b"example.test")).collect();
    report("Name from_der", || {
        for input in &names {
            black_box(Name::from_der(black_box(input)).unwrap());
        }
    });
    let times: Vec<Vec<u8>> = (0..COUNT).map(|_| validity()).collect();
    report("Validity from_der", || {
        for input in &times {
            black_box(<Validity>::from_der(black_box(input)).unwrap());
        }
    });
    let extensions: Vec<Vec<u8>> = (0..COUNT).map(|_| extension(&[0x55, 0x1d, 0x13], true, &basic())).collect();
    report("Extension from_der", || {
        for input in &extensions {
            black_box(Extension::from_der(black_box(input)).unwrap());
        }
    });
    let constraints: Vec<Vec<u8>> = (0..COUNT).map(|_| basic()).collect();
    report("BasicConstraints from_der", || {
        for input in &constraints {
            black_box(BasicConstraints::from_der(black_box(input)).unwrap());
        }
    });
}

fn main() {
    all();
}
