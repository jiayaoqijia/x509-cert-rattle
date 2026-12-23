// Copyright 2026 The x509-cert-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Writes one line for each case: a type, the input in hexadecimal ("-" for no bytes), and what x509-cert 0.3.2 does
// when it reads that input as that type with `from_der`: "=" and the encoding of what it read, or "!" and the name
// of the error's kind.
//
//   D TYPE HEX =HEX     the crate read a value, and this is its encoding
//   D TYPE HEX !KIND    the crate refused the input
//   D TYPE HEX !X690    the input isn't DER: what was read is written with other bytes, or a BIT STRING has
//                       unused bits that aren't zero (X.690 11.2.1); it has to be refused
//   D TYPE HEX !Unread  a GeneralName of a kind that this library doesn't read, ediPartyName, which it refuses
//
// Half the inputs are encodings of random values. The others are those encodings damaged: a byte changed, cut off,
// added or removed, a length written long, a tag changed, a DEFAULT written out. The certificates in the crate's own
// tests are read too, whole and damaged, from the copy of the crate that cargo fetched.

use der::{Decode, Encode};
use std::fmt::Write as _;
use std::io::Write as _;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate};

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next() as u8).collect()
    }
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn kind(error: der::Error) -> String {
    let text = format!("{:?}", error.kind());
    let name: String = text.chars().take_while(|c| c.is_alphanumeric()).collect();
    format!("!{}", name)
}

/// Whether the unused bits at the end of a BIT STRING are zero, as DER asks (X.690 11.2.1)
fn padded(bits: &der::asn1::BitString) -> bool {
    let unused = bits.unused_bits();
    match bits.raw_bytes().last() {
        Some(last) => last & ((1u16 << unused) - 1) as u8 == 0,
        None => unused == 0,
    }
}

/// Whether the unused bits of the BIT STRINGs of a TBSCertificate are zero
fn tbs_bits(tbs: &TbsCertificate) -> bool {
    padded(&tbs.subject_public_key_info().subject_public_key)
        && tbs.issuer_unique_id().as_ref().map_or(true, padded)
        && tbs.subject_unique_id().as_ref().map_or(true, padded)
}

trait Canonical {
    fn canonical(&self) -> bool {
        true
    }

    /// Whether the value holds a GeneralName of a kind that this library doesn't read
    fn unread(&self) -> bool {
        false
    }
}

impl Canonical for GeneralName {
    fn unread(&self) -> bool {
        matches!(self, GeneralName::EdiPartyName(_))
    }
}

impl Canonical for SubjectAltName {
    fn unread(&self) -> bool {
        self.0.iter().any(|name| name.unread())
    }
}

impl Canonical for KeyUsage {}

impl Canonical for AuthorityInfoAccessSyntax {
    fn unread(&self) -> bool {
        self.0.iter().any(|access| access.access_location.unread())
    }
}

impl Canonical for AuthorityKeyIdentifier {
    fn unread(&self) -> bool {
        self.authority_cert_issuer.as_ref().map_or(false, |names| names.iter().any(|name| name.unread()))
    }
}

impl Canonical for TbsCertificate {
    fn canonical(&self) -> bool {
        tbs_bits(self)
    }
}

impl Canonical for Certificate {
    fn canonical(&self) -> bool {
        tbs_bits(self.tbs_certificate()) && padded(self.signature())
    }
}

impl Canonical for AttributeTypeAndValue {}
impl Canonical for Name {}
impl Canonical for Time {}
impl Canonical for Validity {}
impl Canonical for Extension {}
impl Canonical for Vec<Extension> {}
impl Canonical for SerialNumber {}
impl Canonical for BasicConstraints {}
impl Canonical for ExtendedKeyUsage {}
impl Canonical for SubjectKeyIdentifier {}

fn answer<'a, T: Decode<'a, Error = der::Error> + Encode + Canonical>(input: &'a [u8]) -> String {
    match T::from_der(input) {
        Ok(value) => match value.to_der() {
            Ok(_) if value.unread() => "!Unread".to_string(),
            Ok(_) if !value.canonical() => "!X690".to_string(),
            Ok(bytes) if bytes == input => format!("={}", hex(&bytes)),
            Ok(_) => "!X690".to_string(),
            Err(error) => format!("written {}", kind(error)),
        },
        Err(error) => kind(error),
    }
}

const TYPES: [&str; 17] = [
    "atv", "name", "time", "validity", "extension", "extensions", "serial", "basic", "eku", "ski", "gn", "san", "ku",
    "aki", "aia", "tbs", "cert",
];

fn read(name: &str, input: &[u8]) -> String {
    match name {
        "atv" => answer::<AttributeTypeAndValue>(input),
        "name" => answer::<Name>(input),
        "time" => answer::<Time>(input),
        "validity" => answer::<Validity>(input),
        "extension" => answer::<Extension>(input),
        "extensions" => answer::<Vec<Extension>>(input),
        "serial" => answer::<SerialNumber>(input),
        "basic" => answer::<BasicConstraints>(input),
        "eku" => answer::<ExtendedKeyUsage>(input),
        "ski" => answer::<SubjectKeyIdentifier>(input),
        "gn" => answer::<GeneralName>(input),
        "san" => answer::<SubjectAltName>(input),
        "ku" => answer::<KeyUsage>(input),
        "aki" => answer::<AuthorityKeyIdentifier>(input),
        "aia" => answer::<AuthorityInfoAccessSyntax>(input),
        "tbs" => answer::<TbsCertificate>(input),
        "cert" => answer::<Certificate>(input),
        _ => panic!("no type {}", name),
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    let size = content.len();
    if size < 0x80 {
        bytes.push(size as u8);
    } else {
        let digits: Vec<u8> = size.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        bytes.push(0x80 | digits.len() as u8);
        bytes.extend(digits);
    }
    bytes.extend(content);
    bytes
}

const OIDS: [&[u8]; 8] = [
    &[0x55, 0x04, 0x03],
    &[0x55, 0x04, 0x06],
    &[0x55, 0x04, 0x0a],
    &[0x55, 0x1d, 0x13],
    &[0x55, 0x1d, 0x0f],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    &[0x2b, 0x65, 0x70],
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
];

fn oid(r: &mut Random) -> Vec<u8> {
    tlv(0x06, OIDS[r.below(OIDS.len() as u64) as usize])
}

const PRINTABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";

fn text(r: &mut Random) -> Vec<u8> {
    let count = 1 + r.below(12) as usize;
    let bytes: Vec<u8> = (0..count).map(|_| PRINTABLE[r.below(PRINTABLE.len() as u64) as usize]).collect();
    tlv([0x13, 0x0c, 0x16][r.below(3) as usize], &bytes)
}

fn atv(r: &mut Random) -> Vec<u8> {
    tlv(0x30, &[oid(r), text(r)].concat())
}

/// A SET OF in DER's order
fn set(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    tlv(0x31, &items.concat())
}

fn name(r: &mut Random) -> Vec<u8> {
    let count = r.below(4) as usize;
    let rdns: Vec<Vec<u8>> = (0..count).map(|_| {
        let n = 1 + r.below(3) as usize;
        set((0..n).map(|_| atv(r)).collect())
    }).collect();
    tlv(0x30, &rdns.concat())
}

fn digits(value: u64, width: usize) -> Vec<u8> {
    format!("{:0width$}", value, width = width).into_bytes()
}

fn time(r: &mut Random) -> Vec<u8> {
    let general = r.below(3) == 0;
    let year = if general { 2050 + r.below(7000) } else { 1970 + r.below(80) };
    let rest = [digits(1 + r.below(12), 2), digits(1 + r.below(28), 2), digits(r.below(24), 2), digits(r.below(60), 2),
        digits(r.below(60), 2), b"Z".to_vec()].concat();
    if general { tlv(0x18, &[digits(year, 4), rest].concat()) } else { tlv(0x17, &[digits(year % 100, 2), rest].concat()) }
}

fn validity(r: &mut Random) -> Vec<u8> {
    tlv(0x30, &[time(r), time(r)].concat())
}

fn octets(r: &mut Random) -> Vec<u8> {
    let count = r.below(24) as usize;
    tlv(0x04, &r.bytes(count))
}

fn extension(r: &mut Random) -> Vec<u8> {
    let critical = if r.below(2) == 0 { vec![0x01, 0x01, 0xff] } else { vec![] };
    tlv(0x30, &[oid(r), critical, octets(r)].concat())
}

fn extensions(r: &mut Random) -> Vec<u8> {
    let count = r.below(4) as usize;
    let items: Vec<Vec<u8>> = (0..count).map(|_| extension(r)).collect();
    tlv(0x30, &items.concat())
}

fn serial(r: &mut Random) -> Vec<u8> {
    let count = 1 + r.below(22) as usize;
    let mut bytes = r.bytes(count);
    // the shortest form
    while bytes.len() > 1 && ((bytes[0] == 0 && bytes[1] < 0x80) || (bytes[0] == 0xff && bytes[1] >= 0x80)) {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

fn small(value: u64) -> Vec<u8> {
    if value < 0x80 { tlv(0x02, &[value as u8]) } else { tlv(0x02, &[0, value as u8]) }
}

fn basic(r: &mut Random) -> Vec<u8> {
    let ca = if r.below(2) == 0 { vec![0x01, 0x01, 0xff] } else { vec![] };
    let path = if r.below(2) == 0 { small(r.below(256)) } else { vec![] };
    tlv(0x30, &[ca, path].concat())
}

fn eku(r: &mut Random) -> Vec<u8> {
    let count = 1 + r.below(3) as usize;
    let items: Vec<Vec<u8>> = (0..count).map(|_| oid(r)).collect();
    tlv(0x30, &items.concat())
}

fn ia5(r: &mut Random) -> Vec<u8> {
    let count = r.below(16) as usize;
    (0..count).map(|_| PRINTABLE[r.below(PRINTABLE.len() as u64) as usize]).collect()
}

/// A GeneralName of each kind, ediPartyName and x400Address too
fn general_name(r: &mut Random) -> Vec<u8> {
    match r.below(10) {
        0 => tlv(0xa0, &[oid(r), tlv(0xa0, &text(r))].concat()),
        1 => tlv(0x81, &ia5(r)),
        2 | 3 => tlv(0x82, &ia5(r)),
        4 => tlv(0xa4, &name(r)),
        5 => tlv(0x86, &ia5(r)),
        6 => {
            let count = [4, 16, 8][r.below(3) as usize];
            tlv(0x87, &r.bytes(count))
        }
        7 => tlv(0x88, OIDS[r.below(OIDS.len() as u64) as usize]),
        8 => tlv(0xa5, &tlv(0xa1, &tlv(0x0c, &ia5(r)))),
        _ => tlv(0xa3, &tlv(0x30, &[])),
    }
}

fn general_names(r: &mut Random) -> Vec<u8> {
    let count = 1 + r.below(4) as usize;
    let items: Vec<Vec<u8>> = (0..count).map(|_| general_name(r)).collect();
    tlv(0x30, &items.concat())
}

/// A KeyUsage: nine bits at most, the last one set
fn key_usage(r: &mut Random) -> Vec<u8> {
    let bits = 1 + r.below(511) as u16;
    let width = 16 - bits.leading_zeros() as usize;
    // named bit i is bit i of `bits`, and bit 0 is the highest of the first byte
    let mut value: u16 = 0;
    for i in 0..width {
        if bits >> i & 1 == 1 {
            value |= 1 << (15 - i);
        }
    }
    let bytes = if width <= 8 { vec![(value >> 8) as u8] } else { vec![(value >> 8) as u8, value as u8] };
    let unused = (8 * bytes.len() - width) as u8;
    tlv(0x03, &[vec![unused], bytes].concat())
}

/// An AuthorityKeyIdentifier: each of its three fields there or not
fn aki(r: &mut Random) -> Vec<u8> {
    let key = if r.below(4) != 0 { let n = r.below(24) as usize; tlv(0x80, &r.bytes(n)) } else { vec![] };
    let issuer = if r.below(3) == 0 {
        let names = general_names(r);
        [vec![0xa1], names[1..].to_vec()].concat()
    } else {
        vec![]
    };
    let number = if r.below(3) == 0 { let s = serial(r); [vec![0x82], s[1..].to_vec()].concat() } else { vec![] };
    tlv(0x30, &[key, issuer, number].concat())
}

/// An AuthorityInfoAccess: OCSP or caIssuers, at a URI or another name
fn aia(r: &mut Random) -> Vec<u8> {
    let count = 1 + r.below(3) as usize;
    let items: Vec<Vec<u8>> = (0..count).map(|_| {
        // id-ad-ocsp or id-ad-caIssuers
        let last = if r.below(2) == 0 { 0x01 } else { 0x02 };
        let method = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, last];
        let location = if r.below(2) == 0 { tlv(0x86, &ia5(r)) } else { general_name(r) };
        tlv(0x30, &[tlv(0x06, &method), location].concat())
    }).collect();
    tlv(0x30, &items.concat())
}

fn algorithm(r: &mut Random) -> Vec<u8> {
    let parameters = if r.below(2) == 0 { vec![0x05, 0x00] } else { vec![] };
    tlv(0x30, &[oid(r), parameters].concat())
}

fn bits(r: &mut Random) -> Vec<u8> {
    let count = r.below(40) as usize;
    tlv(0x03, &[vec![0], r.bytes(count)].concat())
}

fn tbs(r: &mut Random) -> Vec<u8> {
    let version = match r.below(3) {
        0 => vec![],
        n => tlv(0xa0, &small(n)),
    };
    let spki = tlv(0x30, &[algorithm(r), bits(r)].concat());
    let unique = |r: &mut Random, tag: u8| if r.below(4) == 0 { let b = bits(r); [vec![tag], b[1..].to_vec()].concat() } else { vec![] };
    let issuer_id = unique(r, 0x81);
    let subject_id = unique(r, 0x82);
    let ext = if r.below(2) == 0 { tlv(0xa3, &extensions(r)) } else { vec![] };
    tlv(0x30, &[version, serial(r), algorithm(r), name(r), validity(r), name(r), spki, issuer_id, subject_id, ext].concat())
}

fn certificate(r: &mut Random) -> Vec<u8> {
    tlv(0x30, &[tbs(r), algorithm(r), bits(r)].concat())
}

fn value(r: &mut Random, name: &str) -> Vec<u8> {
    match name {
        "atv" => atv(r),
        "name" => self::name(r),
        "time" => time(r),
        "validity" => validity(r),
        "extension" => extension(r),
        "extensions" => extensions(r),
        "serial" => serial(r),
        "basic" => basic(r),
        "eku" => eku(r),
        "ski" => octets(r),
        "gn" => general_name(r),
        "san" => general_names(r),
        "ku" => key_usage(r),
        "aki" => aki(r),
        "aia" => aia(r),
        "tbs" => tbs(r),
        _ => certificate(r),
    }
}

/// Where the content of the first value starts
fn content_start(bytes: &[u8]) -> usize {
    if bytes.len() < 2 {
        return bytes.len();
    }
    if bytes[1] < 0x80 { 2 } else { 2 + (bytes[1] & 0x7f) as usize }
}

fn damage(r: &mut Random, good: &[u8]) -> Vec<u8> {
    let mut bytes = good.to_vec();
    if bytes.is_empty() {
        return vec![r.next() as u8];
    }
    let at = r.below(bytes.len() as u64) as usize;
    let start = content_start(&bytes);
    match r.below(10) {
        0 => bytes[at] = r.next() as u8,
        1 => bytes.truncate(at),
        2 => bytes.push(r.next() as u8),
        3 => {
            bytes.remove(at);
        }
        4 => {
            // a length in long form where the short one does
            if bytes[1] < 0x80 {
                bytes.insert(1, 0x81);
            }
        }
        5 => {
            // a DEFAULT written out: FALSE, or version v1
            let field = if r.below(2) == 0 { vec![0x01, 0x01, 0x00] } else { tlv(0xa0, &[0x02, 0x01, 0x00]) };
            let mut content = bytes.split_off(start.min(bytes.len()));
            let place = r.below(content.len() as u64 + 1) as usize;
            let tail = content.split_off(place);
            content.extend(field);
            content.extend(tail);
            bytes = tlv(bytes[0], &content);
        }
        6 => bytes[at] = [0x01u8, 0x02, 0x04, 0x06, 0x13, 0x17, 0x18, 0x30, 0x31, 0xa0, 0xa3, 0x81, 0x82][r.below(13) as usize],
        7 => bytes[at] ^= 1 << r.below(8),
        8 => {
            let n = r.below(4) as usize;
            let tail = r.bytes(n);
            bytes.truncate(at);
            bytes.extend(tail);
        }
        _ => {
            if start < bytes.len() {
                bytes[start] = r.next() as u8;
            }
        }
    }
    bytes
}

/// The certificates in the crate's own tests, from the copy that cargo fetched
fn real_certificates() -> Vec<(String, Vec<u8>)> {
    let home = std::env::var("CARGO_HOME").unwrap_or_else(|_| format!("{}/.cargo", std::env::var("HOME").unwrap()));
    let mut found = Vec::new();
    let registry = std::path::Path::new(&home).join("registry/src");
    for index in std::fs::read_dir(&registry).into_iter().flatten().flatten() {
        let examples = index.path().join("x509-cert-0.3.2/tests/examples");
        for entry in std::fs::read_dir(&examples).into_iter().flatten().flatten() {
            let path = entry.path();
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            if !(file.ends_with(".der") || file.ends_with(".crt")) {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            if Certificate::from_der(&bytes).is_ok() {
                found.push((file, bytes));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    let count: usize = std::env::args().nth(2).map(|n| n.parse().unwrap()).unwrap_or(2000);
    if let Some(folder) = std::path::Path::new(&path).parent() {
        if !folder.as_os_str().is_empty() {
            std::fs::create_dir_all(folder).unwrap();
        }
    }
    let mut r = Random(20261223);
    let mut out = String::new();
    for name in TYPES {
        for _ in 0..count {
            let good = value(&mut r, name);
            let bad = damage(&mut r, &good);
            for input in [good, bad] {
                writeln!(out, "D {} {} {}", name, hex(&input), read(name, &input)).unwrap();
            }
        }
    }
    let real = real_certificates();
    for (file, bytes) in &real {
        writeln!(out, "R {} {} {}", file, hex(bytes), read("cert", bytes)).unwrap();
        for _ in 0..200 {
            let bad = damage(&mut r, bytes);
            writeln!(out, "D cert {} {}", hex(&bad), read("cert", &bad)).unwrap();
        }
    }
    eprintln!("{} certificates from the crate's tests", real.len());
    std::fs::File::create(&path).unwrap().write_all(out.as_bytes()).unwrap();
}
