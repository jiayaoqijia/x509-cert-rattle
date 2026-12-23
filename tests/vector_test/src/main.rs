// Copyright 2026 The x509-cert-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Reads the file named on the command line, which tests/oracle wrote, and reads each input again with this library.
// The first lines of tests/oracle/src/main.rs say what a line holds.
//
// Where the line has a value, this library must read the same one, and give back the same encoding. Where it has an
// error, this library must refuse the input too, and the kinds of error are counted. Where it says `!X690`, the input
// isn't DER, and this library must refuse it, and where it says `!Unread`, the input holds a kind of GeneralName that
// this library doesn't read, and it must refuse it too.

use der::{Decode, Encode, Error, ErrorKind};
use x509::{
    AttributeTypeAndValue, AuthorityInfoAccessSyntax, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    ExtendedKeyUsage, Extension, GeneralName, KeyUsage, Name, SerialNumber, SubjectAltName, SubjectKeyIdentifier,
    TbsCertificate, Time, Validity,
};

fn value(digit: u8) -> u8 {
    if digit <= b'9' { digit - b'0' } else { digit - b'a' + 10 }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    let mut bytes = Vec::new();
    if text == "-" {
        return bytes;
    }
    let mut i = 0;
    while i + 1 < digits.len() {
        bytes.push(value(digits[i]) << 4 | value(digits[i + 1]));
        i += 2;
    }
    bytes
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    let mut text = String::new();
    for byte in bytes {
        text.push(char::from(b"0123456789abcdef"[(*byte >> 4) as usize]));
        text.push(char::from(b"0123456789abcdef"[(*byte & 15) as usize]));
    }
    text
}

fn kind(error: Error) -> String {
    let name = match error.kind() {
        ErrorKind::DateTime => "DateTime",
        ErrorKind::Incomplete { .. } => "Incomplete",
        ErrorKind::IndefiniteLength => "IndefiniteLength",
        ErrorKind::Length { .. } => "Length",
        ErrorKind::Noncanonical { .. } => "Noncanonical",
        ErrorKind::OidMalformed => "OidMalformed",
        ErrorKind::SetOrdering => "SetOrdering",
        ErrorKind::Overflow => "Overflow",
        ErrorKind::Overlength => "Overlength",
        ErrorKind::TagNumberInvalid => "TagNumberInvalid",
        ErrorKind::TagUnexpected { .. } => "TagUnexpected",
        ErrorKind::TagUnknown { .. } => "TagUnknown",
        ErrorKind::TrailingData { .. } => "TrailingData",
        ErrorKind::Utf8 => "Utf8",
        ErrorKind::Value { .. } => "Value",
    };
    format!("!{}", name)
}

fn answer<'a, T: Decode<'a>>(input: &'a [u8]) -> String {
    match T::from_der(input) {
        Ok(value) => match value.to_der() {
            Ok(bytes) => format!("={}", hex(&bytes)),
            Err(error) => format!("written {}", kind(error)),
        },
        Err(error) => kind(error),
    }
}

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
        _ => format!("no type {}", name),
    }
}

fn main() {
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read_to_string(&path) {
        Ok(data) => data,
        Err(error) => {
            println!("can't read {}: {}", path, error);
            std::process::exit(2);
        }
    };
    let (mut cases, mut values, mut refusals, mut other_kind, mut failed) = (0, 0, 0, 0, 0);
    let mut real = 0;
    let mut shown = 0;
    let verbose = std::env::args().nth(2).is_some();
    for line in data.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        let (name, input, expected) = (words[1], words[2], words[3]);
        let bytes = unhex(input);
        let name = if words[0] == "R" { "cert" } else { name };
        let found = read(name, &bytes);
        cases += 1;
        let wrong = if expected.starts_with('=') {
            if found == expected {
                values += 1;
                if words[0] == "R" {
                    real += 1;
                }
            }
            found != expected
        } else if found.starts_with('!') {
            refusals += 1;
            if expected != "!X690" && expected != "!Unread" && found != expected {
                other_kind += 1;
                if verbose {
                    println!("KIND {} {} {} {}", name, found, expected, input);
                }
            }
            false
        } else {
            true
        };
        if wrong {
            failed += 1;
            if verbose {
                println!("FAIL {} {} {} {}", name, found, expected, input);
            } else if shown < 20 {
                shown += 1;
                println!("{} {}\n  here:  {}\n  there: {}", name, input, found, expected);
            }
        }
    }
    println!("{} cases: {} values read and written alike, {} of them whole certificates from the crate's tests,", cases, values, real);
    println!("{} inputs refused, {} of them with another kind of error than the crate's,", refusals, other_kind);
    println!("{} failed", failed);
    if failed > 0 || values == 0 || real == 0 {
        std::process::exit(1);
    }
}
