use chrono::Utc;
use ed25519_dalek::SigningKey;
use hex::ToHex;
use regex::Regex;

use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

pub struct Matcher {
    regex: Regex,
    pub(crate) first_hextet: Option<u16>,
}

impl Matcher {
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        let literal_groups = pattern
            .split(':')
            .all(|group| group.len() == 4 && group.bytes().all(|b| b.is_ascii_hexdigit()));
        let first_hextet = if literal_groups {
            u16::from_str_radix(&pattern[..4], 16).ok()
        } else {
            None
        };
        Ok(Self {
            regex: Regex::new(pattern)?,
            first_hextet,
        })
    }

    fn matching_text<'a>(
        &self,
        address: &Ipv6Addr,
        text: &'a mut Option<String>,
    ) -> Option<&'a str> {
        // A run of four hex digits in the printed address must fill an entire hextet.
        if self
            .first_hextet
            .is_some_and(|word| !address.segments().contains(&word))
        {
            return None;
        }
        let text = text.get_or_insert_with(|| address.to_string());
        self.regex.is_match(text).then_some(text.as_str())
    }
}

pub fn handle_keypair(
    seed: &[u8],
    pk: &[u8],
    regex_sources: &[String],
    regexes: &[Matcher],
    max_leading_zeros: &[AtomicU8],
    csv_file: &Option<Mutex<fs::File>>,
) {
    let zeros = leading_zeros_of_pubkey(pk);
    let leading_zeros = zeros as u8;

    let mut address = None;
    let mut text = None;

    for ((re, mlz), re_src) in regexes
        .iter()
        .zip(max_leading_zeros.iter())
        .zip(regex_sources.iter())
    {
        if mlz.load(Ordering::Relaxed) <= leading_zeros {
            let addr = address.get_or_insert_with(|| address_for_pubkey(pk, zeros));
            let Some(str_addr) = re.matching_text(addr, &mut text) else {
                continue;
            };
            if mlz.fetch_max(leading_zeros, Ordering::SeqCst) <= leading_zeros {
                {
                    let mut fixed_seed = [0; 32];
                    fixed_seed.copy_from_slice(seed);
                    let signing_key = SigningKey::from_bytes(&fixed_seed);
                    let verifying_key_bytes = signing_key.verifying_key().to_bytes();
                    assert_eq!(verifying_key_bytes, pk);
                }

                let mut sk = [0u8; 64];
                sk[..32].copy_from_slice(seed);
                sk[32..].copy_from_slice(pk);
                let privkey_str: String = sk.encode_hex();

                {
                    let mut lock = std::io::stdout().lock();
                    writeln!(lock, "=======================================").unwrap();
                    writeln!(lock, "PrivateKey: {privkey_str}",).unwrap();
                    writeln!(lock, "Address: {}", str_addr).unwrap();
                    if !re_src.is_empty() {
                        writeln!(lock, "Regex: {}", re_src).unwrap();
                    }
                    writeln!(lock, "Height: {}", leading_zeros).unwrap();
                    writeln!(lock, "=======================================").unwrap();
                }

                if let Some(csv_file) = csv_file {
                    let regex_field = csv_field(re_src);
                    let mut csv_file = csv_file.lock().unwrap();
                    writeln!(
                        csv_file,
                        "{},{str_addr},{leading_zeros},{regex_field},{privkey_str}",
                        Utc::now().timestamp()
                    )
                    .unwrap();
                }
            }
        }
    }
}

fn csv_field(value: &str) -> Cow<'_, str> {
    if value.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\"")).into()
    } else {
        value.into()
    }
}

fn leading_zeros_of_pubkey(pk: &[u8]) -> usize {
    let mut zeros = 0;
    for b in pk {
        let z = b.leading_zeros();
        zeros += z as usize;
        if z != 8 {
            break;
        }
    }
    zeros
}

fn address_for_pubkey(pk: &[u8], zeros: usize) -> std::net::Ipv6Addr {
    let mut buf = [0u8; 16];
    buf[0] = 0x02;
    buf[1] = zeros as u8;
    // Skip the first set bit, then copy whole bytes of the inverted key.
    let shift = 7 - zeros % 8;
    for (src, trg) in pk[zeros / 8..].windows(2).zip(&mut buf[2..]) {
        *trg = !((u16::from_be_bytes([src[0], src[1]]) >> shift) as u8);
    }
    std::net::Ipv6Addr::from(buf)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::{address_for_pubkey, csv_field, leading_zeros_of_pubkey, Matcher};

    #[test]
    fn literal_hextet_filter_preserves_regex_matches() {
        for pattern in [
            "dead:beef",
            "1234",
            "0abc",
            "DEAD",
            "dead:beef|cafe",
            "^2..:",
            "",
        ] {
            let matcher = Matcher::new(pattern).unwrap();
            for input in [
                "200::dead:beef",
                "200:dead:0:0:beef::",
                "200:abc::cafe:1234",
                "200:1:2:3:4:5:dead:beef",
                "::ffff:18.52.0.1",
            ] {
                let address = input.parse().unwrap();
                let mut text = None;
                assert_eq!(
                    matcher.matching_text(&address, &mut text).is_some(),
                    matcher.regex.is_match(&address.to_string()),
                    "{pattern} on {address}"
                );
            }
        }
        let mut text = None;
        assert!(Matcher::new("dead:beef")
            .unwrap()
            .matching_text(&"200::cafe".parse().unwrap(), &mut text)
            .is_none());
        assert!(text.is_none());
    }

    #[test]
    fn regexes_stay_in_one_csv_field() {
        assert_eq!(csv_field("abcd"), "abcd");
        assert_eq!(csv_field("a{0,2}"), "\"a{0,2}\"");
        assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_field("a\r\nb"), "\"a\r\nb\"");
    }

    #[test]
    fn test_address_for_pubkey() {
        let pk = hex::decode("000000000c4f58e09d19592f242951e6aa3185bd5ec6b95c0d56c93ae1268cbd")
            .unwrap();
        assert_eq!(
            address_for_pubkey(&pk, leading_zeros_of_pubkey(&pk)),
            std::net::Ipv6Addr::from_str("224:7614:e3ec:5cd4:da1b:7ad5:c32a:b9cf").unwrap()
        )
    }

    #[test]
    fn address_payload_at_every_bit_offset() {
        let payload = b"Yggdrasil IPv6";
        for height in 0..=256 {
            let mut pk = [0u8; 32];
            if height < 256 {
                pk[height / 8] = 0x80 >> (height % 8);
            }
            for bit in 0..(payload.len() * 8).min(255usize.saturating_sub(height)) {
                if payload[bit / 8] & (0x80 >> (bit % 8)) == 0 {
                    let pos = height + 1 + bit;
                    pk[pos / 8] |= 0x80 >> (pos % 8);
                }
            }

            let mut expected = [0u8; 16];
            expected[0] = 0x02;
            expected[1] = height as u8;
            let len = payload.len().min(255usize.saturating_sub(height) / 8);
            expected[2..2 + len].copy_from_slice(&payload[..len]);

            let zeros = leading_zeros_of_pubkey(&pk);
            assert_eq!(zeros, height);
            assert_eq!(
                address_for_pubkey(&pk, zeros).octets(),
                expected,
                "height {height}"
            );
        }
    }
}
