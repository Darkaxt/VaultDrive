//! Compares the source with what the old provider says it stores.
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

/// A size as a provider shows it, for example `512.3 GB`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ShownSize {
    pub bytes: u64,
    /// One unit of the last digit shown.
    pub tolerance: u64,
}

impl ShownSize {
    /// Accepts plain bytes, decimal units (`GB`) and binary units (`GiB`).
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim().replace(',', ".");
        let split = text
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(split);
        let unit = unit.trim().to_ascii_lowercase();
        let wrong = || Error::new(format!("`{text}` is not a size such as 512.3GB"));
        let factor: f64 = match unit.as_str() {
            "" | "b" | "bytes" => 1.0,
            "kb" => 1e3,
            "mb" => 1e6,
            "gb" => 1e9,
            "tb" => 1e12,
            "kib" => 1024.0,
            "mib" => 1024f64.powi(2),
            "gib" => 1024f64.powi(3),
            "tib" => 1024f64.powi(4),
            _ => return Err(wrong()),
        };
        let value: f64 = number.parse().map_err(|_| wrong())?;
        let decimals = number.split_once('.').map_or(0, |(_, d)| d.len() as i32);
        let exact = factor == 1.0;
        Ok(Self {
            bytes: (value * factor).round() as u64,
            tolerance: if exact {
                0
            } else {
                (factor / 10f64.powi(decimals)).ceil() as u64
            },
        })
    }

    pub fn matches(&self, bytes: u64) -> bool {
        self.bytes.abs_diff(bytes) <= self.tolerance
    }
}

/// `1.5 GB (1500000000 bytes)`
pub fn show(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_as_exact_as_they_are_shown() {
        let s = ShownSize::parse("512.3 GB").unwrap();
        assert!(s.matches(512_250_000_000) && s.matches(512_399_999_999));
        assert!(!s.matches(512_500_000_000));
        assert_eq!(ShownSize::parse("1GiB").unwrap().bytes, 1 << 30);
        let exact = ShownSize::parse("12345").unwrap();
        assert!(exact.matches(12_345) && !exact.matches(12_346));
        for wrong in ["", "GB", "1.2.3GB", "5 apples"] {
            assert!(ShownSize::parse(wrong).is_err(), "{wrong}");
        }
        assert_eq!(show(1_500_000_000), "1.5 GB");
        assert_eq!(show(999), "999 bytes");
    }
}
