//! 啟用碼（Activation Code）解析，SGP.22 4.1。
//!
//! 格式：`LPA:1$<SM-DP+ 位址>$<Matching ID>[$<SM-DP+ OID>[$<需要確認碼:1>]]`

use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationCode {
    pub smdp_address: String,
    pub matching_id: Option<String>,
    pub smdp_oid: Option<String>,
    pub confirmation_code_required: bool,
}

impl ActivationCode {
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        let s = s
            .strip_prefix("LPA:")
            .or_else(|| s.strip_prefix("lpa:"))
            .unwrap_or(s);
        let parts: Vec<&str> = s.split('$').collect();
        if parts.len() < 3 || parts[0] != "1" {
            return Err(Error::Invalid(crate::tr!(
                "啟用碼格式不正確（應為 LPA:1$位址$MatchingID）：{input}",
                "Invalid activation code (expected LPA:1$address$MatchingID): {input}"
            )));
        }
        let addr = parts[1].trim();
        if addr.is_empty() {
            return Err(Error::Invalid(crate::tr!(
                "啟用碼缺少 SM-DP+ 位址",
                "Activation code is missing the SM-DP+ address"
            )));
        }
        let opt = |i: usize| {
            parts
                .get(i)
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .map(String::from)
        };
        Ok(ActivationCode {
            smdp_address: addr.to_string(),
            matching_id: opt(2),
            smdp_oid: opt(3),
            confirmation_code_required: parts.get(4).map(|p| p.trim() == "1").unwrap_or(false),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let a = ActivationCode::parse("LPA:1$rsp.example.com$ABCD-1234").unwrap();
        assert_eq!(a.smdp_address, "rsp.example.com");
        assert_eq!(a.matching_id.as_deref(), Some("ABCD-1234"));
        assert!(!a.confirmation_code_required);
    }

    #[test]
    fn full() {
        let a = ActivationCode::parse("LPA:1$smdp.io:8443$X$1.2.3$1").unwrap();
        assert_eq!(a.smdp_address, "smdp.io:8443");
        assert_eq!(a.smdp_oid.as_deref(), Some("1.2.3"));
        assert!(a.confirmation_code_required);
    }

    #[test]
    fn empty_matching_id() {
        let a = ActivationCode::parse("LPA:1$smdp.io$").unwrap();
        assert_eq!(a.matching_id, None);
    }

    #[test]
    fn bad() {
        assert!(ActivationCode::parse("hello").is_err());
        assert!(ActivationCode::parse("LPA:2$a$b").is_err());
        assert!(ActivationCode::parse("LPA:1$$b").is_err());
    }
}
