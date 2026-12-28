//! 最小化的 BER-TLV 編解碼。
//!
//! LPA 大部分的 ASN.1 結構只是「轉送」，所以不做完整 ASN.1 型別，
//! 只在需要讀欄位或組請求的地方用 tag 操作。tag 以原始位元組的大端整數表示，
//! 例如 `0xBF2D`、`0x5F37`、`0x80`。

use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u32,
    /// 只有 value 部分
    pub value: &'a [u8],
    /// 完整編碼（tag + length + value）
    pub raw: &'a [u8],
}

impl<'a> Tlv<'a> {
    pub fn is_constructed(&self) -> bool {
        first_tag_byte(self.tag) & 0x20 != 0
    }

    /// 解析 value 內的子元素。
    pub fn children(&self) -> Result<Vec<Tlv<'a>>, Error> {
        parse_all(self.value)
    }

    /// 找第一個指定 tag 的直接子元素。
    pub fn child(&self, tag: u32) -> Result<Option<Tlv<'a>>, Error> {
        Ok(self.children()?.into_iter().find(|t| t.tag == tag))
    }

    pub fn require_child(&self, tag: u32) -> Result<Tlv<'a>, Error> {
        self.child(tag)?.ok_or_else(|| {
            Error::Decode(crate::tr!(
                "缺少 tag {:X}（位於 {:X} 內）",
                "Missing tag {:X} (inside {:X})",
                tag,
                self.tag
            ))
        })
    }

    /// 依路徑往下找，例如 `&[0xBF27, 0xA2]`。
    pub fn path(&self, tags: &[u32]) -> Result<Option<Tlv<'a>>, Error> {
        let mut cur = *self;
        for &t in tags {
            match cur.child(t)? {
                Some(c) => cur = c,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    /// 把 value 當成大端有號整數。
    pub fn as_int(&self) -> Result<i64, Error> {
        decode_int(self.value)
    }

    pub fn as_utf8(&self) -> String {
        String::from_utf8_lossy(self.value).into_owned()
    }
}

fn first_tag_byte(tag: u32) -> u8 {
    let bytes = tag.to_be_bytes();
    *bytes.iter().find(|b| **b != 0).unwrap_or(&0)
}

pub fn decode_int(v: &[u8]) -> Result<i64, Error> {
    if v.is_empty() || v.len() > 8 {
        return Err(Error::Decode(crate::tr!(
            "INTEGER 長度不合法：{}",
            "Invalid INTEGER length: {}",
            v.len()
        )));
    }
    let mut n: i64 = if v[0] & 0x80 != 0 { -1 } else { 0 };
    for b in v {
        n = (n << 8) | *b as i64;
    }
    Ok(n)
}

/// 以 DER 最短形式編碼非負整數。
pub fn encode_uint(n: u64) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let mut start = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    // 最高位元為 1 時要補 0，避免被解讀成負數
    if bytes[start] & 0x80 != 0 {
        if start == 0 {
            let mut v = vec![0u8];
            v.extend_from_slice(&bytes);
            return v;
        }
        start -= 1;
    }
    bytes[start..].to_vec()
}

/// 解析一個 TLV，回傳 (元素, 剩餘位元組)。
pub fn parse_one(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let err = |m: &str| Error::Decode(format!("TLV {m}"));
    if input.is_empty() {
        return Err(err(crate::trs!("輸入為空", "empty input")));
    }
    let mut i = 0usize;
    let mut tag: u32 = input[0] as u32;
    i += 1;
    if input[0] & 0x1F == 0x1F {
        loop {
            let b = *input
                .get(i)
                .ok_or_else(|| err(crate::trs!("tag 截斷", "truncated tag")))?;
            i += 1;
            if tag > 0x00FF_FFFF {
                return Err(err(crate::trs!("tag 過長", "tag too long")));
            }
            tag = (tag << 8) | b as u32;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let l0 = *input
        .get(i)
        .ok_or_else(|| err(crate::trs!("length 截斷", "truncated length")))?;
    i += 1;
    let len: usize = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7F) as usize;
        if n == 0 {
            return Err(err(crate::trs!(
                "不支援不定長度",
                "indefinite length is not supported"
            )));
        }
        if n > 4 {
            return Err(err(crate::trs!(
                "length 位元組過多",
                "too many length bytes"
            )));
        }
        let mut l = 0usize;
        for _ in 0..n {
            let b = *input
                .get(i)
                .ok_or_else(|| err(crate::trs!("length 截斷", "truncated length")))?;
            i += 1;
            l = (l << 8) | b as usize;
        }
        l
    };
    let end = i
        .checked_add(len)
        .ok_or_else(|| err(crate::trs!("length 溢位", "length overflow")))?;
    if end > input.len() {
        return Err(Error::Decode(crate::tr!(
            "TLV value 截斷：tag {:X} 需要 {} 位元組，只剩 {}",
            "Truncated TLV value: tag {:X} needs {} bytes, only {} left",
            tag,
            len,
            input.len() - i
        )));
    }
    Ok((
        Tlv {
            tag,
            value: &input[i..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

/// 解析剛好一個 TLV（後面不得有多餘資料）。
pub fn parse_exact(input: &[u8]) -> Result<Tlv<'_>, Error> {
    let (t, rest) = parse_one(input)?;
    if !rest.is_empty() {
        return Err(Error::Decode(crate::tr!(
            "TLV {:X} 後面有 {} 位元組多餘資料",
            "{1} trailing bytes after TLV {0:X}",
            t.tag,
            rest.len()
        )));
    }
    Ok(t)
}

pub fn parse_all(mut input: &[u8]) -> Result<Vec<Tlv<'_>>, Error> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (t, rest) = parse_one(input)?;
        out.push(t);
        input = rest;
    }
    Ok(out)
}

pub fn encode_tag(tag: u32) -> Vec<u8> {
    let bytes = tag.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    bytes[start..].to_vec()
}

pub fn encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else if len <= 0xFF_FFFF {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x84,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

/// 編碼一個 TLV。
pub fn tlv(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = encode_tag(tag);
    out.extend(encode_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// 編碼一個 constructed TLV，value 是多個已編碼元素串接。
pub fn cons(tag: u32, parts: &[&[u8]]) -> Vec<u8> {
    let value: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    tlv(tag, &value)
}

/// 只取 tag + length 標頭（BPP 分段要用）。
pub fn header_of<'a>(t: &Tlv<'a>) -> &'a [u8] {
    &t.raw[..t.raw.len() - t.value.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_short_and_long() {
        let small = tlv(0x80, &[1, 2, 3]);
        assert_eq!(small, vec![0x80, 3, 1, 2, 3]);
        let big = tlv(0xBF36, &vec![0xAA; 300]);
        assert_eq!(&big[..5], &[0xBF, 0x36, 0x82, 0x01, 0x2C]);
        let t = parse_exact(&big).unwrap();
        assert_eq!(t.tag, 0xBF36);
        assert_eq!(t.value.len(), 300);
        assert!(t.is_constructed());
        assert_eq!(header_of(&t), &[0xBF, 0x36, 0x82, 0x01, 0x2C]);
    }

    #[test]
    fn three_byte_tag() {
        let enc = tlv(0x9F70, &[1]);
        assert_eq!(enc, vec![0x9F, 0x70, 0x01, 0x01]);
        assert_eq!(parse_exact(&enc).unwrap().tag, 0x9F70);
        let t = parse_exact(&[0x5F, 0x37, 0x00]).unwrap();
        assert_eq!(t.tag, 0x5F37);
    }

    #[test]
    fn nested_children() {
        let inner = cons(0xA0, &[&tlv(0x5A, &[0x98, 0x10]), &tlv(0x81, &[0xFF])]);
        let outer = cons(0xBF31, &[&inner]);
        let t = parse_exact(&outer).unwrap();
        let a0 = t.require_child(0xA0).unwrap();
        assert_eq!(a0.require_child(0x5A).unwrap().value, &[0x98, 0x10]);
        assert_eq!(t.path(&[0xA0, 0x81]).unwrap().unwrap().value, &[0xFF]);
        assert!(t.path(&[0xA0, 0x82]).unwrap().is_none());
    }

    #[test]
    fn truncated_is_error() {
        assert!(parse_one(&[0x80, 0x05, 1, 2]).is_err());
        assert!(parse_one(&[0xBF]).is_err());
        assert!(parse_one(&[0x80, 0x80]).is_err());
    }

    #[test]
    fn ints() {
        assert_eq!(encode_uint(0), vec![0]);
        assert_eq!(encode_uint(127), vec![0x7F]);
        assert_eq!(encode_uint(128), vec![0x00, 0x80]);
        assert_eq!(encode_uint(0x1234), vec![0x12, 0x34]);
        assert_eq!(decode_int(&[0x00, 0x80]).unwrap(), 128);
        assert_eq!(decode_int(&[0x7F]).unwrap(), 127);
        assert_eq!(decode_int(&[0xFF]).unwrap(), -1);
    }
}
