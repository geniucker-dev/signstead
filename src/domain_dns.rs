use crate::{Error, Result, security};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const TXT: u16 = 16;
const IN: u16 = 1;
const MAX_RESPONSE: usize = 16 * 1024;

// Only a deployment-configured recursive resolver can be contacted. Neither
// the candidate nor any record returned by DNS can change the destination.
pub async fn verify(resolver: SocketAddr, host: &str, expected: &[u8]) -> Result<bool> {
    let name = format!("_signstead.{host}");
    let id = security::random::<2>();
    let mut query = id.to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0, TXT as u8, 0, IN as u8]);
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut socket = TcpStream::connect(resolver).await?;
        socket.write_u16(query.len() as u16).await?;
        socket.write_all(&query).await?;
        let length = socket.read_u16().await? as usize;
        if !(12..=MAX_RESPONSE).contains(&length) {
            return Ok(None);
        }
        let mut packet = vec![0; length];
        socket.read_exact(&mut packet).await?;
        Ok::<_, std::io::Error>(has_proof(&packet, id, &name, expected))
    })
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .flatten()
    .ok_or_else(|| Error::bad("domain_dns_unavailable"))
}

fn take<'a>(packet: &'a [u8], cursor: &mut usize, size: usize) -> Option<&'a [u8]> {
    let bytes = packet.get(*cursor..cursor.checked_add(size)?)?;
    *cursor += size;
    Some(bytes)
}

fn number(packet: &[u8], cursor: &mut usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        take(packet, cursor, 2)?.try_into().ok()?,
    ))
}

fn name_at(packet: &[u8], cursor: &mut usize) -> Option<Vec<u8>> {
    let mut pos = *cursor;
    let mut name = Vec::new();
    let mut jumped = false;
    for _ in 0..128 {
        let length = *take(packet, &mut pos, 1)?.first()? as usize;
        if length == 0 {
            if !jumped {
                *cursor = pos;
            }
            return Some(name);
        }
        if length & 0xc0 == 0xc0 {
            let tail = *take(packet, &mut pos, 1)?.first()? as usize;
            let target = ((length & 0x3f) << 8) | tail;
            if target >= pos - 2 {
                return None;
            }
            if !jumped {
                *cursor = pos;
            }
            jumped = true;
            pos = target;
        } else {
            if length > 63 || name.len() + length >= 254 {
                return None;
            }
            if !name.is_empty() {
                name.push(b'.');
            }
            let label = take(packet, &mut pos, length)?;
            // Keep embedded dots from changing label boundaries.
            if label.contains(&b'.') {
                return None;
            }
            name.extend_from_slice(label);
        }
    }
    None
}

fn has_proof(packet: &[u8], id: [u8; 2], name: &str, expected: &[u8]) -> Option<bool> {
    let mut cursor = 0;
    if take(packet, &mut cursor, 2)? != id {
        return None;
    }
    let flags = number(packet, &mut cursor)?;
    let question_count = number(packet, &mut cursor)?;
    let answers = number(packet, &mut cursor)?;
    take(packet, &mut cursor, 4)?;
    if flags & 0xfa00 != 0x8000
        || question_count != 1
        || !name_at(packet, &mut cursor)?.eq_ignore_ascii_case(name.as_bytes())
        || number(packet, &mut cursor)? != TXT
        || number(packet, &mut cursor)? != IN
    {
        return None;
    }
    match flags & 0xf {
        0 => {}
        3 => return Some(false),
        _ => return None,
    }
    for _ in 0..answers {
        let owner = name_at(packet, &mut cursor)?;
        let kind = number(packet, &mut cursor)?;
        let class = number(packet, &mut cursor)?;
        take(packet, &mut cursor, 4)?;
        let length = number(packet, &mut cursor)? as usize;
        let data = take(packet, &mut cursor, length)?;
        if kind != TXT || class != IN || !owner.eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        let mut value = Vec::new();
        let mut part = 0;
        while part < data.len() {
            let length = *take(data, &mut part, 1)?.first()? as usize;
            value.extend_from_slice(take(data, &mut part, length)?);
        }
        if let Ok(value) = std::str::from_utf8(&value)
            && security::equal(&security::digest(value), expected)
        {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(owner: &[u8]) -> Vec<u8> {
        let mut packet = vec![7, 9, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        packet.extend(b"\x0a_signstead\x07example\x04test\0\0\x10\0\x01");
        packet.extend(owner);
        packet.extend([0, 16, 0, 1, 0, 0, 0, 0, 0, 6, 2, b'p', b'r', 2, b'o', b'f']);
        packet
    }

    #[test]
    fn verifies_only_the_exact_txt_owner_and_value() {
        let exact = response(&[0xc0, 12]);
        let name = "_signstead.example.test";
        let proof = security::digest("prof");
        assert_eq!(has_proof(&exact, [7, 9], name, &proof), Some(true));
        assert_eq!(
            has_proof(&exact, [7, 9], name, &security::digest("old")),
            Some(false)
        );
        let other_owner = response(b"\x05other\x07example\x04test\0");
        assert_eq!(has_proof(&other_owner, [7, 9], name, &proof), Some(false));
    }

    #[test]
    fn rejects_invalid_dns_replies() {
        let packet = response(&[0xc0, 12]);
        let check = |packet: &[u8], id| {
            has_proof(
                packet,
                id,
                "_signstead.example.test",
                &security::digest("prof"),
            )
        };
        assert_eq!(check(&packet, [0, 0]), None);
        assert_eq!(check(&packet[..packet.len() - 1], [7, 9]), None);
        assert_eq!(check(&response(&[0xc0, 255]), [7, 9]), None);
    }
}
