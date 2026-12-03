//! Fixed-width, domain-separated authority. No token-controlled allocation or issuer trust.
use anyhow::{Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use iroh::EndpointId;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub(crate) const ALPN: &[u8] = b"pg-iroh-grant/1";
pub(crate) const LENGTH: usize = 216;
#[derive(Clone, Debug, Default)]
pub(crate) struct Config {
    pub issuers: HashSet<[u8; 32]>,
    pub scopes: HashMap<[u8; 16], Ipv4Addr>,
    pub peers_denied: HashSet<EndpointId>,
    pub issuers_denied: HashSet<[u8; 32]>,
    pub grants_denied: HashSet<[u8; 16]>,
}
pub(crate) fn hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(s.len() == N * 2 && s.is_ascii(), "invalid hex length");
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}
pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
#[derive(Clone, Debug)]
pub(crate) struct Grant {
    pub issuer: [u8; 32],
    pub peer: EndpointId,
    pub scope: [u8; 16],
    pub id: [u8; 16],
    pub start: u64,
    pub end: u64,
    pub deadline: tokio::time::Instant,
}
impl Config {
    pub fn enabled(&self) -> bool {
        !self.issuers.is_empty()
    }
    pub fn source(&self, g: &Grant) -> Option<Ipv4Addr> {
        if !self.issuers.contains(&g.issuer)
            || self.issuers_denied.contains(&g.issuer)
            || self.peers_denied.contains(&g.peer)
            || self.grants_denied.contains(&g.id)
        {
            return None;
        }
        self.scopes.get(&g.scope).copied()
    }
    pub fn verify(
        &self,
        bytes: &[u8],
        audience: EndpointId,
        peer: EndpointId,
        now: u64,
        instant: tokio::time::Instant,
    ) -> Result<Grant> {
        ensure!(bytes.len() == LENGTH, "grant length");
        ensure!(&bytes[..8] == b"PGIG0001", "grant version");
        let issuer = bytes[8..40].try_into()?;
        ensure!(self.issuers.contains(&issuer), "grant issuer");
        ensure!(bytes[40..72] == audience.as_bytes()[..], "grant audience");
        ensure!(bytes[72..104] == peer.as_bytes()[..], "grant peer");
        let start = u64::from_be_bytes(bytes[120..128].try_into()?);
        let end = u64::from_be_bytes(bytes[128..136].try_into()?);
        let lifetime = end.checked_sub(start).filter(|n| *n > 0 && *n <= 3600);
        ensure!(
            lifetime.is_some() && start <= now && now < end,
            "grant validity"
        );
        let mut message = [0u8; 166];
        message[..14].copy_from_slice(b"pg-iroh grant\0");
        message[14..].copy_from_slice(&bytes[..152]);
        VerifyingKey::from_bytes(&issuer)?
            .verify_strict(&message, &Signature::from_slice(&bytes[152..])?)?;
        let g = Grant {
            issuer,
            peer,
            scope: bytes[104..120].try_into()?,
            id: bytes[136..152].try_into()?,
            start,
            end,
            deadline: instant
                .checked_add(Duration::from_secs(end - now))
                .ok_or_else(|| anyhow::anyhow!("grant clock range"))?,
        };
        ensure!(self.source(&g).is_some(), "grant scope or deny");
        Ok(g)
    }
}
impl Grant {
    pub fn live(&self, now: u64, instant: tokio::time::Instant) -> bool {
        self.start <= now && now < self.end && instant < self.deadline
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    pub fn fixture(
        audience: EndpointId,
        peer: EndpointId,
        start: u64,
        end: u64,
        scope: u8,
    ) -> ([u8; LENGTH], String) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut b = [0; LENGTH];
        b[..8].copy_from_slice(b"PGIG0001");
        b[8..40].copy_from_slice(key.verifying_key().as_bytes());
        b[40..72].copy_from_slice(audience.as_bytes());
        b[72..104].copy_from_slice(peer.as_bytes());
        b[104..120].fill(scope);
        b[120..128].copy_from_slice(&start.to_be_bytes());
        b[128..136].copy_from_slice(&end.to_be_bytes());
        b[136..152].fill(scope);
        resign(&mut b, &key);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        (
            b,
            format!(
                "issuer {}\nscope {} 127.0.1.17\n",
                hex(key.verifying_key().as_bytes()),
                hex(&[scope; 16])
            ),
        )
    }
    pub fn resign(b: &mut [u8; LENGTH], key: &SigningKey) {
        let mut m = b"pg-iroh grant\0".to_vec();
        m.extend_from_slice(&b[..152]);
        b[152..].copy_from_slice(&key.sign(&m).to_bytes());
    }
    #[test]
    fn deterministic_clock_edges_and_strict_signature() {
        let a = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let p = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let (b, _) = fixture(a, p, 100, 200, 1);
        let mut c = Config::default();
        c.issuers.insert(b[8..40].try_into().unwrap());
        c.scopes.insert([1; 16], "127.0.1.17".parse().unwrap());
        let t = tokio::time::Instant::now();
        let g = c.verify(&b, a, p, 100, t).unwrap();
        assert!(g.live(199, t));
        assert!(!g.live(200, t));
        assert!(!g.live(99, t));
        assert!(!g.live(100, t + Duration::from_secs(100)));
        for n in [0, 99, 200, u64::MAX] {
            assert!(c.verify(&b, a, p, n, t).is_err());
        }
        assert!(c.verify(&b, p, p, 100, t).is_err());
        assert!(c.verify(&b, a, a, 100, t).is_err());
        for offset in [0, 8, 40, 72, 104, 120, 128, 136, 152, 215] {
            let mut altered = b;
            altered[offset] ^= 1;
            assert!(c.verify(&altered, a, p, 100, t).is_err());
        }
        for len in [0, 1, 151, 215] {
            assert!(c.verify(&b[..len], a, p, 100, t).is_err());
        }
        let mut long = b.to_vec();
        long.push(0);
        assert!(c.verify(&long, a, p, 100, t).is_err());
        for (start, end) in [(0, 3601), (200, 100), (100, 100), (u64::MAX, 0)] {
            let (v, _) = fixture(a, p, start, end, 1);
            assert!(c.verify(&v, a, p, 100, t).is_err());
        }
        let mut wrong = b;
        resign(&mut wrong, &SigningKey::from_bytes(&[8; 32]));
        assert!(c.verify(&wrong, a, p, 100, t).is_err());
    }
}
