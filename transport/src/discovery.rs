//! Operator authority for service -> endpoint. Never an authorization grant.
use anyhow::{Context, Result, ensure};
use iroh::{EndpointAddr, EndpointId, Signature};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const DOMAIN: &[u8] = b"pg-iroh-service-manifest-v1\0";
const MAX: usize = 16384;
fn fields(text: &str) -> Result<Vec<&str>> {
    ensure!(
        text.len() <= MAX
            && text.ends_with('\n')
            && text.bytes().all(|b| b == b'\n' || (33..=126).contains(&b)),
        "invalid bounded ASCII/LF encoding"
    );
    Ok(text[..text.len() - 1].split('\n').collect())
}
fn number(s: &str) -> Result<u64> {
    let n: u64 = s.parse()?;
    ensure!(n.to_string() == s, "noncanonical integer");
    Ok(n)
}
fn name(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 253
            && s.split('.').all(|p| !p.is_empty()
                && p.len() <= 63
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !p.starts_with('-')
                && !p.ends_with('-')),
        "invalid canonical DNS name"
    );
    Ok(())
}
fn id(s: &str) -> Result<EndpointId> {
    let id: EndpointId = s.parse()?;
    ensure!(id.to_string() == s, "noncanonical public key");
    Ok(id)
}
fn signed(bytes: &[u8]) -> Vec<u8> {
    [DOMAIN, bytes].concat()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn signature(s: &str) -> Result<Signature> {
    ensure!(
        s.len() == 128
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid signature encoding"
    );
    let mut bytes = [0; 64];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(Signature::from_bytes(&bytes))
}
fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("clock before epoch")?
        .as_secs())
}
#[derive(Clone)]
struct Entry {
    addr: EndpointAddr,
    start: u64,
    end: u64,
}
#[derive(Clone)]
struct Manifest {
    generation: u64,
    issued: u64,
    start: u64,
    end: u64,
    entries: Vec<Entry>,
    payload: String,
}
impl Manifest {
    fn parse(payload: &str, service: &str, signer: EndpointId) -> Result<Self> {
        let f = fields(payload)?;
        ensure!(
            f.len() >= 12 && f[0] == "pg-iroh-service-v1" && f[1] == service && id(f[2])? == signer,
            "schema/name/signer mismatch"
        );
        name(f[1])?;
        let generation = number(f[3])?;
        let issued = number(f[4])?;
        let start = number(f[5])?;
        let end = number(f[6])?;
        ensure!(
            issued <= start && start < end && end.checked_sub(issued).is_some_and(|n| n <= 300),
            "invalid manifest lifetime"
        );
        let count = number(f[7])? as usize;
        ensure!(
            (1..=2).contains(&count) && f.len() == 8 + 4 * count,
            "invalid endpoint count"
        );
        let mut entries = Vec::new();
        for e in f[8..].chunks_exact(4) {
            let key = id(e[0])?;
            ensure!(
                !entries.iter().any(|e: &Entry| e.addr.id == key),
                "duplicate endpoint"
            );
            let a = number(e[1])?;
            let b = number(e[2])?;
            ensure!(start <= a && a < b && b <= end, "invalid endpoint interval");
            // One signed address hint per endpoint. Iroh still authenticates the ID.
            let addr = if e[3].starts_with("https://") {
                let url: iroh::RelayUrl = e[3].parse()?;
                ensure!(
                    url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none(),
                    "invalid relay hint"
                );
                EndpointAddr::new(key).with_relay_url(url)
            } else {
                EndpointAddr::new(key).with_ip_addr(crate::loopback(e[3])?.into())
            };
            entries.push(Entry {
                addr,
                start: a,
                end: b,
            });
        }
        Ok(Self {
            generation,
            issued,
            start,
            end,
            entries,
            payload: payload.into(),
        })
    }
    fn verify(bytes: &[u8], service: &str, signer: EndpointId) -> Result<Self> {
        ensure!(bytes.len() <= MAX, "manifest too large");
        let text = std::str::from_utf8(bytes)?;
        let (payload, sig) = text
            .rsplit_once("signature=")
            .context("missing signature")?;
        ensure!(sig.ends_with('\n'), "missing final LF");
        signer.verify(
            &signed(payload.as_bytes()),
            &signature(&sig[..sig.len() - 1])?,
        )?;
        Self::parse(payload, service, signer)
    }
    fn eligible(&self, now: u64) -> Result<&Entry> {
        ensure!(
            self.issued <= now.saturating_add(30) && self.start <= now && now < self.end,
            "manifest not fresh"
        );
        let primary = &self.entries[0];
        ensure!(
            primary.start <= now && now < primary.end,
            "primary not eligible"
        );
        Ok(primary)
    }
}
struct State {
    path: PathBuf,
    _lock: File,
    prefix: String,
    generation: u64,
    payload: String,
    time: u64,
}
fn sibling(path: &std::path::Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
fn state_directory(path: &std::path::Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "absolute state file required"
    );
    let meta = std::fs::symlink_metadata(path.parent().context("state parent")?)?;
    ensure!(
        meta.is_dir()
            && meta.uid() == std::fs::metadata("/proc/self")?.uid()
            && meta.mode() & 0o77 == 0,
        "state directory must be owned mode 0700"
    );
    Ok(())
}
struct Bootstrap {
    service: String,
    signer: EndpointId,
    floor: u64,
    hostname: String,
    urls: Vec<String>,
}
impl Bootstrap {
    fn read(path: &str) -> Result<Self> {
        let text = String::from_utf8(crate::private_file(path, false)?)?;
        let f = fields(&text)?;
        ensure!(
            (6..=7).contains(&f.len()) && f[0] == "pg-iroh-bootstrap-v1",
            "invalid bootstrap"
        );
        name(f[1])?;
        name(f[4])?;
        let signer = id(f[2])?;
        let floor = number(f[3])?;
        let mut urls = Vec::new();
        for u in &f[5..] {
            let url = reqwest::Url::parse(u)?;
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "HTTPS mirror required"
            );
            ensure!(!urls.contains(&url.to_string()), "duplicate mirror");
            urls.push(url.to_string());
        }
        Ok(Self {
            service: f[1].into(),
            signer,
            floor,
            hostname: f[4].into(),
            urls,
        })
    }
}
// A process-wide anchor prevents refresh, even with a new signed generation,
// from renewing absolute expiry when the system wall clock stalls/slows down.
fn effective_wall(system: u64, anchor: u64, elapsed: Duration) -> Result<u64> {
    Ok(system.max(
        anchor
            .checked_add(elapsed.as_secs())
            .context("clock overflow")?,
    ))
}
impl State {
    fn open(path: &str, service: &str, signer: EndpointId, floor: u64) -> Result<Self> {
        let path = PathBuf::from(path);
        state_directory(&path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(sibling(&path, ".lock"))?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "state already in use"
        );
        let text = String::from_utf8(crate::private_file(path.to_str().unwrap(), true)?)?;
        let mut lines = text.splitn(5, '\n');
        let prefix = format!("{service}\n{signer}\n");
        ensure!(
            lines.next() == Some(service) && lines.next() == Some(&signer.to_string()),
            "state trust mismatch"
        );
        let generation = number(lines.next().context("state generation")?)?;
        let time = number(lines.next().context("state clock")?)?;
        let payload = lines.next().context("state payload")?.to_owned();
        ensure!(
            generation >= floor && wall()? >= time,
            "state rollback/floor/clock failure"
        );
        if !payload.is_empty() {
            let m = Manifest::parse(&payload, service, signer)?;
            ensure!(m.generation == generation, "state generation mismatch");
        }
        Ok(Self {
            path,
            _lock: lock,
            prefix,
            generation,
            payload,
            time,
        })
    }
    fn accept(&mut self, m: &Manifest, now: u64) -> Result<()> {
        ensure!(
            now >= self.time && m.generation >= self.generation,
            "clock/generation rollback"
        );
        ensure!(
            m.generation != self.generation || self.payload.is_empty() || m.payload == self.payload,
            "generation equivocation"
        );
        let tmp = sibling(&self.path, &format!(".tmp-{}", std::process::id()));
        let mut created = false;
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            created = true;
            write!(
                file,
                "{}{}\n{}\n{}",
                self.prefix, m.generation, now, m.payload
            )?;
            file.sync_all()?;
            std::fs::rename(&tmp, &self.path)?;
            File::open(self.path.parent().unwrap())?.sync_all()?;
            Ok(())
        })();
        if result.is_err() && created {
            let _ = std::fs::remove_file(&tmp);
        }
        result?;
        self.generation = m.generation;
        self.payload = m.payload.clone();
        self.time = now;
        Ok(())
    }
}
pub struct Resolver {
    service: String,
    signer: EndpointId,
    urls: Vec<String>,
    pub hostname: String,
    client: reqwest::Client,
    state: State,
    cache: Option<(Manifest, Instant, u64)>,
    refresh: Instant,
    poisoned: bool,
    last_wall: u64,
    anchor_wall: u64,
    anchor: Instant,
}
impl Resolver {
    pub fn open(bootstrap: &str, state: &str) -> Result<Self> {
        let bootstrap = Bootstrap::read(bootstrap)?;
        // reqwest's no-provider feature requires explicit installation even
        // when Iroh has not constructed an endpoint yet. Same locked ring backend.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let state = State::open(state, &bootstrap.service, bootstrap.signer, bootstrap.floor)?;
        let now = wall()?;
        Ok(Self {
            service: bootstrap.service,
            signer: bootstrap.signer,
            urls: bootstrap.urls,
            hostname: bootstrap.hostname,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()?,
            state,
            cache: None,
            refresh: Instant::now(),
            poisoned: false,
            last_wall: now,
            anchor_wall: now,
            anchor: Instant::now(),
        })
    }
    async fn fetch(&self) -> Result<Vec<Vec<u8>>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut responses = Vec::new();
        let mut last = None;
        for url in &self.urls {
            let attempt = tokio::time::timeout_at(deadline, async {
                let mut r = self.client.get(url).send().await?.error_for_status()?;
                ensure!(r.status().is_success(), "redirect/status rejected");
                let mut b = Vec::new();
                while let Some(c) = r.chunk().await? {
                    ensure!(b.len() + c.len() <= MAX, "manifest too large");
                    b.extend_from_slice(&c);
                }
                Ok::<_, anyhow::Error>(b)
            })
            .await;
            match attempt {
                Ok(Ok(b)) => responses.push(b),
                Ok(Err(e)) => last = Some(e),
                Err(e) => {
                    last = Some(e.into());
                    break;
                }
            }
        }
        if !responses.is_empty() {
            Ok(responses)
        } else {
            Err(last.context("no mirrors")?)
        }
    }
    fn now(&self) -> Result<u64> {
        effective_wall(wall()?, self.anchor_wall, self.anchor.elapsed())
    }
    pub fn eligible_ids(&self) -> Result<Vec<EndpointId>> {
        let now = self.now()?;
        let (m, _, _) = self.cache.as_ref().context("no cache")?;
        Ok(m.entries
            .iter()
            .filter(|e| e.start <= now && now < e.end)
            .map(|e| e.addr.id)
            .collect())
    }
    pub async fn resolve(&mut self) -> Result<EndpointAddr> {
        ensure!(
            !self.poisoned,
            "resolver state failed; restart after administrator recovery"
        );
        let now = wall()?;
        if now < self.state.time.max(self.last_wall) {
            self.poisoned = true;
            anyhow::bail!("clock rollback");
        }
        self.last_wall = now;
        let expected = format!(
            "{}{}\n{}\n{}",
            self.state.prefix, self.state.generation, self.state.time, self.state.payload
        );
        if crate::private_file(self.state.path.to_str().unwrap(), true)? != expected.as_bytes() {
            self.poisoned = true;
            anyhow::bail!("state changed or corrupted");
        }
        if Instant::now() >= self.refresh {
            self.refresh = Instant::now() + Duration::from_secs(30);
            match self.fetch().await {
                Ok(responses) => {
                    self.poisoned = true;
                    // Invalid authenticated content never falls back to cache.
                    let mut manifests = Vec::new();
                    for b in responses {
                        let m = Manifest::verify(&b, &self.service, self.signer)?;
                        m.eligible(self.now()?)?;
                        manifests.push(m);
                    }
                    manifests.sort_by_key(|m| m.generation);
                    for m in &manifests {
                        self.state.accept(m, self.now()?)?;
                    }
                    let m = manifests.pop().context("no manifests")?;
                    let accepted_wall = self.now()?;
                    m.eligible(accepted_wall)?;
                    self.cache = Some((m, Instant::now(), accepted_wall));
                    self.poisoned = false;
                }
                failure => {
                    self.refresh = Instant::now() + Duration::from_secs(5);
                    eprintln!("discovery_fetch_failed cached_until_expiry=true detail={failure:?}")
                }
            }
        }
        let (m, accepted, at) = self.cache.as_ref().context("no verified manifest")?;
        // Wall time cannot extend a monotonic deadline. Both clocks must permit use.
        let deadline = m.end.min(m.entries[0].end);
        ensure!(
            accepted.elapsed() < Duration::from_secs(deadline.saturating_sub(*at)),
            "monotonic expiry"
        );
        Ok(m.eligible(self.now()?)?.addr.clone())
    }
}
pub fn sign(key: &str, payload: &str) -> Result<()> {
    let bytes = crate::private_file(payload, false)?;
    ensure!(bytes.len() + 139 <= MAX, "signed object too large");
    let text = std::str::from_utf8(&bytes)?;
    let f = fields(text)?;
    let key = crate::secret(key)?;
    ensure!(f.len() > 2, "short payload");
    Manifest::parse(text, f[1], key.public())?;
    println!(
        "{text}signature={}",
        hex(&key.sign(&signed(&bytes)).to_bytes())
    );
    Ok(())
}
pub fn init(bootstrap: &str, state: &str) -> Result<()> {
    let bootstrap = Bootstrap::read(bootstrap)?;
    state_directory(std::path::Path::new(state))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(state)?;
    write!(
        file,
        "{}\n{}\n{}\n{}\n",
        bootstrap.service,
        bootstrap.signer,
        bootstrap.floor,
        wall()?
    )?;
    file.sync_all()?;
    File::open(PathBuf::from(state).parent().context("state parent")?)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn payload(key: EndpointId, peer: EndpointId, generation: u64) -> String {
        format!(
            "pg-iroh-service-v1\ndb.example\n{key}\n{generation}\n1000\n1000\n1300\n1\n{peer}\n1000\n1300\n127.0.0.1:9000\n"
        )
    }
    fn object(key: &iroh::SecretKey, p: &str) -> Vec<u8> {
        format!(
            "{p}signature={}\n",
            hex(&key.sign(&signed(p.as_bytes())).to_bytes())
        )
        .into_bytes()
    }
    #[test]
    fn strict_encoding_signature_and_freshness() -> Result<()> {
        let key = iroh::SecretKey::from_bytes(&[1; 32]);
        let peer = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let p = payload(key.public(), peer, 1);
        let b = object(&key, &p);
        let m = Manifest::verify(&b, "db.example", key.public())?;
        assert!(m.eligible(1000).is_ok());
        assert!(m.eligible(1300).is_err());
        assert!(m.eligible(969).is_err());
        assert!(Manifest::verify(&b, "other.example", key.public()).is_err());
        assert!(Manifest::verify(&b, "db.example", peer).is_err());
        let mut tampered = b.clone();
        tampered[0] ^= 1;
        assert!(Manifest::verify(&tampered, "db.example", key.public()).is_err());
        for bad in [
            p.replace("\n1\n", "\n01\n"),
            p.replace('\n', "\r\n"),
            format!("{p}extra\n"),
            p.replace("1300", "1301"),
            p.replace("db.example", "DB.example"),
        ] {
            assert!(
                Manifest::verify(&object(&key, &bad), "db.example", key.public()).is_err(),
                "{bad}"
            );
        }
        assert!(Manifest::verify(&vec![b'x'; MAX + 1], "db.example", key.public()).is_err());
        // Deterministic vector: seed 01 repeated, endpoint seed 02 repeated.
        assert_eq!(
            hex(&key.sign(&signed(p.as_bytes())).to_bytes()),
            "d2b9bf4db76e707addc029eebe095e3febf6aa1c6a62d3ceb88df4abff59013d447cecbae299fe8ae4c58abc18814e13c90c1bea0d84898c5da113514725fa0e"
        );
        assert_eq!(object(&key, &p), b);
        println!(
            "vector_payload={p:?} vector_signature={}",
            hex(&key.sign(&signed(p.as_bytes())).to_bytes())
        );
        Ok(())
    }
    #[test]
    fn durable_rollback_equivocation_missing_corrupt_and_lock() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let key = iroh::SecretKey::from_bytes(&[1; 32]);
        let peer = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let dir = std::env::temp_dir().join(format!(
            "discovery40-{}",
            iroh::SecretKey::generate().public()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let state = dir.join("state.lock");
        let path = state.to_str().unwrap();
        assert!(State::open(path, "db.example", key.public(), 1).is_err());
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&state)?;
        write!(f, "db.example\n{}\n1\n1000\n", key.public())?;
        drop(f);
        let mut state = State::open(path, "db.example", key.public(), 1)?;
        assert!(State::open(path, "db.example", key.public(), 1).is_err());
        let m = Manifest::parse(&payload(key.public(), peer, 2), "db.example", key.public())?;
        state.accept(&m, 1001)?;
        assert!(
            State::open(path, "db.example", key.public(), 1).is_err(),
            "rename must not move the flock inode"
        );
        assert!(state.accept(&m, 1000).is_err());
        assert!(
            state
                .accept(
                    &Manifest::parse(&payload(key.public(), peer, 1), "db.example", key.public())?,
                    1002
                )
                .is_err()
        );
        let changed = Manifest::parse(
            &payload(key.public(), key.public(), 2),
            "db.example",
            key.public(),
        )?;
        assert!(state.accept(&changed, 1002).is_err());
        drop(state);
        let mut state = State::open(path, "db.example", key.public(), 1)?;
        assert_eq!(state.generation, 2);
        // Existing temp blocks atomic create; old durable bytes remain unchanged.
        let tmp = sibling(&state.path, &format!(".tmp-{}", std::process::id()));
        File::create(&tmp)?;
        assert!(state.accept(&m, 1003).is_err());
        drop(state);
        std::fs::write(path, b"corrupt")?;
        assert!(State::open(path, "db.example", key.public(), 1).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
    #[test]
    fn stalled_or_slow_clock_cannot_renew_expiry() -> Result<()> {
        let key = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let peer = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let m = Manifest::parse(&payload(key, peer, 1), "db.example", key)?;
        for seconds in (0..=360).step_by(30) {
            // Each iteration models accepting/refreshing identical content again.
            let clock = effective_wall(1000, 1000, Duration::from_secs(seconds))?;
            assert_eq!(m.eligible(clock).is_ok(), seconds < 300);
            let slow = effective_wall(1000 + seconds / 2, 1000, Duration::from_secs(seconds))?;
            assert_eq!(clock, slow);
        }
        let early = Manifest::parse(
            &payload(key, peer, 1).replace("1300\n127.0.0.1", "1120\n127.0.0.1"),
            "db.example",
            key,
        )?;
        assert!(
            early
                .eligible(effective_wall(1000, 1000, Duration::from_secs(119))?)
                .is_ok()
        );
        assert!(
            early
                .eligible(effective_wall(1000, 1000, Duration::from_secs(120))?)
                .is_err()
        );
        Ok(())
    }
    #[tokio::test]
    async fn initialization_uses_full_bootstrap_and_directory_policy() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "discovery-init-{}",
            iroh::SecretKey::generate().public()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let bootstrap = dir.join("bootstrap");
        let state = dir.join("state");
        let key = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let valid = format!(
            "pg-iroh-bootstrap-v1\ndb.example\n{key}\n1\npostgres.example\nhttps://localhost/manifest\n"
        );
        for bad in [
            valid.replace("https://localhost/manifest\n", ""),
            valid.replace("https:", "http:"),
            valid.replace("pg-iroh-bootstrap-v1", "unknown"),
            format!("{valid}extra\nextra\n"),
        ] {
            std::fs::write(&bootstrap, bad)?;
            assert!(init(bootstrap.to_str().unwrap(), state.to_str().unwrap()).is_err());
            assert!(!state.exists());
        }
        std::fs::write(&bootstrap, valid)?;
        assert!(init(bootstrap.to_str().unwrap(), "relative-state").is_err());
        init(bootstrap.to_str().unwrap(), state.to_str().unwrap())?;
        // Exercises real reqwest/rustls client construction before Iroh startup.
        drop(Resolver::open(
            bootstrap.to_str().unwrap(),
            state.to_str().unwrap(),
        )?);
        assert!(init(bootstrap.to_str().unwrap(), state.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
