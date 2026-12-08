use crate::{
    frame::{self, HEADER_LEN, Header, NodeId},
    replay::ReplayWindow,
};
use anyhow::{Context, Result, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState, StatelessTransportState};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const NOISE: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
fn noise_builder<'a>() -> Result<Builder<'a>> {
    // Select the accelerated AEAD explicitly. Do not globally change Snow's
    // default resolver: reference engines in a shared harness keep their own.
    use snow::resolvers::{DefaultResolver, FallbackResolver, RingResolver};
    Ok(Builder::with_resolver(
        NOISE.parse()?,
        Box::new(FallbackResolver::new(
            Box::new(RingResolver),
            Box::new(DefaultResolver),
        )),
    ))
}
pub const REKEY_AFTER: Duration = Duration::from_secs(120);
pub const REJECT_AFTER: Duration = Duration::from_secs(180);
pub const REKEY_MESSAGES: u64 = 1 << 30;

pub struct NetworkKey {
    pub psk: Zeroizing<[u8; 32]>,
    pub id: String,
}
impl NetworkKey {
    pub fn room_id(network: &str) -> String {
        hex::encode(Sha256::digest(
            [
                b"D2D/1 named room v2:".as_slice(),
                network.trim().as_bytes(),
            ]
            .concat(),
        ))
    }
    pub fn room_credential(&self) -> String {
        hex::encode(mac(self.psk.as_ref(), b"D2D/1 room admission v2"))
    }
    pub fn derive(network: &str, password: &str) -> Result<Self> {
        let salt =
            Sha256::digest([b"D2D/1 network salt:".as_slice(), network.trim().as_bytes()].concat());
        let params = Params::new(65536, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut psk = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt[..16], psk.as_mut())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let id = Self::room_id(network);
        Ok(Self { psk, id })
    }
    pub fn from_bytes(psk: [u8; 32]) -> Self {
        let id = hex::encode(mac(&psk, b"D2D/1 rendezvous capability"));
        Self {
            psk: Zeroizing::new(psk),
            id,
        }
    }
}

pub struct Identity {
    private: Zeroizing<[u8; 32]>,
    pub public: [u8; 32],
    pub id: NodeId,
}
impl Identity {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self::from_private(key)
    }
    pub fn from_private(private: [u8; 32]) -> Self {
        let secret = x25519_dalek::StaticSecret::from(private);
        let public = *x25519_dalek::PublicKey::from(&secret).as_bytes();
        Self {
            private: Zeroizing::new(private),
            public,
            id: NodeId::from_public_key(&public),
        }
    }
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let mut data = Zeroizing::new(Vec::new());
            std::fs::File::open(path)?.take(33).read_to_end(&mut data)?;
            ensure!(data.len() == 32, "invalid identity file");
            return Ok(Self::from_private(data.as_slice().try_into()?));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let identity = Self::generate();
        options
            .open(path)
            .context("无法创建设备密钥文件")?
            .write_all(identity.private.as_ref())?;
        Ok(identity)
    }
}

pub fn mac(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(bytes);
    m.finalize().into_bytes().into()
}
pub fn verify_mac(key: &[u8], bytes: &[u8], tag: &[u8]) -> Result<()> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(bytes);
    m.verify_slice(tag)
        .map_err(|_| anyhow::anyhow!("authentication failed"))
}
fn prologue(key: &NetworkKey, a: NodeId, b: NodeId, session: u64) -> Vec<u8> {
    [
        b"D2D/1 Noise session:".as_slice(),
        key.id.as_bytes(),
        &a.0,
        &b.0,
        &session.to_be_bytes(),
    ]
    .concat()
}

pub struct PendingHandshake {
    state: HandshakeState,
    pub session: u64,
    local: NodeId,
    peer: NodeId,
    expected_key: [u8; 32],
}
impl PendingHandshake {
    pub fn initiate(
        local: &Identity,
        remote: &[u8; 32],
        key: &NetworkKey,
    ) -> Result<(Self, Vec<u8>)> {
        let peer = NodeId::from_public_key(remote);
        let session = rand::random::<u64>();
        let p = prologue(key, local.id, peer, session);
        let mut state = noise_builder()?
            .local_private_key(local.private.as_ref())?
            .remote_public_key(remote)?
            .psk(2, &key.psk)?
            .prologue(&p)?
            .build_initiator()?;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let mut payload = [0u8; 512];
        let n = state.write_message(&timestamp.to_be_bytes(), &mut payload)?;
        let header = Header {
            kind: frame::HANDSHAKE_INIT,
            source: local.id,
            destination: peer,
            session,
            counter: 0,
        };
        let mut out = Vec::with_capacity(HEADER_LEN + n);
        header.encode(&mut out);
        out.extend_from_slice(&payload[..n]);
        Ok((
            Self {
                state,
                session,
                local: local.id,
                peer,
                expected_key: *remote,
            },
            out,
        ))
    }
    pub fn finish(mut self, packet: &[u8]) -> Result<Session> {
        let h = Header::parse(packet)?;
        ensure!(
            h.kind == frame::HANDSHAKE_REPLY
                && h.session == self.session
                && h.source == self.peer
                && h.destination == self.local
                && h.counter == 0,
            "wrong handshake response"
        );
        self.state
            .read_message(&packet[HEADER_LEN..], &mut [0u8; 512])?;
        ensure!(
            self.state.get_remote_static() == Some(self.expected_key.as_slice()),
            "peer key mismatch"
        );
        Session::new(self.state, self.local, self.peer, self.session)
    }
}
pub fn respond(
    local: &Identity,
    expected_key: &[u8; 32],
    key: &NetworkKey,
    packet: &[u8],
) -> Result<(Session, Vec<u8>)> {
    let h = Header::parse(packet)?;
    ensure!(
        h.kind == frame::HANDSHAKE_INIT
            && h.destination == local.id
            && h.source == NodeId::from_public_key(expected_key)
            && h.counter == 0,
        "wrong handshake initiation"
    );
    let p = prologue(key, h.source, local.id, h.session);
    let mut state = noise_builder()?
        .local_private_key(local.private.as_ref())?
        .psk(2, &key.psk)?
        .prologue(&p)?
        .build_responder()?;
    let mut handshake_payload = [0u8; 512];
    let payload_len = state.read_message(&packet[HEADER_LEN..], &mut handshake_payload)?;
    ensure!(payload_len == 8, "missing handshake freshness timestamp");
    let timestamp = u64::from_be_bytes(handshake_payload[..8].try_into()?);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    ensure!(
        timestamp.abs_diff(now) <= 180,
        "stale handshake or clock skew exceeding 180 seconds"
    );
    ensure!(
        state.get_remote_static() == Some(expected_key.as_slice()),
        "peer identity mismatch"
    );
    let mut payload = [0u8; 512];
    let n = state.write_message(&[], &mut payload)?;
    let reply = Header {
        kind: frame::HANDSHAKE_REPLY,
        source: local.id,
        destination: h.source,
        session: h.session,
        counter: 0,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + n);
    reply.encode(&mut out);
    out.extend_from_slice(&payload[..n]);
    Ok((Session::new(state, local.id, h.source, h.session)?, out))
}

pub struct Session {
    pub id: u64,
    pub peer: NodeId,
    local: NodeId,
    state: StatelessTransportState,
    counter: u64,
    replay: ReplayWindow,
    created: Instant,
}
impl Session {
    fn new(state: HandshakeState, local: NodeId, peer: NodeId, id: u64) -> Result<Self> {
        Ok(Self {
            id,
            peer,
            local,
            state: state.into_stateless_transport_mode()?,
            counter: 0,
            replay: ReplayWindow::default(),
            created: Instant::now(),
        })
    }
    pub fn needs_rekey(&self) -> bool {
        self.created.elapsed() >= REKEY_AFTER || self.counter >= REKEY_MESSAGES
    }
    /// A unique fragment-message ID in this key epoch, without another RNG or nonce space.
    pub fn next_counter(&self) -> u64 {
        self.counter
    }
    pub fn expired(&self) -> bool {
        self.created.elapsed() >= REJECT_AFTER || self.counter >= REKEY_MESSAGES * 2
    }
    pub fn encrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            payload.len() + HEADER_LEN + 16 <= crate::MAX_FRAME,
            "payload too large"
        );
        ensure!(!self.expired(), "session expired; new handshake required");
        let h = Header {
            kind: frame::TRANSPORT,
            source: self.local,
            destination: self.peer,
            session: self.id,
            counter: self.counter,
        };
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + 16);
        h.encode(&mut out);
        out.resize(HEADER_LEN + payload.len() + 16, 0);
        let (header, encrypted) = out.split_at_mut(HEADER_LEN);
        let n = self.state.write_message_with_additional_data(
            self.counter,
            header,
            payload,
            encrypted,
        )?;
        // Consume the nonce even if delivery fails. Never encrypt a second message under it.
        self.counter += 1;
        out.truncate(HEADER_LEN + n);
        Ok(out)
    }
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        ensure!(!self.expired(), "session expired");
        let h = Header::parse(packet)?;
        ensure!(
            h.kind == frame::TRANSPORT
                && h.source == self.peer
                && h.destination == self.local
                && h.session == self.id,
            "wrong session context"
        );
        ensure!(self.replay.accepts(h.counter), "replayed packet");
        // Ring can decrypt into this buffer directly, with no intermediate
        // MAX_FRAME stack copy or second allocation for the authentication tag.
        let mut plaintext = vec![0u8; packet.len() - HEADER_LEN];
        let n = self.state.read_message_with_additional_data(
            h.counter,
            &packet[..HEADER_LEN],
            &packet[HEADER_LEN..],
            &mut plaintext,
        )?;
        self.replay.commit(h.counter);
        plaintext.truncate(n);
        Ok(plaintext)
    }
}

pub const RELAY_MAGIC: [u8; 4] = *b"-2R1";
pub const RELAY_HEADER: usize = 29;
pub const RELAY_REGISTER: u8 = 1;
pub const RELAY_DATA: u8 = 2;
pub const RELAY_OBSERVED: u8 = 3;
pub fn relay_wrap(kind: u8, node: NodeId, seq: u64, token: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 61);
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(kind);
    out.extend_from_slice(&node.0);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    let tag = mac(token, &out);
    out.extend_from_slice(&tag);
    out
}
pub fn relay_unwrap<'a>(bytes: &'a [u8], token: &[u8]) -> Result<(u8, NodeId, u64, &'a [u8])> {
    if bytes.len() < 61 || bytes.len() > crate::MAX_FRAME + 128 || bytes[..4] != RELAY_MAGIC {
        bail!("invalid relay datagram");
    }
    verify_mac(
        token,
        &bytes[..bytes.len() - 32],
        &bytes[bytes.len() - 32..],
    )?;
    Ok((
        bytes[4],
        NodeId(bytes[5..21].try_into()?),
        u64::from_be_bytes(bytes[21..29].try_into()?),
        &bytes[29..bytes.len() - 32],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accelerated_sessions_interoperate_with_original_resolver() {
        let a = Identity::generate();
        let b = Identity::generate();
        let key = NetworkKey::from_bytes([9; 32]);
        let epoch = 928143;
        let p = prologue(&key, a.id, b.id, epoch);
        let mut legacy = Builder::with_resolver(
            NOISE.parse().unwrap(),
            Box::new(snow::resolvers::DefaultResolver),
        )
        .local_private_key(a.private.as_ref())
        .unwrap()
        .remote_public_key(&b.public)
        .unwrap()
        .psk(2, &key.psk)
        .unwrap()
        .prologue(&p)
        .unwrap()
        .build_initiator()
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut body = [0u8; 512];
        let size = legacy.write_message(&now.to_be_bytes(), &mut body).unwrap();
        let mut packet = Vec::new();
        Header {
            kind: frame::HANDSHAKE_INIT,
            source: a.id,
            destination: b.id,
            session: epoch,
            counter: 0,
        }
        .encode(&mut packet);
        packet.extend_from_slice(&body[..size]);
        let (mut modern, reply) = respond(&b, &a.public, &key, &packet).unwrap();
        legacy
            .read_message(&reply[HEADER_LEN..], &mut body)
            .unwrap();
        let mut original = Session::new(legacy, a.id, b.id, epoch).unwrap();
        for length in [0, 1, 64, 1201, 1281] {
            let payload = vec![0xab; length];
            assert_eq!(
                modern
                    .decrypt(&original.encrypt(&payload).unwrap())
                    .unwrap(),
                payload
            );
            assert_eq!(
                original
                    .decrypt(&modern.encrypt(&payload).unwrap())
                    .unwrap(),
                payload
            );
        }
    }
    fn pair() -> (Session, Session) {
        let a = Identity::generate();
        let b = Identity::generate();
        let key = NetworkKey::from_bytes([7; 32]);
        let (pending, init) = PendingHandshake::initiate(&a, &b.public, &key).unwrap();
        let (responder, reply) = respond(&b, &a.public, &key, &init).unwrap();
        (pending.finish(&reply).unwrap(), responder)
    }
    #[test]
    fn duplex_reorder_replay_tampering() {
        let (mut a, mut b) = pair();
        let first = a.encrypt(b"first").unwrap();
        let second = a.encrypt(b"second").unwrap();
        assert_eq!(b.decrypt(&second).unwrap(), b"second");
        assert_eq!(b.decrypt(&first).unwrap(), b"first");
        assert!(b.decrypt(&first).is_err());
        let third = a.encrypt(b"third").unwrap();
        let mut tampered = third.clone();
        tampered[52] = 127;
        assert!(b.decrypt(&tampered).is_err());
        assert_eq!(b.decrypt(&third).unwrap(), b"third");
        let reply = b.encrypt(b"reply").unwrap();
        assert_eq!(a.decrypt(&reply).unwrap(), b"reply");
    }
    #[test]
    fn wrong_password_and_identity_fail() {
        let a = Identity::generate();
        let b = Identity::generate();
        let c = Identity::generate();
        let k1 = NetworkKey::from_bytes([1; 32]);
        let k2 = NetworkKey::from_bytes([2; 32]);
        let (pending, init) = PendingHandshake::initiate(&a, &b.public, &k1).unwrap();
        assert!(respond(&b, &c.public, &k1, &init).is_err());
        match respond(&b, &a.public, &k2, &init) {
            Err(_) => {}
            Ok((_, reply)) => assert!(pending.finish(&reply).is_err()),
        }
    }
    #[test]
    fn header_and_ciphertext_are_authenticated() {
        let (mut a, mut b) = pair();
        let p = a.encrypt(b"content").unwrap();
        for i in 0..p.len() {
            let mut changed = p.clone();
            changed[i] ^= 1;
            assert!(b.decrypt(&changed).is_err(), "byte {i}");
        }
        assert_eq!(b.decrypt(&p).unwrap(), b"content");
    }
    #[test]
    fn relay_tokens_and_payload_are_bound() {
        let p = relay_wrap(RELAY_DATA, NodeId([2; 16]), 42, &[7; 32], b"sealed");
        assert_eq!(relay_unwrap(&p, &[7; 32]).unwrap().3, b"sealed");
        assert!(relay_unwrap(&p, &[8; 32]).is_err());
        let mut bad = p;
        bad[8] ^= 1;
        assert!(relay_unwrap(&bad, &[7; 32]).is_err());
    }
}
