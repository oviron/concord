use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_tls::server::Certs;
use concord_tls::{CertPolicy, TlsOptions, TrustStore};
use rcgen::KeyPair;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use x509_parser::time::ASN1Time;

use crate::types::NodeConfig;

const DIRECTORY: &str = "certs";
const ACCOUNT_KEY: &str = "acme-account.key.pem";

pub(super) struct Ordered {
    pub(super) chain: String,
    pub(super) key: String,
}

/// A certificate that a client with the node's trust would take for the name now.
pub(super) struct Pair {
    pub(super) leaf: CertificateDer<'static>,
    pub(super) from: SystemTime,
    pub(super) until: SystemTime,
    pub(super) certs: Certs,
}

fn unusable(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

fn lifetime(leaf: &CertificateDer<'_>) -> io::Result<(SystemTime, SystemTime)> {
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf).map_err(unusable)?;
    let at = |date: ASN1Time| {
        UNIX_EPOCH + Duration::from_secs(u64::try_from(date.timestamp()).unwrap_or_default())
    };
    let validity = parsed.validity();
    Ok((at(validity.not_before), at(validity.not_after)))
}

impl Pair {
    pub(super) fn check(
        name: &str,
        trust: &Arc<TrustStore>,
        chain: impl AsRef<[u8]>,
        key: impl AsRef<[u8]>,
    ) -> io::Result<Self> {
        let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(chain.as_ref()).collect();
        let certs = certs.map_err(unusable)?;
        let policy = CertPolicy::new(&TlsOptions::default(), trust.clone()).map_err(unusable)?;
        let server_name = ServerName::try_from(name).map_err(unusable)?;
        policy
            .verify(&certs, &server_name, policy.now())
            .map_err(unusable)?;
        let leaf = certs.into_iter().next().ok_or(io::ErrorKind::InvalidData)?;
        let (from, until) = lifetime(&leaf)?;
        let left = until
            .duration_since(trust.clock().now())
            .unwrap_or_default();
        let certs = Certs::until(chain.as_ref(), key.as_ref(), SystemTime::now() + left);
        Ok(Self {
            certs: certs.map_err(unusable)?,
            leaf,
            from,
            until,
        })
    }
}

/// An ephemeral node has none: what it orders lasts as long as it is in use.
#[derive(Clone)]
pub(super) struct Files {
    config: Arc<NodeConfig>,
}

impl Files {
    pub(super) fn new(config: Arc<NodeConfig>) -> Self {
        Self { config }
    }

    fn directory(&self) -> PathBuf {
        self.config.state_dir.join(DIRECTORY)
    }

    /// `None` where there is none to use. An error leaves that open, and so is no reason to order.
    pub(super) fn read(&self, name: &str, trust: &Arc<TrustStore>) -> io::Result<Option<Pair>> {
        let chain = self.kept(&format!("{name}.crt"))?;
        let Some((chain, key)) = chain.zip(self.kept(&format!("{name}.key"))?) else {
            return Ok(None);
        };
        let pair = Pair::check(name, trust, chain, key);
        let pair =
            pair.inspect_err(|err| tracing::debug!("[Tailscale] a certificate is no use: {err}"));
        Ok(pair.ok())
    }

    fn kept(&self, file: &str) -> io::Result<Option<Vec<u8>>> {
        if self.config.ephemeral {
            return Ok(None);
        }
        match self.config.home.read(self.directory().join(file)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// The key goes first: a chain without its key would be of no use, and the next start finds
    /// that the two do not match.
    pub(super) fn store(&self, name: &str, ordered: &Ordered) -> io::Result<()> {
        self.put(&format!("{name}.key"), &ordered.key)?;
        self.put(&format!("{name}.crt"), &ordered.chain)
    }

    fn put(&self, file: &str, text: &str) -> io::Result<()> {
        if self.config.ephemeral {
            return Ok(());
        }
        let directory = self.directory();
        self.config.home.create_dir_all(&directory)?;
        self.config
            .home
            .write_private(directory.join(file), text.as_bytes())
    }

    /// Makes one only where there is none: a key that cannot be read still has its account.
    pub(super) fn account_key(&self) -> io::Result<PrivatePkcs8KeyDer<'static>> {
        if let Some(pem) = self.kept(ACCOUNT_KEY)? {
            return PrivatePkcs8KeyDer::from_pem_slice(&pem).map_err(unusable);
        }
        let key = KeyPair::generate().map_err(io::Error::other)?;
        self.put(ACCOUNT_KEY, &key.serialize_pem())?;
        Ok(PrivatePkcs8KeyDer::from(key.serialize_der()))
    }
}
