use common::pki::{
    CA_CERT, CA_KEY, CELL_CERT, CELL_KEY, EPM_CERT, EPM_KEY, EPM_NAME, REGIONAL_CERT, REGIONAL_KEY,
    REGIONAL_NAME,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use time::{Duration, OffsetDateTime};

pub const LIFE_DAYS: i64 = 365;
const CA_NAME: &str = "1dome cell lab ca";
const KEY_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("certificate: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("file: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0} already exists, not overwriting")]
    Exists(String),
}

fn window(params: &mut CertificateParams) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(LIFE_DAYS);
}

fn leaf(
    cn: &str,
    names: Vec<String>,
    usage: Vec<ExtendedKeyUsagePurpose>,
    ca: &Certificate,
    ca_key: &KeyPair,
) -> Result<(String, String), CertError> {
    let key = KeyPair::generate()?;
    let mut p = CertificateParams::new(names)?;
    p.distinguished_name.push(DnType::CommonName, cn);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = usage;
    window(&mut p);
    let cert = p.signed_by(&key, ca, ca_key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn put(dir: &Path, name: &str, text: &str, secret: bool) -> Result<(), CertError> {
    let path = dir.join(name);
    fs::write(&path, text)?;
    if secret {
        fs::set_permissions(&path, fs::Permissions::from_mode(KEY_MODE))?;
    }
    Ok(())
}

pub fn generate_under(dir: &Path, cell_id: &str, home: &Path) -> Result<Vec<String>, CertError> {
    if dir.join(CA_CERT).exists() {
        return Err(CertError::Exists(dir.join(CA_CERT).display().to_string()));
    }
    let ca_pem = fs::read_to_string(home.join(CA_CERT))?;
    let ca_key = KeyPair::from_pem(&fs::read_to_string(home.join(CA_KEY))?)?;
    let ca = CertificateParams::from_ca_cert_pem(&ca_pem)?.self_signed(&ca_key)?;
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))?;
    let server = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let epm = leaf(EPM_NAME, vec![EPM_NAME.into()], server, &ca, &ca_key)?;
    let client = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cell = leaf(cell_id, vec![], client, &ca, &ca_key)?;
    let files = [
        (CA_CERT, ca_pem, false),
        (EPM_CERT, epm.0, false),
        (EPM_KEY, epm.1, true),
        (CELL_CERT, cell.0, false),
        (CELL_KEY, cell.1, true),
    ];
    for (name, text, secret) in &files {
        put(dir, name, text, *secret)?;
    }
    Ok(files.iter().map(|f| f.0.to_string()).collect())
}

pub fn generate(dir: &Path, cell_id: &str) -> Result<Vec<String>, CertError> {
    if dir.join(CA_CERT).exists() {
        return Err(CertError::Exists(dir.join(CA_CERT).display().to_string()));
    }
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))?;
    let ca_key = KeyPair::generate()?;
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.distinguished_name.push(DnType::CommonName, CA_NAME);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    window(&mut p);
    let ca = p.self_signed(&ca_key)?;
    let server = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let both = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let epm = leaf(EPM_NAME, vec![EPM_NAME.into()], server, &ca, &ca_key)?;
    let regional = leaf(
        REGIONAL_NAME,
        vec![REGIONAL_NAME.into()],
        both,
        &ca,
        &ca_key,
    )?;
    let cell = leaf(
        cell_id,
        vec![],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        &ca,
        &ca_key,
    )?;
    let files = [
        (CA_CERT, ca.pem(), false),
        (CA_KEY, ca_key.serialize_pem(), true),
        (EPM_CERT, epm.0, false),
        (EPM_KEY, epm.1, true),
        (REGIONAL_CERT, regional.0, false),
        (REGIONAL_KEY, regional.1, true),
        (CELL_CERT, cell.0, false),
        (CELL_KEY, cell.1, true),
    ];
    for (name, text, secret) in &files {
        put(dir, name, text, *secret)?;
    }
    Ok(files.iter().map(|f| f.0.to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::Router;
    use common::client::HttpClient;
    use common::pki::{read, CLIENTS_CA};
    use common::serve::{serve_tls, HANDSHAKE_TIMEOUT};
    use common::tls;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const CELL: &str = "cell-1";
    const WAIT: Duration = Duration::from_secs(3);
    const PATH: &str = "/ping";

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn scratch() -> std::path::PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ctl-certs-{}-{n}", std::process::id()))
    }

    async fn serve_regional(dir: &Path) -> std::net::SocketAddr {
        serve_as(dir, REGIONAL_CERT, REGIONAL_KEY).await
    }

    async fn serve_as(dir: &Path, cert: &str, key: &str) -> std::net::SocketAddr {
        let cfg = tls::server_config_strict(
            &read(dir, CA_CERT).unwrap(),
            &read(dir, cert).unwrap(),
            &read(dir, key).unwrap(),
        )
        .unwrap();
        let app = Router::new().route(PATH, post(|| async { "{}" }));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve_tls(
            "t",
            l,
            TlsAcceptor::from(cfg),
            app,
            HANDSHAKE_TIMEOUT,
        ));
        addr
    }

    #[tokio::test]
    async fn chain() {
        let dir = scratch();
        generate(&dir, CELL).unwrap();
        let addr = serve_regional(&dir).await;
        let ca = read(&dir, CA_CERT).unwrap();
        let pair = (
            read(&dir, CELL_CERT).unwrap(),
            read(&dir, CELL_KEY).unwrap(),
        );
        let cfg = tls::client_config(&ca, Some((&pair.0, &pair.1))).unwrap();
        let http = HttpClient::tls(addr, cfg, REGIONAL_NAME, WAIT).unwrap();
        let raw = http.post(PATH, b"{}".to_vec()).await.unwrap();
        assert_eq!(raw.status, 200);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn regional_calls_cell() {
        let dir = scratch();
        generate(&dir, CELL).unwrap();
        let addr = serve_as(&dir, EPM_CERT, EPM_KEY).await;
        let ca = read(&dir, CA_CERT).unwrap();
        let pair = (
            read(&dir, REGIONAL_CERT).unwrap(),
            read(&dir, REGIONAL_KEY).unwrap(),
        );
        let cfg = tls::client_config(&ca, Some((&pair.0, &pair.1))).unwrap();
        let http = HttpClient::tls(addr, cfg, EPM_NAME, WAIT).unwrap();
        let raw = http.post(PATH, b"{}".to_vec()).await.unwrap();
        assert_eq!(raw.status, 200);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn needs_cell() {
        let dir = scratch();
        generate(&dir, CELL).unwrap();
        let addr = serve_regional(&dir).await;
        let cfg = tls::client_config(&read(&dir, CA_CERT).unwrap(), None).unwrap();
        let http = HttpClient::tls(addr, cfg, REGIONAL_NAME, WAIT).unwrap();
        assert!(http.post(PATH, b"{}".to_vec()).await.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_overwrite() {
        let dir = scratch();
        generate(&dir, CELL).unwrap();
        let before = fs::read(dir.join(CA_KEY)).unwrap();
        assert!(matches!(generate(&dir, CELL), Err(CertError::Exists(_))));
        assert_eq!(fs::read(dir.join(CA_KEY)).unwrap(), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn under_region() {
        let (home, cell) = (scratch(), scratch());
        generate(&home, "region-a").unwrap();
        let names = generate_under(&cell, CELL, &home).unwrap();
        assert_eq!(names.len(), 5);
        assert!(!cell.join(CA_KEY).exists());
        assert_eq!(
            fs::read(cell.join(CA_CERT)).unwrap(),
            fs::read(home.join(CA_CERT)).unwrap()
        );
        let addr = serve_regional(&home).await;
        let ca = read(&cell, CA_CERT).unwrap();
        let pair = (
            read(&cell, CELL_CERT).unwrap(),
            read(&cell, CELL_KEY).unwrap(),
        );
        let cfg = tls::client_config(&ca, Some((&pair.0, &pair.1))).unwrap();
        let http = HttpClient::tls(addr, cfg, REGIONAL_NAME, WAIT).unwrap();
        assert_eq!(http.post(PATH, b"{}".to_vec()).await.unwrap().status, 200);
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&cell);
    }

    #[test]
    fn under_missing_region() {
        let (home, cell) = (scratch(), scratch());
        assert!(matches!(
            generate_under(&cell, CELL, &home),
            Err(CertError::Io(_))
        ));
        assert!(!cell.exists());
    }

    #[test]
    fn private() {
        let dir = scratch();
        let names = generate(&dir, CELL).unwrap();
        assert_eq!(names.len(), 8);
        let mode = |n: &str| fs::metadata(dir.join(n)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(CA_KEY), KEY_MODE);
        assert_eq!(mode(CELL_KEY), KEY_MODE);
        assert_eq!(mode(EPM_KEY), KEY_MODE);
        assert!(!dir.join(CLIENTS_CA).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
