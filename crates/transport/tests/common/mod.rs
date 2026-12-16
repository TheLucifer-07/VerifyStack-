#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use reqwest::Certificate;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use vs_core::{ExecutionPlan, TenantIsolationRule};

/// Ephemeral in-memory X.509 v3 test PKI bundle generated at test runtime using `aws-lc-rs`.
/// Avoids committing any static private key files into version control.
pub struct EphemeralTlsBundle {
    pub ca_reqwest_cert: Certificate,
    pub localhost_cert_chain: Vec<CertificateDer<'static>>,
    pub localhost_key: PrivateKeyDer<'static>,
    pub wrong_host_cert_chain: Vec<CertificateDer<'static>>,
    pub wrong_host_key: PrivateKeyDer<'static>,
    pub untrusted_cert_chain: Vec<CertificateDer<'static>>,
    pub untrusted_key: PrivateKeyDer<'static>,
    pub expired_cert_chain: Vec<CertificateDer<'static>>,
    pub expired_key: PrivateKeyDer<'static>,
}

impl EphemeralTlsBundle {
    pub fn generate() -> Self {
        let rng = SystemRandom::new();
        let (ca_pair, ca_pkcs8) = gen_p256(&rng);
        let ca_der = build_cert_der(
            &ca_pair,
            &ca_pair,
            &rng,
            b"VerifyStack Test CA",
            b"VerifyStack Test CA",
            *b"20240101000000Z",
            *b"20350101000000Z",
            true,
            None,
            None,
        );
        let _ = ca_pkcs8;

        let (lh_pair, lh_pkcs8) = gen_p256(&rng);
        let lh_der = build_cert_der(
            &lh_pair,
            &ca_pair,
            &rng,
            b"VerifyStack Test CA",
            b"localhost",
            *b"20240101000000Z",
            *b"20350101000000Z",
            false,
            Some("localhost"),
            Some(Ipv4Addr::LOCALHOST),
        );

        let (wrong_pair, wrong_pkcs8) = gen_p256(&rng);
        let wrong_der = build_cert_der(
            &wrong_pair,
            &ca_pair,
            &rng,
            b"VerifyStack Test CA",
            b"wrong.example.test",
            *b"20240101000000Z",
            *b"20350101000000Z",
            false,
            Some("wrong.example.test"),
            None,
        );

        let (untrusted_pair, untrusted_pkcs8) = gen_p256(&rng);
        let untrusted_der = build_cert_der(
            &untrusted_pair,
            &untrusted_pair,
            &rng,
            b"Untrusted Rogue CA",
            b"localhost",
            *b"20240101000000Z",
            *b"20350101000000Z",
            false,
            Some("localhost"),
            Some(Ipv4Addr::LOCALHOST),
        );

        let (exp_pair, exp_pkcs8) = gen_p256(&rng);
        let exp_der = build_cert_der(
            &exp_pair,
            &ca_pair,
            &rng,
            b"VerifyStack Test CA",
            b"localhost",
            *b"20190101000000Z",
            *b"20200101000000Z",
            false,
            Some("localhost"),
            Some(Ipv4Addr::LOCALHOST),
        );

        let ca_reqwest_cert =
            Certificate::from_der(&ca_der).unwrap_or_else(|e| panic!("invalid test CA DER: {e}"));
        let ca_cert_der = CertificateDer::from(ca_der);

        Self {
            ca_reqwest_cert,
            localhost_cert_chain: vec![CertificateDer::from(lh_der), ca_cert_der.clone()],
            localhost_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(lh_pkcs8)),
            wrong_host_cert_chain: vec![CertificateDer::from(wrong_der), ca_cert_der.clone()],
            wrong_host_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(wrong_pkcs8)),
            untrusted_cert_chain: vec![CertificateDer::from(untrusted_der)],
            untrusted_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(untrusted_pkcs8)),
            expired_cert_chain: vec![CertificateDer::from(exp_der), ca_cert_der],
            expired_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(exp_pkcs8)),
        }
    }
}

pub fn build_tls_acceptor(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> tokio_rustls::TlsAcceptor {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("test TLS protocol versions failed: {e}"))
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap_or_else(|e| panic!("test server TLS config failed: {e}"));
    tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))
}

fn gen_p256(rng: &SystemRandom) -> (EcdsaKeyPair, Vec<u8>) {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .unwrap_or_else(|e| panic!("P-256 generation failed: {e}"));
    let bytes = pkcs8.as_ref().to_vec();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &bytes)
        .unwrap_or_else(|e| panic!("P-256 decode failed: {e}"));
    (pair, bytes)
}

#[allow(clippy::too_many_arguments)]
fn build_cert_der(
    subject_key: &EcdsaKeyPair,
    issuer_key: &EcdsaKeyPair,
    rng: &SystemRandom,
    issuer_cn: &[u8],
    subject_cn: &[u8],
    not_before_utc: [u8; 15],
    not_after_utc: [u8; 15],
    is_ca: bool,
    san_dns: Option<&str>,
    san_ip: Option<Ipv4Addr>,
) -> Vec<u8> {
    // Version [0] EXPLICIT INTEGER 2 (v3)
    let version = tlv(0xA0, &tlv(0x02, &[2]));
    // Serial INTEGER
    let serial_bytes = [0x01u8, 0x02, 0x03, if is_ca { 0x01 } else { 0x07 }];
    let serial = tlv(0x02, &serial_bytes);
    // Signature AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let sig_alg = tlv(
        0x30,
        &oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
    );
    let issuer = encode_cn(issuer_cn);
    let subject = encode_cn(subject_cn);
    // Validity: GeneralizedTime
    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&tlv(0x18, &not_before_utc));
    validity_inner.extend_from_slice(&tlv(0x18, &not_after_utc));
    let validity = tlv(0x30, &validity_inner);

    // SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let mut ec_alg = Vec::new();
    ec_alg.extend_from_slice(&oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]));
    ec_alg.extend_from_slice(&oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]));
    let mut pub_bits = vec![0x00u8];
    pub_bits.extend_from_slice(subject_key.public_key().as_ref());
    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&tlv(0x30, &ec_alg));
    spki_inner.extend_from_slice(&tlv(0x03, &pub_bits));
    let spki = tlv(0x30, &spki_inner);

    // Extensions [3] EXPLICIT SEQUENCE OF Extension
    let mut exts_seq = Vec::new();
    // BasicConstraints (2.5.29.19), critical
    let bc_val = if is_ca {
        tlv(0x30, &tlv(0x01, &[0xFF]))
    } else {
        tlv(0x30, &[])
    };
    exts_seq.extend_from_slice(&encode_extension(&[0x55, 0x1D, 0x13], true, &bc_val));

    // KeyUsage (2.5.29.15), critical
    let ku_bits = if is_ca {
        // keyCertSign (bit 5) + cRLSign (bit 6) => 0x06 with 1 unused bit
        tlv(0x03, &[0x01, 0x06])
    } else {
        // digitalSignature (bit 0) => 0x80 with 7 unused bits
        tlv(0x03, &[0x07, 0x80])
    };
    exts_seq.extend_from_slice(&encode_extension(&[0x55, 0x1D, 0x0F], true, &ku_bits));

    // SubjectAltName (2.5.29.17)
    if san_dns.is_some() || san_ip.is_some() {
        let mut san_items = Vec::new();
        if let Some(dns) = san_dns {
            san_items.extend_from_slice(&tlv(0x82, dns.as_bytes()));
        }
        if let Some(ip) = san_ip {
            san_items.extend_from_slice(&tlv(0x87, &ip.octets()));
        }
        let san_val = tlv(0x30, &san_items);
        exts_seq.extend_from_slice(&encode_extension(&[0x55, 0x1D, 0x11], false, &san_val));
    }
    let extensions = tlv(0xA3, &tlv(0x30, &exts_seq));

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&issuer);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&subject);
    tbs_inner.extend_from_slice(&spki);
    tbs_inner.extend_from_slice(&extensions);
    let tbs = tlv(0x30, &tbs_inner);

    let sig = issuer_key
        .sign(rng, &tbs)
        .unwrap_or_else(|e| panic!("X.509 TBS sign failed: {e}"));
    let mut sig_bits = vec![0x00u8];
    sig_bits.extend_from_slice(sig.as_ref());

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&tlv(0x03, &sig_bits));
    tlv(0x30, &cert_inner)
}

fn encode_cn(cn: &[u8]) -> Vec<u8> {
    let mut atv = Vec::new();
    atv.extend_from_slice(&oid(&[0x55, 0x04, 0x03]));
    atv.extend_from_slice(&tlv(0x0C, cn));
    tlv(0x30, &tlv(0x31, &tlv(0x30, &atv)))
}

fn encode_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&oid(oid_bytes));
    if critical {
        inner.extend_from_slice(&tlv(0x01, &[0xFF]));
    }
    inner.extend_from_slice(&tlv(0x04, value_der));
    tlv(0x30, &inner)
}

fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

pub fn ti001_plan() -> ExecutionPlan {
    let raw = include_str!("../../../../rules/TI-001.json");
    let rule = TenantIsolationRule::from_json_str(raw)
        .unwrap_or_else(|e| panic!("TI-001 parse failed: {e}"));
    ExecutionPlan::from_rule(&rule).unwrap_or_else(|e| panic!("TI-001 plan failed: {e}"))
}

pub async fn bind_loopback() -> (TcpListener, SocketAddr) {
    let mut last_err = None;
    for attempt in 0..16 {
        match TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await {
            Ok(l) => {
                let addr = l
                    .local_addr()
                    .unwrap_or_else(|e| panic!("local_addr failed: {e}"));
                return (l, addr);
            }
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(5 * (attempt + 1))).await;
            }
        }
    }
    panic!("bind loopback failed: {last_err:?}");
}
