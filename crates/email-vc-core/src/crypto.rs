use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer, SigningKey, Verifier as Ed25519Verifier, VerifyingKey,
};
use p256::ecdsa::{
    signature::Verifier as P256Verifier, Signature as P256Signature,
    VerifyingKey as P256VerifyingKey,
};
use rand_core::OsRng;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    pub d: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwsHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cty: Option<String>,
}

impl PrivateJwk {
    pub fn generate(kid_hint: Option<&str>) -> Result<Self> {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verify = signing_key.verifying_key();
        let x = b64(verify.as_bytes());
        let d = b64(&signing_key.to_bytes());
        let mut jwk = Self {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x,
            y: None,
            d,
            kid: None,
        };
        let thumb = jwk.public_jwk().thumbprint()?;
        jwk.kid = Some(kid_hint.map(ToOwned::to_owned).unwrap_or(thumb));
        Ok(jwk)
    }

    pub fn public_jwk(&self) -> PublicJwk {
        PublicJwk {
            kty: self.kty.clone(),
            crv: self.crv.clone(),
            x: self.x.clone(),
            y: self.y.clone(),
            kid: self.kid.clone(),
        }
    }

    pub fn signing_key(&self) -> Result<SigningKey> {
        ensure_ed25519(&self.kty, &self.crv)?;
        let mut bytes = unb64(&self.d)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 private key length"))?;
        let key = SigningKey::from_bytes(&arr);
        bytes.zeroize();
        Ok(key)
    }

    pub fn sign_jws<T: Serialize>(&self, payload: &T, typ: Option<&str>) -> Result<String> {
        let header = JwsHeader {
            alg: "EdDSA".to_string(),
            kid: self.kid.clone(),
            typ: typ.map(ToOwned::to_owned),
            cty: None,
        };
        let header_b64 = b64(&serde_json::to_vec(&header)?);
        let payload_b64 = b64(&serde_json::to_vec(payload)?);
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let sig = self.signing_key()?.sign(signing_input.as_bytes());
        Ok(format!("{}.{}", signing_input, b64(&sig.to_bytes())))
    }
}

impl PublicJwk {
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        ensure_ed25519(&self.kty, &self.crv)?;
        let bytes = unb64(&self.x)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 public key length"))?;
        Ok(VerifyingKey::from_bytes(&arr)?)
    }

    pub fn p256_verifying_key(&self) -> Result<P256VerifyingKey> {
        ensure_p256(&self.kty, &self.crv)?;
        let x = unb64(&self.x)?;
        let y = unb64(self.y.as_deref().context("P-256 public JWK missing y")?)?;
        if x.len() != 32 || y.len() != 32 {
            bail!("invalid P-256 public key coordinate length");
        }
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        Ok(P256VerifyingKey::from_sec1_bytes(&sec1).context("invalid P-256 public key")?)
    }

    pub fn thumbprint(&self) -> Result<String> {
        match (self.kty.as_str(), self.crv.as_str()) {
            ("OKP", "Ed25519") => {
                let canonical = serde_json::json!({
                    "crv": self.crv,
                    "kty": self.kty,
                    "x": self.x,
                });
                let mut hasher = Sha256::new();
                hasher.update(serde_json::to_vec(&canonical)?);
                Ok(b64(&hasher.finalize()))
            }
            ("EC", "P-256") => {
                let y = self.y.as_deref().context("P-256 public JWK missing y")?;
                let canonical = serde_json::json!({
                    "crv": self.crv,
                    "kty": self.kty,
                    "x": self.x,
                    "y": y,
                });
                let mut hasher = Sha256::new();
                hasher.update(serde_json::to_vec(&canonical)?);
                Ok(b64(&hasher.finalize()))
            }
            _ => bail!("unsupported JWK kty/crv: {}/{}", self.kty, self.crv),
        }
    }

    pub fn did_key(&self) -> Result<String> {
        match (self.kty.as_str(), self.crv.as_str()) {
            ("OKP", "Ed25519") => {
                let raw = unb64(&self.x)?;
                let mut multicodec = vec![0xed, 0x01]; // ed25519-pub multicodec varint
                multicodec.extend_from_slice(&raw);
                Ok(format!(
                    "did:key:z{}",
                    bs58::encode(multicodec).into_string()
                ))
            }
            ("EC", "P-256") => {
                let x = unb64(&self.x)?;
                let y = unb64(self.y.as_deref().context("P-256 public JWK missing y")?)?;
                if x.len() != 32 || y.len() != 32 {
                    bail!("invalid P-256 public key coordinate length");
                }
                let y_is_odd = (y[31] & 1) == 1;
                let mut compressed = Vec::with_capacity(33);
                compressed.push(if y_is_odd { 0x03 } else { 0x02 });
                compressed.extend_from_slice(&x);
                let mut multicodec = vec![0x80, 0x24]; // p256-pub multicodec varint, 0x1200
                multicodec.extend_from_slice(&compressed);
                Ok(format!(
                    "did:key:z{}",
                    bs58::encode(multicodec).into_string()
                ))
            }
            _ => bail!("unsupported JWK kty/crv: {}/{}", self.kty, self.crv),
        }
    }
}

pub fn verify_jws<T: DeserializeOwned>(
    jws: &str,
    public_jwk: &PublicJwk,
) -> Result<(JwsHeader, T)> {
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        bail!("JWS must have three parts");
    }
    let header: JwsHeader = serde_json::from_slice(&unb64(parts[0])?)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = unb64(parts[2])?;

    match header.alg.as_str() {
        "EdDSA" => {
            let sig =
                Ed25519Signature::from_slice(&sig_bytes).context("invalid Ed25519 signature")?;
            public_jwk
                .verifying_key()?
                .verify(signing_input.as_bytes(), &sig)
                .context("JWS Ed25519 signature verification failed")?;
        }
        "ES256" => {
            let sig = P256Signature::from_slice(&sig_bytes).context("invalid ES256 signature")?;
            public_jwk
                .p256_verifying_key()?
                .verify(signing_input.as_bytes(), &sig)
                .context("JWS ES256 signature verification failed")?;
        }
        _ => bail!("unsupported JWS alg: {}", header.alg),
    }

    let payload: T = serde_json::from_slice(&unb64(parts[1])?)?;
    Ok((header, payload))
}

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(s.as_bytes())?)
}

pub fn sha256_b64url(bytes: impl AsRef<[u8]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes.as_ref());
    b64(hasher.finalize())
}

pub fn random_code() -> String {
    use rand_core::RngCore;
    let mut buf = [0u8; 4];
    OsRng.fill_bytes(&mut buf);
    let n = u32::from_be_bytes(buf) % 1_000_000;
    format!("{:06}", n)
}

pub fn random_nonce() -> String {
    use rand_core::RngCore;
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    b64(buf)
}

fn ensure_ed25519(kty: &str, crv: &str) -> Result<()> {
    if kty != "OKP" || crv != "Ed25519" {
        bail!("expected OKP/Ed25519 JWK, got {}/{}", kty, crv);
    }
    Ok(())
}

fn ensure_p256(kty: &str, crv: &str) -> Result<()> {
    if kty != "EC" || crv != "P-256" {
        bail!("expected EC/P-256 JWK, got {}/{}", kty, crv);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_jws() {
        let key = PrivateJwk::generate(Some("test-key")).unwrap();
        let payload = serde_json::json!({"hello":"world"});
        let jws = key.sign_jws(&payload, Some("test+jwt")).unwrap();
        let (_, out): (JwsHeader, serde_json::Value) = verify_jws(&jws, &key.public_jwk()).unwrap();
        assert_eq!(out["hello"], "world");
    }

    #[test]
    fn creates_did_key() {
        let key = PrivateJwk::generate(None).unwrap();
        assert!(key.public_jwk().did_key().unwrap().starts_with("did:key:z"));
    }
}
