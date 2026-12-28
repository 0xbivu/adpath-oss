use std::{path::Path, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openid::{
    Config, IdToken,
    biscuit::{
        CompactJson, Empty, SingleOrMultiple,
        jwa::{Algorithm, SignatureAlgorithm},
        jwk::{AlgorithmParameters, EllipticCurve, JWK, JWKSet, KeyOperations, PublicKeyUse},
    },
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::AsyncReadExt;
use url::{Origin, Url, form_urlencoded};
use zeroize::Zeroizing;

use crate::{import::read_bounded, store::validate_oidc_issuer};

const MAX_METADATA_BYTES: usize = 256 * 1024;
const MAX_JWKS_BYTES: usize = 1024 * 1024;
const MAX_TOKEN_BYTES: usize = 256 * 1024;
const SIGNING_ALGORITHMS: &[&str] = &["RS256", "RS384", "RS512", "ES256", "ES384"];
pub(crate) const CALLBACK: &str = "/auth/oidc/callback";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderSettings {
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_authentication: ClientAuthentication,
    client_secret_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    #[serde(default)]
    additional_endpoint_origins: Vec<String>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClientAuthentication {
    #[default]
    None,
    ClientSecretBasic,
    ClientSecretPost,
}

impl ClientAuthentication {
    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
        }
    }
}

#[derive(Serialize)]
pub struct ProviderCheck {
    pub issuer: String,
    pub redirect_uri: Url,
    pub signing_algorithms: Vec<String>,
    pub public_keys: usize,
}

pub struct Provider {
    check: ProviderCheck,
    client: reqwest::Client,
    metadata: Config,
    client_id: String,
    authentication: ClientAuthentication,
    secret: Option<Zeroizing<String>>,
}

/// Validate optional provider settings and published keys before enabling sign-in.
pub async fn check_provider(config_file: &Path, public_origin: &str) -> Result<ProviderCheck> {
    Ok(load_provider(config_file, public_origin).await?.check)
}

/// Load a configured provider for the account-mode server.
pub async fn load_provider(config_file: &Path, public_origin: &str) -> Result<Provider> {
    let bytes = Zeroizing::new(read_bounded(config_file, 16 * 1024).await?);
    let settings: ProviderSettings = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow!("invalid OIDC provider configuration"))?;
    validate_oidc_issuer(&settings.issuer)?;
    ensure!(
        !settings.client_id.trim().is_empty()
            && settings.client_id.len() <= 1024
            && !settings.client_id.chars().any(char::is_control),
        "invalid OIDC client ID"
    );
    let issuer = Url::parse(&settings.issuer)?;
    let origin = https_origin(public_origin)?;
    let redirect_uri = origin.join(CALLBACK)?;
    let directory = config_file.parent().unwrap_or_else(|| Path::new("."));
    let secret = match (
        settings.client_authentication,
        settings.client_secret_file.as_ref(),
    ) {
        (ClientAuthentication::None, None) => None,
        (ClientAuthentication::None, Some(_)) | (_, None) => {
            bail!("configure a protected secret file only for client secret authentication")
        }
        (_, Some(secret)) => Some(read_client_secret(&directory.join(secret)).await?),
    };
    ensure!(
        settings.additional_endpoint_origins.len() <= 8,
        "too many OIDC endpoint origins"
    );
    let mut allowed_origins = vec![issuer.origin()];
    for allowed in &settings.additional_endpoint_origins {
        allowed_origins.push(https_origin(allowed)?.origin());
    }
    let client = provider_http(settings.ca_file.as_ref().map(|path| directory.join(path))).await?;
    let mut discovery_url = issuer;
    discovery_url
        .path_segments_mut()
        .map_err(|_| anyhow!("invalid OIDC issuer path"))?
        .pop_if_empty()
        .extend([".well-known", "openid-configuration"]);
    let metadata_bytes = fetch(&client, discovery_url, MAX_METADATA_BYTES).await?;
    let config = validated_metadata(&settings, &allowed_origins, &metadata_bytes)?;
    let jwks = fetch_keys(&client, &config.jwks_uri).await?;
    let public_keys = jwks.keys.iter().filter(|key| signing_key(key)).count();
    ensure!(
        public_keys > 0,
        "OIDC provider returned no supported public signing keys"
    );
    let check = ProviderCheck {
        issuer: settings.issuer,
        redirect_uri,
        signing_algorithms: config
            .id_token_signing_alg_values_supported
            .iter()
            .filter(|algorithm| SIGNING_ALGORITHMS.contains(&algorithm.as_str()))
            .cloned()
            .collect(),
        public_keys,
    };
    Ok(Provider {
        check,
        client,
        metadata: config,
        client_id: settings.client_id,
        authentication: settings.client_authentication,
        secret,
    })
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    access_token: String,
    token_type: String,
}

#[derive(Deserialize, Serialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: SingleOrMultiple<String>,
    exp: i64,
    iat: i64,
    nonce: String,
    azp: Option<String>,
    nbf: Option<i64>,
    at_hash: Option<String>,
    c_hash: Option<String>,
}

impl CompactJson for Claims {}

impl Claims {
    fn matches_login(&self, issuer: &str, client_id: &str, nonce: &str, now: i64) -> bool {
        let correct_audience = match &self.aud {
            SingleOrMultiple::Single(audience) => audience == client_id,
            SingleOrMultiple::Multiple(audiences) => audiences.as_slice() == [client_id],
        };
        self.iss == issuer
            && correct_audience
            && self.azp.as_deref().is_none_or(|party| party == client_id)
            && self.iat > 0
            && self.iat <= now + 60
            && self.iat < self.exp
            && self.exp > now
            && self
                .nbf
                .is_none_or(|timestamp| timestamp <= now + 60 && timestamp < self.exp)
            && bool::from(self.nonce.as_bytes().ct_eq(nonce.as_bytes()))
    }
}

impl Provider {
    pub(crate) fn issuer(&self) -> &str {
        &self.check.issuer
    }

    pub(crate) fn matches_origin(&self, origin: &str) -> bool {
        self.check.redirect_uri.origin().ascii_serialization() == origin
    }

    pub(crate) fn authorize(&self, state: &str, nonce: &str, verifier: &str) -> Url {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = self.metadata.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("scope", "openid"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.check.redirect_uri.as_str()),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        url
    }

    pub(crate) async fn authenticate(
        &self,
        code: &str,
        nonce: &str,
        verifier: &str,
    ) -> Result<String> {
        let mut request = self
            .client
            .post(self.metadata.token_endpoint.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
        let body = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.extend_pairs([
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("redirect_uri", self.check.redirect_uri.as_str()),
            ]);
            match (self.authentication, &self.secret) {
                (ClientAuthentication::None, None) => {
                    form.append_pair("client_id", &self.client_id);
                }
                (ClientAuthentication::ClientSecretPost, Some(secret)) => {
                    form.append_pair("client_id", &self.client_id)
                        .append_pair("client_secret", secret);
                }
                (ClientAuthentication::ClientSecretBasic, Some(secret)) => {
                    let id: String =
                        form_urlencoded::byte_serialize(self.client_id.as_bytes()).collect();
                    let secret = Zeroizing::new(
                        form_urlencoded::byte_serialize(secret.as_bytes()).collect::<String>(),
                    );
                    request = request.basic_auth(id, Some(secret.as_str()));
                }
                _ => bail!("invalid OIDC client authentication"),
            }
            form.finish()
        };
        let payload = Zeroizing::new(fetch_request(request.body(body), MAX_TOKEN_BYTES).await?);
        let response: TokenResponse =
            serde_json::from_slice(&payload).map_err(|_| anyhow!("invalid OIDC token response"))?;
        ensure!(
            response.token_type.eq_ignore_ascii_case("bearer") && !response.access_token.is_empty(),
            "invalid OIDC token response"
        );
        let id_token = Zeroizing::new(response.id_token);
        let access_token = Zeroizing::new(response.access_token);

        let token = IdToken::<Claims>::new_encoded(&id_token);
        let header = token
            .unverified_header()
            .map_err(|_| anyhow!("invalid OIDC ID token header"))?
            .registered;
        let algorithm = header.algorithm;
        let invalid = || anyhow!("unacceptable OIDC ID token");
        let algorithm_name = match algorithm {
            SignatureAlgorithm::RS256 => "RS256",
            SignatureAlgorithm::RS384 => "RS384",
            SignatureAlgorithm::RS512 => "RS512",
            SignatureAlgorithm::ES256 => "ES256",
            SignatureAlgorithm::ES384 => "ES384",
            _ => return Err(invalid()),
        };
        ensure!(
            self.check
                .signing_algorithms
                .iter()
                .any(|name| name == algorithm_name)
                && header.critical.is_none()
                && header.content_type.is_none(),
            invalid()
        );

        // Fetch the configured key set on each verified-flow exchange to honor key rotation.
        let jwks = fetch_keys(&self.client, &self.metadata.jwks_uri).await?;
        let mut keys = jwks.keys.iter().filter(|key| {
            signing_key(key)
                && header
                    .key_id
                    .as_ref()
                    .is_none_or(|id| key.common.key_id.as_ref() == Some(id))
                && key
                    .common
                    .algorithm
                    .is_none_or(|alg| alg == Algorithm::Signature(algorithm))
                && match &key.algorithm {
                    AlgorithmParameters::RSA(_) => matches!(
                        algorithm,
                        SignatureAlgorithm::RS256
                            | SignatureAlgorithm::RS384
                            | SignatureAlgorithm::RS512
                    ),
                    AlgorithmParameters::EllipticCurve(ec) => matches!(
                        (&ec.curve, algorithm),
                        (EllipticCurve::P256, SignatureAlgorithm::ES256)
                            | (EllipticCurve::P384, SignatureAlgorithm::ES384)
                    ),
                    _ => false,
                }
        });
        let key = keys.next().ok_or_else(invalid)?;
        ensure!(keys.next().is_none(), invalid());
        let secret = match &key.algorithm {
            AlgorithmParameters::RSA(rsa) => rsa.jws_public_key_secret(),
            AlgorithmParameters::EllipticCurve(ec) => ec.jws_public_key_secret(),
            _ => return Err(invalid()),
        };
        let verified = token.decode(&secret, algorithm).map_err(|_| invalid())?;
        let claims = verified.payload().map_err(|_| invalid())?;
        let now = chrono::Utc::now().timestamp();
        ensure!(
            claims.matches_login(self.issuer(), &self.client_id, nonce, now)
                && claims.at_hash.as_ref().is_none_or(|expected| matches_hash(
                    algorithm,
                    &access_token,
                    expected
                ))
                && claims
                    .c_hash
                    .as_ref()
                    .is_none_or(|expected| matches_hash(algorithm, code, expected)),
            invalid()
        );
        Ok(claims.sub.clone())
    }
}

fn matches_hash(algorithm: SignatureAlgorithm, value: &str, expected: &str) -> bool {
    let hash = match algorithm {
        SignatureAlgorithm::RS256 | SignatureAlgorithm::ES256 => {
            URL_SAFE_NO_PAD.encode(&Sha256::digest(value.as_bytes())[..16])
        }
        SignatureAlgorithm::RS384 | SignatureAlgorithm::ES384 => {
            URL_SAFE_NO_PAD.encode(&Sha384::digest(value.as_bytes())[..24])
        }
        SignatureAlgorithm::RS512 => {
            URL_SAFE_NO_PAD.encode(&Sha512::digest(value.as_bytes())[..32])
        }
        _ => return false,
    };
    bool::from(hash.as_bytes().ct_eq(expected.as_bytes()))
}

fn https_origin(value: &str) -> Result<Url> {
    validate_oidc_issuer(value)?;
    let url = Url::parse(value)?;
    ensure!(url.path() == "/", "OIDC origin must not include a path");
    Ok(url)
}

fn validated_metadata(
    settings: &ProviderSettings,
    origins: &[Origin],
    bytes: &[u8],
) -> Result<Config> {
    #[derive(Deserialize)]
    struct ExactIssuer {
        issuer: String,
    }
    let invalid = || anyhow!("invalid OIDC discovery document");
    let exact: ExactIssuer = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    ensure!(
        exact.issuer == settings.issuer,
        "OIDC discovery issuer does not match the configured issuer"
    );
    let config: Config = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    for endpoint in [
        &config.authorization_endpoint,
        &config.token_endpoint,
        &config.jwks_uri,
    ] {
        ensure!(
            endpoint.scheme() == "https"
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.fragment().is_none()
                && origins.contains(&endpoint.origin()),
            "OIDC discovery contains an endpoint outside the approved HTTPS origins"
        );
    }
    ensure!(
        config
            .response_types_supported
            .iter()
            .any(|kind| kind == "code"),
        "OIDC provider does not advertise authorization code flow"
    );
    ensure!(
        config
            .code_challenge_methods_supported
            .as_ref()
            .is_none_or(|methods| methods.iter().any(|method| method == "S256")),
        "OIDC provider does not support PKCE S256"
    );
    let supported = config.token_endpoint_auth_methods_supported.as_deref();
    let authentication = settings.client_authentication.name();
    ensure!(
        supported.map_or(authentication == "client_secret_basic", |methods| methods
            .iter()
            .any(|method| method == authentication)),
        "configured OIDC client authentication is outside the provider's advertised methods"
    );
    ensure!(
        config
            .id_token_signing_alg_values_supported
            .iter()
            .any(|algorithm| SIGNING_ALGORITHMS.contains(&algorithm.as_str())),
        "OIDC provider has no supported ID token signing algorithm"
    );
    Ok(config)
}

async fn read_client_secret(path: &Path) -> Result<Zeroizing<String>> {
    let file = tokio::fs::File::open(path)
        .await
        .context("open OIDC client secret")?;
    let metadata = file.metadata().await?;
    ensure!(
        metadata.is_file(),
        "OIDC client secret must be a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "OIDC client secret must have owner-only permissions"
        );
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(4097)
        .read_to_string(&mut raw)
        .await
        .map_err(|_| anyhow!("OIDC client secret must be valid UTF-8"))?;
    let secret = raw.trim_end_matches(['\r', '\n']);
    ensure!(
        !secret.is_empty() && raw.len() <= 4096 && !secret.chars().any(char::is_control),
        "OIDC client secret must be a nonempty single line of at most 4096 bytes"
    );
    Ok(Zeroizing::new(secret.to_owned()))
}

async fn provider_http(ca_file: Option<PathBuf>) -> Result<reqwest::Client> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let certificates = read_bounded(&path, 128 * 1024)
            .await
            .context("read OIDC CA file")?;
        let mut count = 0;
        for certificate in CertificateDer::pem_slice_iter(&certificates) {
            roots
                .add(certificate?)
                .context("invalid OIDC CA certificate")?;
            count += 1;
        }
        ensure!(
            count > 0,
            "OIDC CA file does not contain any PEM certificates"
        );
    }
    let tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()?)
}

async fn fetch(client: &reqwest::Client, endpoint: Url, limit: usize) -> Result<Vec<u8>> {
    fetch_request(client.get(endpoint), limit).await
}

async fn fetch_keys(client: &reqwest::Client, endpoint: &Url) -> Result<JWKSet<Empty>> {
    let keys = fetch(client, endpoint.clone(), MAX_JWKS_BYTES).await?;
    serde_json::from_slice(&keys).map_err(|_| anyhow!("invalid OIDC provider key set"))
}

async fn fetch_request(request: reqwest::RequestBuilder, limit: usize) -> Result<Vec<u8>> {
    let mut response = request
        .send()
        .await
        .map_err(|_| anyhow!("OIDC provider HTTPS request failed"))?;
    ensure!(
        response.status().is_success(),
        "OIDC provider returned HTTP {}",
        response.status()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= limit as u64),
        "OIDC provider response exceeded its size limit"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("could not read OIDC provider response"))?
    {
        ensure!(
            bytes.len() + chunk.len() <= limit,
            "OIDC provider response exceeded its size limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn signing_key(key: &JWK<Empty>) -> bool {
    if key
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|usage| *usage != PublicKeyUse::Signature)
        || key
            .common
            .key_operations
            .as_ref()
            .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
    {
        return false;
    }
    match &key.algorithm {
        AlgorithmParameters::RSA(rsa) => {
            rsa.d.is_none()
                && rsa.p.is_none()
                && rsa.q.is_none()
                && (2048..=8192).contains(&rsa.n.bits())
                && rsa.e.bits() > 1
        }
        AlgorithmParameters::EllipticCurve(ec) => {
            ec.d.is_none()
                && match ec.curve {
                    EllipticCurve::P256 => ec.x.len() == 32 && ec.y.len() == 32,
                    EllipticCurve::P384 => ec.x.len() == 48 && ec.y.len() == 48,
                    _ => false,
                }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signed_claims_must_match_the_current_login() {
        let issuer = "https://issuer.example.test/tenant";
        let now = 1000;
        let base = json!({
            "iss": issuer, "sub": "linked", "aud": "adpath",
            "iat": now, "exp": now + 120, "nonce": "current"
        });
        let matches = |value: serde_json::Value| {
            serde_json::from_value::<Claims>(value)
                .unwrap()
                .matches_login(issuer, "adpath", "current", now)
        };
        assert!(matches(base.clone()));
        for (claim, value) in [
            ("iss", json!("https://ISSUER.example.test/tenant")),
            ("aud", json!(["adpath", "other"])),
            ("azp", json!("other")),
            ("nonce", json!("other")),
            ("iat", json!(now + 61)),
            ("nbf", json!(now + 61)),
            ("exp", json!(now)),
        ] {
            let mut invalid = base.clone();
            invalid[claim] = value;
            assert!(!matches(invalid), "{claim}");
        }
    }

    #[test]
    fn discovery_requires_an_exact_issuer_and_approved_endpoints() {
        let settings: ProviderSettings = serde_json::from_value(json!({
            "issuer": "https://issuer.example.test/Tenant",
            "client_id": "adpath",
        }))
        .unwrap();
        let origins = [Url::parse(&settings.issuer).unwrap().origin()];
        let metadata = json!({
            "issuer": "https://issuer.example.test/Tenant",
            "authorization_endpoint": "https://issuer.example.test/authorize",
            "token_endpoint": "https://issuer.example.test/token",
            "jwks_uri": "https://issuer.example.test/keys",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        let verify = |value: &serde_json::Value| {
            validated_metadata(&settings, &origins, &serde_json::to_vec(value).unwrap())
        };
        assert!(verify(&metadata).is_ok());
        for (field, value) in [
            ("issuer", json!("https://ISSUER.example.test/Tenant")),
            ("token_endpoint", json!("http://issuer.example.test/token")),
            ("jwks_uri", json!("https://other.example.test/keys")),
            ("response_types_supported", json!(["id_token"])),
            ("code_challenge_methods_supported", json!(["plain"])),
            (
                "token_endpoint_auth_methods_supported",
                json!(["client_secret_basic"]),
            ),
            ("id_token_signing_alg_values_supported", json!(["HS256"])),
        ] {
            let mut wrong = metadata.clone();
            wrong[field] = value;
            assert!(verify(&wrong).is_err(), "{field}");
        }
    }
}
