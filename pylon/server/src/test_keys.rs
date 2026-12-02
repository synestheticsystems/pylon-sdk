//! RSA keys for the tests of one run, made once each because an RSA key takes seconds to make:
//! the key that signs the server's session tokens, and the key of the identity provider the
//! tests sign ID tokens as. They are made at run time so that no key is kept in the repository.

use std::sync::OnceLock;

use ankurah_jwt_auth::SigningKeys;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jwt_simple::prelude::RS256KeyPair;

/// The private key of a test's identity provider, and its public half as a JWKS publishes it.
pub(crate) struct ProviderKey {
    pub private_pem: String,
    /// The key's modulus and exponent, in unpadded base64url, as in a JSON web key.
    pub modulus: String,
    pub exponent: String,
}

/// The key that signs the server's session tokens in tests.
pub(crate) fn session_keys() -> SigningKeys {
    static PEM: OnceLock<String> = OnceLock::new();
    SigningKeys::from_pem(PEM.get_or_init(made_key)).expect("a key made here reads back")
}

/// The test provider's key.
pub(crate) fn provider_key() -> &'static ProviderKey {
    static KEY: OnceLock<ProviderKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let private_pem = made_key();
        let components = RS256KeyPair::from_pem(&private_pem).expect("a key made here reads back").public_key().to_components();
        ProviderKey { private_pem, modulus: URL_SAFE_NO_PAD.encode(components.n), exponent: URL_SAFE_NO_PAD.encode(components.e) }
    })
}

/// A new 2048-bit RSA key, in PEM. Shorter than a production key, which tests have no need of.
fn made_key() -> String {
    RS256KeyPair::generate(2048).and_then(|key| key.to_pem()).expect("an RSA key can be made")
}
