//! Says whether a file holds a registration server's well-known document: a [`WellKnown`] in
//! JSON, with the server's key in the one text a station takes. The Pages workflow runs it on the
//! copy of the server's document that koinon.cloud serves, before it deploys the site: a station
//! that signs in at koinon.cloud reads that copy in place of the server's own, so a site whose
//! copy is anything else is not deployed. Before it copies the server's document there
//! (`scripts/release/web/copy-well-known.sh`), it runs it on koinon.cloud's own answer, which says
//! where the site's copy is served from only when it is that copy: a page that the site's front
//! gives in place of its usual redirect does not. Release macOS runs it on the server's own answer
//! before it compares koinon.cloud's copy with that answer byte for byte
//! (`scripts/release/web/require-well-known.sh`): a server and a site that answered alike with
//! something else, such as the same page, or nothing, would pass the comparison alone. It leaves
//! the addresses and the relay the document names unread: the server writes them from typed
//! values, so they read as a station reads them in any document the server wrote.
//!
//! ```text
//! cargo run -p koinon-pylon-protocol --example check_well_known -- FILE
//! ```

use std::{env, fs, io, path::PathBuf, process::ExitCode};

use koinon_pylon_protocol::{public_key_from_text, rest::WellKnown, KeyTextError};

fn main() -> ExitCode {
    let mut arguments = env::args_os().skip(1);
    let (Some(file), None) = (arguments.next(), arguments.next()) else {
        eprintln!("Usage: check_well_known FILE");
        return ExitCode::from(2);
    };
    let file = PathBuf::from(file);
    match fs::read(&file).map_err(Unreadable::File).and_then(|text| read(&text)) {
        Ok(document) => {
            println!("{} holds the well-known document of {}, whose key is {}.", file.display(), document.name, document.endpoint_id);
            ExitCode::SUCCESS
        }
        Err(unreadable) => {
            eprintln!("{} {unreadable}", file.display());
            ExitCode::FAILURE
        }
    }
}

/// Reads `text` as the document a server serves, with its key as a station reads it.
fn read(text: &[u8]) -> Result<WellKnown, Unreadable> {
    let document: WellKnown = serde_json::from_slice(text)?;
    public_key_from_text(&document.endpoint_id)?;
    Ok(document)
}

/// Why a file holds no server's well-known document, said of the file.
#[derive(Debug, thiserror::Error)]
enum Unreadable {
    #[error("could not be read: {0}")]
    File(io::Error),
    #[error("does not read as a server's well-known document: {0}")]
    NotADocument(#[from] serde_json::Error),
    #[error("names no key a station reads: {0}")]
    Key(#[from] KeyTextError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;
    use koinon_pylon_protocol::public_key_text;
    use serde_json::{json, Value};

    fn document() -> Value {
        json!({
            "name": "Example",
            "endpoint_id": public_key_text(&SecretKey::from_bytes(&[7; 32]).public()),
            "addresses": ["203.0.113.5:443"],
            "relay_url": "https://relay.example.com/",
            "station_sign_in": {
                "issuer": "https://id.example.com",
                "client_id": "app_stations",
                "oidc_scopes": ["openid", "profile", "email"],
            },
        })
    }

    fn read_json(document: &Value) -> Result<WellKnown, Unreadable> {
        read(document.to_string().as_bytes())
    }

    #[test]
    fn a_servers_document_reads_as_it_was_written() {
        let read = read_json(&document()).unwrap();
        assert_eq!(serde_json::to_value(read).unwrap(), document());
    }

    // A server that uses no relay names none, as null or by leaving it out; a later server may
    // say more than this station knows of, which a station of today lets be.
    #[test]
    fn a_document_with_no_relay_or_with_a_field_unknown_here_reads() {
        let mut null_relay = document();
        null_relay["relay_url"] = Value::Null;
        let mut no_relay = document();
        no_relay.as_object_mut().unwrap().remove("relay_url");
        let mut more = document();
        more["said_later"] = json!(true);
        for document in [null_relay, no_relay, more] {
            assert!(read_json(&document).is_ok(), "{document}");
        }
    }

    // What a deploy may fetch in place of the document: nothing, a page that says it was not
    // found, other JSON, or the document twice over.
    #[test]
    fn what_is_no_document_is_refused() {
        let twice = format!("{0} {0}", document());
        for text in ["", "<!DOCTYPE html><title>Not found</title>", "[]", "{}", &twice] {
            assert!(matches!(read(text.as_bytes()), Err(Unreadable::NotADocument(_))), "{text:?}");
        }
    }

    #[test]
    fn a_document_missing_a_field_or_with_one_of_another_type_is_refused() {
        let mut no_sign_in = document();
        no_sign_in.as_object_mut().unwrap().remove("station_sign_in");
        let mut one_address = document();
        one_address["addresses"] = json!("203.0.113.5:443");
        let mut numbered_scopes = document();
        numbered_scopes["station_sign_in"]["oidc_scopes"] = json!([1]);
        for document in [no_sign_in, one_address, numbered_scopes] {
            assert!(matches!(read_json(&document), Err(Unreadable::NotADocument(_))), "{document}");
        }
    }

    // A station reads a key from one text only, and dials no server whose document names its key
    // in another.
    #[test]
    fn a_key_in_another_text_is_refused() {
        let key = SecretKey::from_bytes(&[7; 32]).public();
        for text in [public_key_text(&key).to_uppercase(), key.to_z32()] {
            let mut document = document();
            document["endpoint_id"] = json!(text);
            assert!(matches!(read_json(&document), Err(Unreadable::Key(KeyTextError::NotHexDigits(_)))), "{document}");
        }
    }
}
