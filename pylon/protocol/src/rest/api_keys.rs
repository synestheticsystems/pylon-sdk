use serde::{Deserialize, Serialize};

use crate::Name;

/// A person's request to issue an API key for the scope at [`super::KEYS_PATH`], placed in the
/// whole scope or in one of its sub-scopes. A person may place a key only where they are a
/// member themselves: in the whole scope only as a member of the whole scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    /// What the key is called, such as the system that will use it.
    pub name: Name,
    /// The id of the sub-scope the key is placed in. None for a key of the whole scope.
    pub sub_scope: Option<String>,
}

/// The answer to a [`NewKey`]: the key, and its secret, which the server shows this once and
/// does not keep. A caller presents the secret as the bearer of its requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedKey {
    pub key: ListedKey,
    pub secret: String,
}

/// The keys of a scope that are not revoked, at [`super::KEYS_PATH`]: those placed where the
/// person who asks is a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyListing {
    pub keys: Vec<ListedKey>,
}

/// An API key, as a person sees it after it was issued: never its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedKey {
    /// The id by which a person revokes the key, at [`super::KEY_PATH`].
    pub id: String,
    pub name: String,
    /// The id of the sub-scope the key is placed in. None for a key of the whole scope.
    pub sub_scope: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_new_key_has_this_json_shape_and_takes_no_other_field() {
        let new = NewKey { name: Name::new("Warehouse system").unwrap(), sub_scope: None };
        let value = json!({ "name": "Warehouse system", "sub_scope": null });
        assert_eq!(serde_json::to_value(&new).unwrap(), value);
        assert_eq!(serde_json::from_value::<NewKey>(value).unwrap(), new);
        assert_eq!(serde_json::from_value::<NewKey>(json!({ "name": "Warehouse system" })).unwrap(), new, "sub_scope may be left out");

        for refused in [json!({ "name": " ", "sub_scope": null }), json!({ "name": "k", "sub_scope": null, "secret": "s" })] {
            assert!(serde_json::from_value::<NewKey>(refused.clone()).is_err(), "{refused}");
        }
    }

    #[test]
    fn an_issued_key_and_a_listing_of_keys_have_this_json_shape() {
        let key = ListedKey {
            id: "a2V5LXdhcmVob3VzZS0wMDAwMDAwMDAwMDAwMDAwMDA".into(),
            name: "Warehouse system".into(),
            sub_scope: Some("c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA".into()),
        };
        let key_json = json!({
            "id": "a2V5LXdhcmVob3VzZS0wMDAwMDAwMDAwMDAwMDAwMDA",
            "name": "Warehouse system",
            "sub_scope": "c3ViLXNjb3BlLWVhc3QtMDAwMDAwMDAwMDAwMDAwMDA",
        });

        let issued = IssuedKey { key: key.clone(), secret: "kQ3vT9xZ2mB7nL4wR8yH1cF6dJ0sA5gE".into() };
        let issued_json = json!({ "key": key_json, "secret": "kQ3vT9xZ2mB7nL4wR8yH1cF6dJ0sA5gE" });
        assert_eq!(serde_json::to_value(&issued).unwrap(), issued_json);
        assert_eq!(serde_json::from_value::<IssuedKey>(issued_json).unwrap(), issued);

        let listing = KeyListing { keys: vec![key] };
        assert_eq!(serde_json::to_value(&listing).unwrap(), json!({ "keys": [key_json] }));
    }
}
