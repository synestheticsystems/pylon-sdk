use serde::{Deserialize, Serialize};

use crate::Name;

/// A person's request to make a scope, at [`super::SCOPES_PATH`], or a sub-scope of a scope,
/// at [`super::SUB_SCOPES_PATH`]: the name it is given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewScope {
    pub name: Name,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_new_scope_has_this_json_shape_and_needs_a_name() {
        let new = NewScope { name: Name::new("Acme").unwrap() };
        assert_eq!(serde_json::to_value(&new).unwrap(), json!({ "name": "Acme" }));
        assert_eq!(serde_json::from_value::<NewScope>(json!({ "name": "Acme" })).unwrap(), new);

        for refused in [json!({ "name": "" }), json!({}), json!({ "name": "Acme", "parent": "c2NvcGU" })] {
            assert!(serde_json::from_value::<NewScope>(refused.clone()).is_err(), "{refused}");
        }
    }
}
