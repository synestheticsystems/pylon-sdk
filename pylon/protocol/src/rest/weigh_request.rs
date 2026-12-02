use serde::{Deserialize, Serialize};

/// A request to read a scale, at [`super::WEIGH_PATH`], answered with the [`crate::Weight`]
/// the station gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeighRequest {
    /// The scale's id, as a [`super::ListedDevice`] gives it.
    pub device: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_weigh_request_has_this_json_shape_and_takes_no_other_field() {
        let request = WeighRequest { device: "ZGV2aWNlLXNjYWxlLTMtMDAwMDAwMDAwMDAwMDAwMDA".into() };
        let value = json!({ "device": "ZGV2aWNlLXNjYWxlLTMtMDAwMDAwMDAwMDAwMDAwMDA" });
        assert_eq!(serde_json::to_value(&request).unwrap(), value);
        assert_eq!(serde_json::from_value::<WeighRequest>(value).unwrap(), request);

        assert!(serde_json::from_value::<WeighRequest>(json!({ "device": "d", "unit": "grams" })).is_err());
    }
}
