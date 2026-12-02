//! The measure of a side of a stock, which the messages carry as a bare number of millimetres.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The width or the height of a stock, in millimetres: finite and greater than zero, since no
/// stock has a side that measures nothing. In JSON a bare number, and a number that breaks the
/// rule does not read. Conversion to the shared `Distance` multiplies millimetres by 0.001.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct StockSide(f64);

impl StockSide {
    pub fn from_millimeters(millimeters: f64) -> Result<Self, NotAStockSide> {
        if millimeters.is_finite() && millimeters > 0.0 {
            Ok(StockSide(millimeters))
        } else {
            Err(NotAStockSide { millimeters })
        }
    }

    pub fn millimeters(self) -> f64 {
        self.0
    }
}

/// A number of millimetres that no side of a stock measures: not finite, or not greater than
/// zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NotAStockSide {
    pub millimeters: f64,
}

impl fmt::Display for NotAStockSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no side of a stock measures {} millimetres", self.millimeters)
    }
}

impl std::error::Error for NotAStockSide {}

impl TryFrom<f64> for StockSide {
    type Error = NotAStockSide;

    fn try_from(millimeters: f64) -> Result<Self, NotAStockSide> {
        StockSide::from_millimeters(millimeters)
    }
}

impl From<StockSide> for f64 {
    fn from(side: StockSide) -> Self {
        side.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_side_is_a_bare_number_of_millimetres_in_json() {
        let width = StockSide::from_millimeters(101.6).unwrap();
        assert_eq!(serde_json::to_value(width).unwrap(), json!(101.6));
        assert_eq!(serde_json::from_value::<StockSide>(json!(101.6)).unwrap(), width);
        assert_eq!(width.millimeters(), 101.6);
    }

    #[test]
    fn a_number_that_is_not_finite_or_not_above_zero_is_no_side() {
        for refused in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(StockSide::from_millimeters(refused).is_err(), "{refused}");
        }
        for refused in [json!(0.0), json!(0), json!(-25.4)] {
            assert!(serde_json::from_value::<StockSide>(refused.clone()).is_err(), "{refused}");
        }
    }
}
