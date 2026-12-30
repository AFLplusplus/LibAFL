//! Value type of user stats

use alloc::borrow::Cow;
use core::fmt;

use serde::{Deserialize, Serialize};

/// The actual value for the userstats
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum UserStatsValue {
    /// A numerical value
    Number(u64),
    /// A Float value
    Float(f64),
    /// A `String`
    String(Cow<'static, str>),
    /// A ratio of two values
    Ratio(u64, u64),
    /// Percent
    Percent(f64),
}

impl UserStatsValue {
    /// Check if this guy is numeric
    #[must_use]
    pub fn is_numeric(&self) -> bool {
        match &self {
            Self::Number(_) | Self::Float(_) | Self::Ratio(_, _) | Self::Percent(_) => true,
            Self::String(_) => false,
        }
    }

    /// Get the value as u64, if possible
    #[must_use]
    #[expect(clippy::cast_sign_loss)]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Float(f) => Some(*f as u64),
            Self::Ratio(a, b) => {
                if *b == 0 {
                    None
                } else {
                    Some(a / b)
                }
            }
            Self::Percent(p) => Some((p * 100.0) as u64),
            Self::String(_) => None,
        }
    }

    /// Get the value as f64, if possible
    #[must_use]
    #[expect(clippy::cast_precision_loss)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n as f64),
            Self::Float(f) => Some(*f),
            Self::Ratio(a, b) => {
                if *b == 0 {
                    None
                } else {
                    Some(*a as f64 / *b as f64)
                }
            }
            Self::Percent(p) => Some(*p),
            Self::String(_) => None,
        }
    }

    /// Get the value as ratio, if possible
    #[must_use]
    pub fn as_ratio(&self) -> Option<(u64, u64)> {
        match self {
            Self::Ratio(a, b) => Some((*a, *b)),
            _ => None,
        }
    }

    /// Divide by the number of elements
    #[expect(clippy::cast_precision_loss)]
    pub fn stats_div(&mut self, divisor: usize) -> Option<Self> {
        if divisor == 0 {
            return None;
        }
        match self {
            Self::Number(x) => Some(Self::Float(*x as f64 / divisor as f64)),
            Self::Float(x) => Some(Self::Float(*x / divisor as f64)),
            Self::Percent(x) => Some(Self::Percent(*x / divisor as f64)),
            Self::Ratio(x, y) if *y != 0 => {
                Some(Self::Percent((*x as f64 / divisor as f64) / *y as f64))
            }
            Self::Ratio(_, _) | Self::String(_) => None,
        }
    }

    /// max user stats with the other
    #[expect(clippy::cast_precision_loss)]
    pub fn stats_max(&mut self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Number(x), Self::Number(y)) => Some(Self::Number((*x).max(*y))),
            (Self::Float(x), Self::Float(y)) => Some(Self::Float(x.max(*y))),
            (Self::Ratio(x, a), Self::Ratio(y, b)) if *a != 0 && *b != 0 => {
                let ord = (u128::from(*x) * u128::from(*b))
                    .cmp(&(u128::from(*y) * u128::from(*a)))
                    .then_with(|| (*x).cmp(y));
                if ord.is_ge() {
                    Some(Self::Ratio(*x, *a))
                } else {
                    Some(Self::Ratio(*y, *b))
                }
            }
            (Self::Percent(x), Self::Ratio(y, b)) if *b != 0 => {
                Some(Self::Percent(x.max(*y as f64 / *b as f64)))
            }
            (Self::Ratio(x, a), Self::Percent(y)) if *a != 0 => {
                Some(Self::Percent((*x as f64 / *a as f64).max(*y)))
            }
            (Self::Percent(x), Self::Percent(y)) => Some(Self::Percent(x.max(*y))),
            _ => None,
        }
    }

    /// min user stats with the other
    #[expect(clippy::cast_precision_loss)]
    pub fn stats_min(&mut self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Number(x), Self::Number(y)) => Some(Self::Number((*x).min(*y))),
            (Self::Float(x), Self::Float(y)) => Some(Self::Float(x.min(*y))),
            (Self::Ratio(x, a), Self::Ratio(y, b)) if *a != 0 && *b != 0 => {
                let ord = (u128::from(*x) * u128::from(*b))
                    .cmp(&(u128::from(*y) * u128::from(*a)))
                    .then_with(|| (*x).cmp(y));
                if ord.is_le() {
                    Some(Self::Ratio(*x, *a))
                } else {
                    Some(Self::Ratio(*y, *b))
                }
            }
            (Self::Percent(x), Self::Ratio(y, b)) if *b != 0 => {
                Some(Self::Percent(x.min(*y as f64 / *b as f64)))
            }
            (Self::Ratio(x, a), Self::Percent(y)) if *a != 0 => {
                Some(Self::Percent((*x as f64 / *a as f64).min(*y)))
            }
            (Self::Percent(x), Self::Percent(y)) => Some(Self::Percent(x.min(*y))),
            _ => None,
        }
    }

    /// add user stats with the other
    #[expect(clippy::cast_precision_loss)]
    pub fn stats_add(&mut self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Number(x), Self::Number(y)) => Some(Self::Number(x.saturating_add(*y))),
            (Self::Float(x), Self::Float(y)) => Some(Self::Float(*x + *y)),
            (Self::Percent(x), Self::Percent(y)) => Some(Self::Percent(*x + *y)),
            (Self::Ratio(x, a), Self::Ratio(y, b)) if *a != 0 && *b != 0 => {
                let first = *x as f64 / *a as f64;
                let second = *y as f64 / *b as f64;
                Some(Self::Percent(first + second))
            }
            (Self::Percent(x), Self::Ratio(y, b)) if *b != 0 => {
                let ratio = *y as f64 / *b as f64;
                Some(Self::Percent(*x + ratio))
            }
            (Self::Ratio(x, a), Self::Percent(y)) if *a != 0 => {
                let ratio = *x as f64 / *a as f64;
                Some(Self::Percent(ratio + *y))
            }
            _ => None,
        }
    }
}

impl fmt::Display for UserStatsValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self {
            UserStatsValue::Number(n) => write!(f, "{n}"),
            UserStatsValue::Float(n) => write!(f, "{}", crate::monitors::stats::prettify_float(*n)),
            UserStatsValue::Percent(n) => write!(f, "{:.3}%", n * 100.0),
            UserStatsValue::String(s) => write!(f, "{s}"),
            UserStatsValue::Ratio(a, b) => {
                if *b == 0 {
                    write!(f, "{a}/{b}")
                } else {
                    let pct = u128::from(*a) * 100 / u128::from(*b);
                    write!(f, "{a}/{b} ({pct}%)")
                }
            }
        }
    }
}
