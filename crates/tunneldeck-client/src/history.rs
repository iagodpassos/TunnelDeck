//! The history of the connections, which the service keeps: read, switched
//! on and off, and erased through it.

use serde::Serialize;
use tunneldeck_core::history::{Mark, Record, Settings};
use tunneldeck_core::ipc::{Request, Response};

use crate::service::{Endpoint, ServiceError, ready};

/// What was up, or tried, in a stretch of time, and how the history is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct History {
    /// Oldest first.
    pub records: Vec<Record>,
    pub marks: Vec<Mark>,
    /// There were more than the service sends at once: the oldest are
    /// missing, and a shorter stretch shows them.
    pub truncated: bool,
    pub enabled: bool,
    pub keep_months: u32,
}

/// `from..=to` in seconds since the epoch.
pub fn read(endpoint: &Endpoint, from: u64, to: u64) -> Result<History, ServiceError> {
    let mut client = ready(endpoint)?;
    let Response::HistorySettings { enabled, keep_months } =
        client.request(Request::HistorySettings { enabled: None, keep_months: None })?
    else {
        return Err(ServiceError::Unexpected);
    };
    match client.request(Request::History { from, to })? {
        Response::History { records, marks, truncated } => Ok(History { records, marks, truncated, enabled, keep_months }),
        _ => Err(ServiceError::Unexpected),
    }
}

/// Changes what is given; returns how it stands.
pub fn set(endpoint: &Endpoint, enabled: Option<bool>, keep_months: Option<u32>) -> Result<Settings, ServiceError> {
    match ready(endpoint)?.request(Request::HistorySettings { enabled, keep_months })? {
        Response::HistorySettings { enabled, keep_months } => Ok(Settings { enabled, keep_months }),
        _ => Err(ServiceError::Unexpected),
    }
}

pub fn clear(endpoint: &Endpoint) -> Result<(), ServiceError> {
    match ready(endpoint)?.request(Request::HistoryClear {})? {
        Response::Accepted {} => Ok(()),
        _ => Err(ServiceError::Unexpected),
    }
}
