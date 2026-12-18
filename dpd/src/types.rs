// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! General types used throughout Dendrite.

use aal::AsicError;
use common::MCAST_GROUP_REFERENCED_ERROR_CODE;
use common::MCAST_REPAIR_PENDING_ERROR_CODE;
use common::MCAST_TAG_MISMATCH_ERROR_CODE;
use common::MISSING_NAT_TARGET_ERROR_CODE;
use common::ROLLBACK_FAILURE_ERROR_CODE;
use common::SmfError;
use common::ports::PortId;
use common::ports::QsfpPort;
use dpd_types::link::LinkId;
use nonempty::NonEmpty;
use std::{convert, net::IpAddr, time::Duration};
use transceiver_controller::Error as TransceiverError;

/// Suggested/hinted `Retry-After` delay for multicast repair.
///
/// The delay matches ddmd's periodic sweep interval. Clients may choose their
/// own retry timing. Repair runs when a request touches the group, including
/// a read or a list.
const MCAST_REPAIR_RETRY_AFTER: Duration = Duration::from_secs(10);

/// Result of any operation that can fail with a [`DpdError`].
pub type DpdResult<T> = Result<T, DpdError>;

/// Combine an initial failure with the outcome after unwinding it.
///
/// Returns `initial` when the undo succeeded, and a [`DpdError::Unwind`]
/// containing the initial error and rollback failures when it did not. The HTTP
/// mapping returns a 500 and flags the rollback through the
/// `ROLLBACK_FAILURE_ERROR_CODE` error code.
///
/// For an existing `Unwind`, this appends the new failure to its unwind list.
pub(crate) fn after_unwind(
    initial: DpdError,
    unwind_outcome: DpdResult<()>,
) -> DpdError {
    match (initial, unwind_outcome) {
        (initial, Ok(())) => initial,
        (DpdError::Unwind { initial, mut unwind }, Err(e)) => {
            unwind.push(e);
            DpdError::Unwind { initial, unwind }
        }
        (initial, Err(unwind)) => DpdError::Unwind {
            initial: Box::new(initial),
            unwind: Box::new(NonEmpty::new(unwind)),
        },
    }
}

fn display_unwind(unwind: &NonEmpty<DpdError>) -> String {
    unwind.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

/// The possible failures the dataplane daemon can report.
// The `From<DpdError> for dropshot::HttpError` implementation maps each
// variant to a status code; each new variant added here needs a decision about
// what the client will see.
#[derive(Debug, thiserror::Error)]
pub enum DpdError {
    #[error("I/O error: {0:?}")]
    Io(std::io::Error),
    #[error("ASIC error: {0:?}")]
    Switch(AsicError),
    #[error("Resource already exists: {0}")]
    Exists(String),
    #[error("Resource is busy: {0}")]
    Busy(String),
    #[error("Multicast repair pending: {0}")]
    McastRepairPending(String),
    #[error("Multicast tag mismatch: {0}")]
    McastTagMismatch(String),
    #[error("Multicast group referenced: {0}")]
    McastGroupReferenced(String),
    #[error("Missing NAT target: {0}")]
    MissingNatTarget(String),
    #[error("Resource is missing: {0}")]
    Missing(String),
    #[error("Invalid argument: {0}")]
    Invalid(String),
    #[error("Link faulted: {0}")]
    Faulted(String),
    #[error("Table {0} is full")]
    TableFull(String),
    /// The cached count reports that the table is full, but it may be stale
    /// after a failed deletion or clearing, and re-reading it from the backend
    /// failed.
    ///
    /// Reporting `TableFull` with this error could reject an insertion the
    /// table has room for. A retry can succeed once the count reads again.
    #[error("Table {table} entry count unavailable: {source}")]
    TableCountUnavailable { table: String, source: Box<AsicError> },
    #[error("Invalid route: {0}")]
    InvalidRoute(String),
    #[error("SMF error: {0}")]
    Smf(String),
    #[error("Error: {0}")]
    Other(String),
    #[error("Switch port \"{port_id}\" does not exist")]
    NoSuchSwitchPort { port_id: PortId },
    #[error("Link {link_id} does not exist in switch port \"{port_id}\"")]
    NoSuchLink { port_id: PortId, link_id: LinkId },
    #[error("Address {address} is not associated with {iface}")]
    NoSuchAddress { iface: std::borrow::Cow<'static, str>, address: IpAddr },
    #[error("no matching route found")]
    NoSuchRoute,
    #[error("No such table: {0}")]
    NoSuchTable(String),
    #[error("No MAC addresses available")]
    NoMacAddrsAvailable,
    #[error("Invalid new base MAC address")]
    InvalidNewBaseMacAddr,
    #[error(
        "Switch port \"{port_id}\" has no available lanes for creating links"
    )]
    NoLanesAvailable { port_id: PortId },
    #[error("Port \"{port_id}\" is not a QSFP port")]
    NotAQsfpPort { port_id: PortId },
    #[error("Unwind: initial: {initial}, unwind: {}", display_unwind(.unwind))]
    Unwind { initial: Box<DpdError>, unwind: Box<NonEmpty<DpdError>> },
    #[error("No transceiver controller initialized")]
    NoTransceiverController,
    #[error("Failed to operate on transceivers")]
    Transceiver(#[from] TransceiverError),
    #[error("QSFP port \"{qsfp_port}\" has no transceiver")]
    MissingTransceiver { qsfp_port: QsfpPort },
    /// Usability is currently determined by `check_module_support`.
    #[error("The transceiver has failed basic operability checks")]
    UnusableTransceiver,
    #[error("Operation only valid in manual management mode")]
    NotInManualMode,
    /// Error encountered while constructing oximter metrics
    #[error("Oximeter error: {}",.0)]
    Oximeter(String),
    #[error("No switch identifiers available")]
    NoSwitchIdentifiers,
    #[error("Multicast group failure: {}", .0)]
    McastGroupFailure(String),
    #[error("Resource exhausted: {}", .0)]
    ResourceExhausted(String),
    #[error("Tag is required for idempotent validation")]
    MissingTag,
    #[error("Address {addr} is already in use by {interface}")]
    AddrIfaceConflict {
        addr: IpAddr,
        interface: std::borrow::Cow<'static, str>,
    },
    #[error("These IP addresses could not be deleted: {0:?}")]
    AddrClear(Vec<(crate::addr::AsicAddrIface, IpAddr, DpdError)>),
}

impl From<smf::ScfError> for DpdError {
    fn from(e: smf::ScfError) -> Self {
        Self::Smf(format!("{e}"))
    }
}

impl From<SmfError> for DpdError {
    fn from(e: SmfError) -> Self {
        match e {
            SmfError::InvalidUuid(..) => Self::Invalid(e.to_string()),
            SmfError::InvalidSocketAddr(..) => Self::Invalid(e.to_string()),
            SmfError::InvalidProperty(..) => Self::Invalid(e.to_string()),
            _ => Self::Smf(e.to_string()),
        }
    }
}

impl convert::From<std::io::Error> for DpdError {
    fn from(err: std::io::Error) -> Self {
        DpdError::Io(err)
    }
}

impl convert::From<AsicError> for DpdError {
    fn from(err: AsicError) -> Self {
        DpdError::Switch(err)
    }
}

impl convert::From<oximeter::MetricsError> for DpdError {
    fn from(err: oximeter::MetricsError) -> Self {
        DpdError::Oximeter(err.to_string())
    }
}

impl convert::From<&transceiver_controller::TransceiverError> for DpdError {
    fn from(err: &transceiver_controller::TransceiverError) -> Self {
        DpdError::from(TransceiverError::from(*err))
    }
}

impl convert::From<DpdError> for dropshot::HttpError {
    fn from(o: DpdError) -> dropshot::HttpError {
        match o {
            DpdError::Switch(AsicError::InvalidArg(ref msg)) => {
                dropshot::HttpError::for_bad_request(
                    Some(format!("invalid data: {msg}")),
                    msg.clone(),
                )
            }
            DpdError::Switch(AsicError::SdeError { ref err, .. })
                if err == "Already exists" =>
            {
                dropshot::HttpError::for_client_error_with_status(
                    Some(err.to_string()),
                    dropshot::ClientErrorStatusCode::CONFLICT,
                )
            }
            DpdError::Switch(AsicError::SdeError { ref err, .. })
                if err == "Not enough space" =>
            {
                dropshot::HttpError {
                    status_code:
                        dropshot::ErrorStatusCode::INSUFFICIENT_STORAGE,
                    error_code: None,
                    internal_message: err.to_string(),
                    external_message: err.to_string(),
                    headers: None,
                }
            }
            DpdError::Switch(AsicError::Exists(msg)) => {
                dropshot::HttpError::for_client_error(
                    None,
                    dropshot::ClientErrorStatusCode::CONFLICT,
                    msg,
                )
            }
            DpdError::Switch(AsicError::Synthetic(message)) => {
                dropshot::HttpError::for_client_error(
                    Some("Synthetic ASIC error".into()),
                    dropshot::ClientErrorStatusCode::IM_A_TEAPOT,
                    message,
                )
            }
            DpdError::Switch(AsicError::Missing(ref msg)) => {
                // ASIC entry not found - return 404 so caller can handle
                // (e.g., omicron delete+recreate pattern)
                dropshot::HttpError::for_not_found(
                    None,
                    format!("ASIC entry not found: {msg}"),
                )
            }
            DpdError::TableFull(e) => dropshot::HttpError {
                status_code: dropshot::ErrorStatusCode::INSUFFICIENT_STORAGE,
                error_code: None,
                internal_message: e.to_string(),
                external_message: e,
                headers: None,
            },
            e @ DpdError::TableCountUnavailable { .. } => {
                dropshot::HttpError::for_unavail(None, e.to_string())
            }
            DpdError::InvalidRoute(e) => {
                dropshot::HttpError::for_bad_request(None, e)
            }
            DpdError::Switch(e) => {
                dropshot::HttpError::for_internal_error(e.to_string())
            }
            DpdError::Io(e) => {
                dropshot::HttpError::for_internal_error(e.to_string())
            }
            DpdError::Exists(e) => dropshot::HttpError::for_client_error(
                None,
                dropshot::ClientErrorStatusCode::CONFLICT,
                e,
            ),
            DpdError::Busy(e) => {
                dropshot::HttpError::for_unavail(None, e.to_string())
            }
            DpdError::McastRepairPending(e) => {
                let mut err = dropshot::HttpError::for_unavail(
                    Some(MCAST_REPAIR_PENDING_ERROR_CODE.into()),
                    e,
                );
                err.add_header(
                    "retry-after",
                    MCAST_REPAIR_RETRY_AFTER.as_secs().to_string(),
                )
                .expect("retry-after is a valid header");
                err
            }
            DpdError::MissingNatTarget(e) => {
                dropshot::HttpError::for_client_error(
                    Some(MISSING_NAT_TARGET_ERROR_CODE.into()),
                    dropshot::ClientErrorStatusCode::CONFLICT,
                    e,
                )
            }
            DpdError::Missing(e) => dropshot::HttpError::for_not_found(None, e),
            DpdError::Invalid(e) => {
                dropshot::HttpError::for_bad_request(None, e)
            }
            DpdError::McastTagMismatch(e) => {
                dropshot::HttpError::for_bad_request(
                    Some(MCAST_TAG_MISMATCH_ERROR_CODE.into()),
                    e,
                )
            }
            DpdError::McastGroupReferenced(e) => {
                dropshot::HttpError::for_bad_request(
                    Some(MCAST_GROUP_REFERENCED_ERROR_CODE.into()),
                    e,
                )
            }
            DpdError::Faulted(e) => {
                dropshot::HttpError::for_bad_request(None, e)
            }
            DpdError::UnusableTransceiver => dropshot::HttpError::for_unavail(
                None,
                "unusable transceiver".to_string(),
            ),
            DpdError::Smf(e) => dropshot::HttpError::for_internal_error(e),
            DpdError::Other(e) => dropshot::HttpError::for_internal_error(e),
            e @ DpdError::NoSuchSwitchPort { .. } => {
                dropshot::HttpError::for_not_found(None, format!("{e}"))
            }
            e @ DpdError::NoSuchLink { .. } => {
                dropshot::HttpError::for_not_found(None, format!("{e}"))
            }
            e @ DpdError::NoSuchAddress { .. } => {
                dropshot::HttpError::for_not_found(None, format!("{e}"))
            }
            e @ DpdError::NoSuchRoute => {
                dropshot::HttpError::for_not_found(None, format!("{e}"))
            }
            e @ DpdError::NoSuchTable { .. } => {
                dropshot::HttpError::for_not_found(None, format!("{e}"))
            }
            e @ DpdError::NoMacAddrsAvailable => {
                dropshot::HttpError::for_unavail(None, format!("{e}"))
            }
            e @ DpdError::InvalidNewBaseMacAddr => {
                dropshot::HttpError::for_internal_error(e.to_string())
            }
            e @ DpdError::NoLanesAvailable { .. } => {
                dropshot::HttpError::for_unavail(None, format!("{e}"))
            }
            e @ DpdError::NotAQsfpPort { .. } => {
                dropshot::HttpError::for_bad_request(None, format!("{e}"))
            }
            DpdError::Unwind { initial, unwind } => dropshot::HttpError {
                status_code: dropshot::ErrorStatusCode::INTERNAL_SERVER_ERROR,
                error_code: Some(ROLLBACK_FAILURE_ERROR_CODE.into()),
                external_message: "inconsistent internal state".into(),
                internal_message: format!(
                    "rollback error: initial: {initial}, unwind: {}",
                    display_unwind(&unwind)
                ),
                headers: None,
            },
            e @ DpdError::NoTransceiverController => {
                dropshot::HttpError::for_unavail(None, format!("{e}"))
            }
            e @ DpdError::Transceiver(_) => {
                dropshot::HttpError::for_internal_error(format!("{e}"))
            }
            e @ DpdError::MissingTransceiver { .. } => {
                dropshot::HttpError::for_not_found(None, format!("{e}"))
            }
            e @ DpdError::NotInManualMode => {
                dropshot::HttpError::for_bad_request(None, format!("{e}"))
            }
            DpdError::Oximeter(e) => {
                dropshot::HttpError::for_internal_error(e.to_string())
            }
            e @ DpdError::NoSwitchIdentifiers => {
                dropshot::HttpError::for_unavail(None, format!("{e}"))
            }
            DpdError::McastGroupFailure(e) => {
                dropshot::HttpError::for_internal_error(e.to_string())
            }
            DpdError::ResourceExhausted(e) => {
                dropshot::HttpError::for_unavail(None, e)
            }
            e @ DpdError::MissingTag => {
                dropshot::HttpError::for_bad_request(None, format!("{e}"))
            }
            e @ DpdError::AddrIfaceConflict { .. } => dropshot::HttpError {
                status_code: dropshot::ErrorStatusCode::CONFLICT,
                error_code: None,
                internal_message: e.to_string(),
                external_message: e.to_string(),
                headers: None,
            },
            e @ DpdError::AddrClear(_) => {
                let msg = e.to_string();
                let DpdError::AddrClear(errs) = e else {
                    unreachable!();
                };
                errs.into_iter()
                    .next()
                    .map(|(_, _, e)| dropshot::HttpError {
                        internal_message: msg.clone(),
                        external_message: msg,
                        ..dropshot::HttpError::from(e)
                    })
                    .unwrap_or_else(|| {
                        dropshot::HttpError::for_internal_error(
                            "AddrClear error group contained no errors"
                                .to_string(),
                        )
                    })
            }
        }
    }
}

impl convert::From<String> for DpdError {
    fn from(err: String) -> Self {
        DpdError::Other(err)
    }
}

impl convert::From<&str> for DpdError {
    fn from(err: &str) -> Self {
        DpdError::Other(err.to_string())
    }
}

impl convert::From<anyhow::Error> for DpdError {
    fn from(err: anyhow::Error) -> Self {
        DpdError::Other(err.to_string())
    }
}

impl convert::From<common::network::VlanError> for DpdError {
    fn from(err: common::network::VlanError) -> Self {
        DpdError::Invalid(err.to_string())
    }
}

impl convert::From<dpd_types::mcast::Error> for DpdError {
    fn from(err: dpd_types::mcast::Error) -> Self {
        DpdError::Invalid(err.to_string())
    }
}

impl convert::From<dpd_types::mcast::ExternalMulticastIpError> for DpdError {
    fn from(err: dpd_types::mcast::ExternalMulticastIpError) -> Self {
        DpdError::Invalid(err.to_string())
    }
}

impl convert::From<dpd_types::mcast::MulticastTagParseError> for DpdError {
    fn from(err: dpd_types::mcast::MulticastTagParseError) -> Self {
        DpdError::Invalid(err.to_string())
    }
}

impl convert::From<common::table::TableError> for DpdError {
    fn from(err: common::table::TableError) -> Self {
        match err {
            common::table::TableError::NoSuchTable(x) => {
                DpdError::NoSuchTable(x)
            }
        }
    }
}

impl convert::From<dpd_types::addr::RouterIfaceIpAddrErr> for DpdError {
    fn from(err: dpd_types::addr::RouterIfaceIpAddrErr) -> Self {
        DpdError::Invalid(format!(
            "Conversion failed to RouterIfaceIpAddrErr: {err:?}"
        ))
    }
}
