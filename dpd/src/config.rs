// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Configuration for `dpd`.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::port_map::SidecarRevision;
use crate::types::DpdError;
use crate::types::DpdResult;

use common::illumos::smf;

use common::SmfError;
use common::SmfResult;
use common::logging::LogFormat;
use common::network::MacAddr;

use ::smf::PropertyGroup;
use uuid::Uuid;

/// Configuration options for DPD.
///
/// These come from SMF when DPD is run as a daemon and CLI when DPD
/// is run standalone.
///
/// CLI declares the asic backend through the [`AsicArgs`] subcommand.
/// SMF declares the asic backend through the "board_rev" property.
#[derive(Debug, Clone, clap::Args)]
pub struct Config {
    /// The packet switching device DPD will search for and manage.
    #[clap(subcommand)]
    pub asic_args: AsicArgs,

    /// If set, where the log should be written.
    /// If not set, the log goes to stdout.
    #[clap(long, global = true)]
    pub log_file: Option<PathBuf>,

    /// Output log info in unstructured text or json
    #[clap(long, default_value = "json", global = true)]
    pub log_format: LogFormat,

    /// Where to find the config info for the ports that should
    /// be created automatically at startup.
    #[clap(long, global = true)]
    pub port_config: Option<PathBuf>,

    /// Sets the base MAC address used for all ports on the switch.
    /// Normal operation retrieves this info from the SP FRUID instead.
    //
    // See [`Switch::fetch_base_mac_from_sp`] for more info.
    #[clap(long, default_value = "a8:40:25:00:00:02", global = true)]
    pub mac_base: Option<MacAddr>,

    /// IP interface over which to communicate with the Hubris transceivers task
    /// for controlling QSFP modules.
    #[clap(long, global = true)]
    pub xcvr_iface: Option<String>,

    /// IP addresses and ports on which to expose the API server.
    #[clap(long, alias = "listen", global = true)]
    pub listen_addresses: Vec<SocketAddr>,

    /// List of internal DNS servers to query.
    #[clap(long, alias = "dns", global = true)]
    pub dns_servers: Vec<SocketAddr>,

    /// Enable RPW services.
    #[clap(long, alias = "rpw", global = true)]
    pub enable_rpw: bool,

    /// IP address and port of nexus server.
    #[clap(long, alias = "nexus", global = true)]
    pub nexus_address: Option<SocketAddr>,

    /// IP address and port of MGS server.
    #[clap(long, alias = "mgs", global = true)]
    pub mgs_address: Option<SocketAddr>,

    /// UUID of the rack in which the scrimlet/sidecar is installed.
    #[clap(long, global = true)]
    pub rack_id: Option<Uuid>,

    /// UUID of the scrimlet controlling this sidecar.
    #[clap(long, global = true)]
    pub sled_id: Option<Uuid>,

    /// Model number of the sled managing this sidecar.
    #[clap(long, global = true)]
    pub sled_model: Option<String>,

    /// Revision number of the sled managing this sidecar.
    #[clap(long, global = true)]
    pub sled_revision: Option<u32>,

    /// Serial number of the sled managing this sidecar.
    #[clap(long, global = true)]
    pub sled_serial: Option<String>,
}

impl Config {
    /// Reads a full DPD configuration from SMF.
    pub fn from_smf() -> DpdResult<Self> {
        let scf =
            ::smf::Scf::new().map_err(SmfError::FailedToCreateScfHandle)?;

        let instance =
            scf.get_self_instance().map_err(SmfError::FailedToGetInstance)?;
        let snapshot = instance
            .get_running_snapshot()
            .map_err(SmfError::FailedToGetRunningSnapshot)?;

        // All the properties relevant to us fall under the "config" property group
        let property = "config";
        let snapshot = snapshot
            .get_pg(property)
            .map_err(|e| {
                SmfError::MissingPropertyGroup(
                    property.to_string(),
                    e.to_string(),
                )
            })?
            .ok_or_else(|| {
                DpdError::Invalid(format!("DPD SMF key {property:?} not found"))
            })?;

        let board_rev = smf::get_property_as_some::<SidecarRevision>(
            &snapshot,
            "board_rev",
        )?;

        let mut conf = Self {
            asic_args: AsicArgs::try_new_smf(&snapshot, board_rev)?,
            log_file: smf::get_property_as(&snapshot, "log_file")?,
            log_format: smf::get_property_as(&snapshot, "log_format")
                .inspect_err(|e| eprintln!("Log format err: {e}"))
                .ok()
                .flatten()
                .unwrap_or(LogFormat::Json),
            port_config: smf::get_property_as(&snapshot, "port_config")?,
            mac_base: smf::get_property_as(&snapshot, "mac_base")?,
            // smf requires xcvr_iface.
            xcvr_iface: Some(smf::get_property_as_some::<String>(
                &snapshot,
                "transceiver_interface",
            )?),
            listen_addresses: smf::get_addresses_from_snapshot(
                &snapshot, "address",
            )?,
            dns_servers: smf::get_addresses_from_snapshot(
                &snapshot,
                "dns_server",
            )?,
            enable_rpw: smf::get_property_as(&snapshot, "enable_rpw")?
                .unwrap_or_default(),
            nexus_address: smf::get_property_as(&snapshot, "nexus_address")?,
            mgs_address: None,
            rack_id: smf::get_property_as(&snapshot, "rack_id")?,
            sled_id: smf::get_property_as(&snapshot, "sled_id")?,
            sled_model: smf::get_property(&snapshot, "sled_model")?,
            sled_revision: smf::get_property_as(&snapshot, "sled_revision")?,
            sled_serial: smf::get_property(&snapshot, "sled_serial")?,
        };

        conf.normalize();

        Ok(conf)
    }

    /// Standardizes config across CLI and SMF.
    pub fn normalize(&mut self) {
        const DPD_LOCALHOST: SocketAddr = SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ::common::DEFAULT_DPD_PORT,
        );

        if self.listen_addresses.is_empty() {
            self.listen_addresses.push(DPD_LOCALHOST);
        }

        // In a product context, we require a transceiver interface so dpd can
        // fetch its base MAC from the SP after startup.
        //
        // In tests, dpd requires its base MAC as a CLI arg.
        //
        // CLI parsing should require base mac, and SMF should require xcvr
        // interface. So at least one of these should always be set.
        assert!(
            self.mac_base.is_some() || self.xcvr_iface.is_some(),
            "Either the base MAC or a transceiver interface must be specified! \
        If running for integration tests, `run_dpd.sh` will provide a base \
        MAC. If running under SMF, there should be a provided interface"
        );
    }

    fn asic_mismatch(&self, feature: &str) -> DpdError {
        DpdError::Other(format!(
            "DPD is built for {feature:?} but was given config for a different target: {:?}",
            self.asic_args.rev()
        ))
    }

    #[cfg(feature = "tofino_asic")]
    pub fn asic_config(&self) -> DpdResult<asic::tofino_asic::AsicConfig> {
        let AsicArgs::Tofino { device_path, rev_a } = &self.asic_args else {
            return Err(self.asic_mismatch("tofino_asic"));
        };
        let board_rev = if *rev_a { "A" } else { "B" };
        Ok(asic::tofino_asic::AsicConfig {
            devpath: device_path
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
            xcvr_iface: self.xcvr_iface.clone(),
            board_rev: board_rev.to_string(),
        })
    }

    #[cfg(feature = "tofino_stub")]
    pub fn asic_config(&self) -> DpdResult<asic::tofino_stub::AsicConfig> {
        let AsicArgs::Stub { chaos_config } = &self.asic_args else {
            return Err(self.asic_mismatch("tofino_stub"));
        };

        let Some(path) = &chaos_config else {
            return Ok(asic::tofino_stub::AsicConfig::default());
        };

        let txt = std::fs::read_to_string(path)?;
        toml::from_str(&txt).map_err(|e| {
            DpdError::Other(format!("Chaos config toml parse failed: {e:?}"))
        })
    }

    #[cfg(feature = "softnpu")]
    pub fn asic_config(&self) -> DpdResult<asic::softnpu::AsicConfig> {
        let AsicArgs::SoftNpu { mode, front_ports, rear_ports } =
            &self.asic_args
        else {
            return Err(self.asic_mismatch("tofino_stub"));
        };

        let (mgmt, path) = match mode {
            SoftnpuMode::Uart => {
                (asic::softnpu::mgmt::SoftnpuManagement::UART, None)
            }
            SoftnpuMode::UnixSocket { path } => (
                asic::softnpu::mgmt::SoftnpuManagement::UART,
                Some(path.to_string_lossy().into_owned()),
            ),
        };

        Ok(asic::softnpu::AsicConfig {
            softnpu_management: mgmt,
            uds_path: path,
            front_ports: *front_ports,
            rear_ports: *rear_ports,
        })
    }
}

/// Dendrite exposes low-level packet-switching functionality
/// to higher-level control plane daemons. Certain dendrite
/// services are generic over any opaque "asic" implementation,
/// which makes dendrite more portable and testable.
///
/// This lists all the asic backends dendrite supports and their
/// respective config options.
#[derive(clap::Subcommand, Debug, Clone)]
pub enum AsicArgs {
    /// A production build managing the Tofino asic.
    /// Runs a P4 program on sidecar.
    Tofino {
        /// `/dev` path to the Tofino device.
        ///
        /// If this is omitted, dpd attempts to detect the Tofino instead.
        #[clap(long)]
        device_path: Option<PathBuf>,

        /// What sidecar tofino revision to use. False means rev B.
        //
        // This is defensible because toronto precludes any future
        // sidecar rev C.
        #[clap(long)]
        rev_a: bool,
    },

    /// The functional software-defined asic that's used
    /// in emulated end to end test environments.
    /// Runs a P4 program compiled by x4c.
    SoftNpu {
        /// Mechanism for controlling SoftNPU emulated switch.
        #[command(subcommand)]
        mode: SoftnpuMode,

        /// How many front ports softnpu has.
        #[clap(long, default_value_t = 1)]
        front_ports: u8,

        /// How many rear ports softnpu has.
        #[clap(long, default_value_t = 1)]
        rear_ports: u8,
    },

    /// Runs business logic and APIs without any underlying
    /// medium for handling packets.
    /// Supports an opt-in config for injecting asic failures.
    Stub {
        /// Path to an optional file configuring injected failure rates
        /// for DPD ASIC interactions.
        #[clap(long, alias = "chaos")]
        chaos_config: Option<PathBuf>,
    },
}

impl AsicArgs {
    /// Constructs a new instance for this sidecar revision from
    /// the given smf snapshot.
    ///
    /// This will never create a stub config. Stub can only be started
    /// via CLI.
    pub fn try_new_smf(
        snapshot: &PropertyGroup,
        rev: SidecarRevision,
    ) -> SmfResult<Self> {
        const SOFT_UNIX: &str = "uds";
        const SOFT_UART: &str = "uart";

        let (front_ports, rear_ports) = match rev {
            SidecarRevision::Soft { front, rear } => (front, rear),
            SidecarRevision::A | SidecarRevision::B => {
                return Ok(Self::Tofino {
                    device_path: smf::get_property_as(snapshot, "dev_path")?,
                    rev_a: rev == SidecarRevision::A,
                });
            }
        };

        match smf::get_property(snapshot, "mgmt")?.as_deref() {
            Some(SOFT_UNIX) => (),
            Some(SOFT_UART) | None => {
                return Ok(Self::SoftNpu {
                    mode: SoftnpuMode::Uart,
                    front_ports,
                    rear_ports,
                });
            }
            Some(other) => {
                return Err(SmfError::InvalidProperty(
                    "mgmt".to_string(),
                    format!(
                        "Value must be either {SOFT_UNIX:?} or {SOFT_UART:?}. Found {other:?}"
                    ),
                ));
            }
        };

        let Some(path) = smf::get_property_as::<PathBuf>(snapshot, "uds_path")?
        else {
            return Err(SmfError::MissingValues(
                "uds_path".to_string(),
                format!(
                    r#"Field "uds_path" is required with mgmt type {SOFT_UNIX}"#
                ),
            ));
        };

        Ok(Self::SoftNpu {
            mode: SoftnpuMode::UnixSocket { path },
            front_ports,
            rear_ports,
        })
    }

    pub fn rev(&self) -> SidecarRevision {
        match self {
            Self::Tofino { rev_a, .. } if *rev_a => SidecarRevision::A,
            Self::Stub { .. } | Self::Tofino { .. } => SidecarRevision::B,
            Self::SoftNpu { front_ports, rear_ports, .. } => {
                SidecarRevision::Soft { front: *front_ports, rear: *rear_ports }
            }
        }
    }
}

/// The comms medium by which softnpu is managed.
#[derive(clap::Subcommand, Clone, Debug, Default)]
pub enum SoftnpuMode {
    /// Universal asynchronous receiver-transmitter.
    ///
    /// Primarily used when Softnpu is working directly with `propolis`.
    #[default]
    Uart,

    /// Primarily used with Softnpu is operating in "standalone" mode.
    UnixSocket { path: PathBuf },
}
