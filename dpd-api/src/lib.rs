// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! DPD endpoint definitions.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dpd_types_versions::{
    latest, v1, v3, v4, v6, v7, v8, v9, v12, v13, v14, v15, v16,
};
use dropshot::{
    ClientErrorStatusCode, EmptyScanParams, HttpError, HttpResponseCreated,
    HttpResponseDeleted, HttpResponseOk, HttpResponseUpdatedNoContent,
    PaginationParams, Path, Query, RequestContext, ResultsPage, TypedBody,
};
use dropshot_api_manager_types::api_versions;

api_versions!([
    // WHEN CHANGING THE API (part 1 of 2):
    //
    // +- Pick a new semver and define it in the list below.  The list MUST
    // |  remain sorted, which generally means that your version should go at
    // |  the very top.
    // |
    // |  Duplicate this line, uncomment the *second* copy, update that copy for
    // |  your new API version, and leave the first copy commented out as an
    // |  example for the next person.
    // v
    // (next_int, IDENT),
    (16, ADDRESS_TAGS),
    (15, MCAST_EXTERNAL_SCOPE),
    (14, OPENAPI_LINT),
    (13, ALLOW_DDM_TRAFFIC),
    (12, PRBS_ERROR_TRACKING),
    (11, WALLCLOCK_HISTORY),
    (10, ASIC_DETAILS),
    (9, SNAPSHOT),
    (8, MCAST_STRICT_UNDERLAY),
    (7, MCAST_SOURCE_FILTER_ANY),
    (6, CONSOLIDATED_V4_ROUTES),
    (5, UPLINK_PORTS),
    (4, V4_OVER_V6_ROUTES),
    (3, ATTACHED_SUBNETS),
    (2, DUAL_STACK_NAT_WORKFLOW),
    (1, INITIAL),
]);

// WHEN CHANGING THE API (part 2 of 2):
//
// The call to `api_versions!` above defines constants of type
// `semver::Version` that you can use in your Dropshot API definition to specify
// the version when a particular endpoint was added or removed.  For example, if
// you used:
//
//     (2, ADD_FOOBAR)
//
// Then you could use `VERSION_ADD_FOOBAR` as the version in which endpoints
// were added or removed.

#[dropshot::api_description]
pub trait DpdApi {
    type Context;

    /**
     * Fetch the IPv6 NDP table entries.
     *
     * This returns a paginated list of all IPv6 neighbors directly connected to the
     * switch.
     */
    #[endpoint {
        method = GET,
        path = "/ndp",
    }]
    async fn ndp_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<PaginationParams<EmptyScanParams, latest::arp::ArpToken>>,
    ) -> Result<HttpResponseOk<ResultsPage<latest::arp::ArpEntry>>, HttpError>;

    /**
     * Remove all entries in the the IPv6 NDP tables.
     */
    #[endpoint {
        method = DELETE,
        path = "/ndp"
    }]
    async fn ndp_reset(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Get a single IPv6 NDP table entry, by its IPv6 address.
     */
    #[endpoint {
        method = GET,
        path = "/ndp/{ip}",
    }]
    async fn ndp_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::arp::Ipv6ArpParam>,
    ) -> Result<HttpResponseOk<latest::arp::ArpEntry>, HttpError>;

    /**
     * Add an IPv6 NDP entry, mapping an IPv6 address to a MAC address.
     */
    #[endpoint {
        method = POST,
        path = "/ndp",
    }]
    async fn ndp_create(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<latest::arp::ArpEntry>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Remove an IPv6 NDP entry, by its IPv6 address.
     */
    #[endpoint {
        method = DELETE,
        path = "/ndp/{ip}",
    }]
    async fn ndp_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::arp::Ipv6ArpParam>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Fetch the configured IPv4 ARP table entries.
     */
    #[endpoint {
        method = GET,
        path = "/arp",
    }]
    async fn arp_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<PaginationParams<EmptyScanParams, latest::arp::ArpToken>>,
    ) -> Result<HttpResponseOk<ResultsPage<latest::arp::ArpEntry>>, HttpError>;

    /**
     * Remove all entries in the IPv4 ARP tables.
     */
    #[endpoint {
        method = DELETE,
        path = "/arp",
    }]
    async fn arp_reset(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Get a single IPv4 ARP table entry, by its IPv4 address.
     */
    #[endpoint {
        method = GET,
        path = "/arp/{ip}",
    }]
    async fn arp_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::arp::Ipv4ArpParam>,
    ) -> Result<HttpResponseOk<latest::arp::ArpEntry>, HttpError>;

    /**
     * Add an IPv4 ARP table entry, mapping an IPv4 address to a MAC address.
     */
    #[endpoint {
        method = POST,
        path = "/arp",
    }]
    async fn arp_create(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<latest::arp::ArpEntry>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Remove a single IPv4 ARP entry, by its IPv4 address.
     */
    #[endpoint {
        method = DELETE,
        path = "/arp/{ip}",
    }]
    async fn arp_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::arp::Ipv4ArpParam>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Fetch the configured IPv6 routes, mapping IPv6 CIDR blocks to the switch port
     * used for sending out that traffic, and optionally a gateway.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv6",
    }]
    async fn route_ipv6_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<EmptyScanParams, latest::route::Ipv6RouteToken>,
        >,
    ) -> Result<HttpResponseOk<ResultsPage<latest::route::Ipv6Routes>>, HttpError>;

    /**
     * Get a single IPv6 route, by its IPv6 CIDR block.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv6/{cidr}",
    }]
    async fn route_ipv6_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::RoutePathV6>,
    ) -> Result<HttpResponseOk<Vec<latest::route::Ipv6Route>>, HttpError>;

    /**
     * Route an IPv6 subnet to a link and a nexthop gateway.
     *
     * This call can be used to create a new single-path route or to add new targets
     * to a multipath route.
     */
    #[endpoint {
        method = POST,
        path = "/route/ipv6",
    }]
    async fn route_ipv6_add(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<latest::route::Ipv6RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Route an IPv6 subnet to a link and a nexthop gateway.
     *
     * This call can be used to create a new single-path route or to replace any
     * existing routes with a new single-path route.
     */
    #[endpoint {
        method = PUT,
        path = "/route/ipv6",
    }]
    async fn route_ipv6_set(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<latest::route::Ipv6RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Remove an IPv6 route, by its IPv6 CIDR block.
     */
    #[endpoint {
        method = DELETE,
        path = "/route/ipv6/{cidr}",
    }]
    async fn route_ipv6_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::RoutePathV6>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Remove a single target for the given IPv6 subnet
     */
    #[endpoint {
        method = DELETE,
        path = "/route/ipv6/{cidr}/{port_id}/{link_id}/{tgt_ip}",
    }]
    async fn route_ipv6_delete_target(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::RouteTargetIpv6Path>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Fetch the configured IPv4 routes, mapping IPv4 CIDR blocks to the switch port
     * used for sending out that traffic, and optionally a gateway.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv4",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn route_ipv4_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<EmptyScanParams, latest::route::Ipv4RouteToken>,
        >,
    ) -> Result<HttpResponseOk<ResultsPage<latest::route::Ipv4Routes>>, HttpError>;

    /**
     * Fetch the configured IPv4 routes, mapping IPv4 CIDR blocks to the switch port
     * used for sending out that traffic, and optionally a gateway.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv4",
        versions = VERSION_V4_OVER_V6_ROUTES..VERSION_OPENAPI_LINT,
        operation_id = "route_ipv4_list",
    }]
    async fn route_ipv4_list_v4(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<EmptyScanParams, v1::route::Ipv4RouteToken>,
        >,
    ) -> Result<HttpResponseOk<ResultsPage<v4::route::Ipv4Routes>>, HttpError>
    {
        let page = Self::route_ipv4_list(rqctx, query).await?.0;
        Ok(HttpResponseOk(ResultsPage {
            next_page: page.next_page,
            items: page.items.into_iter().map(Into::into).collect(),
        }))
    }

    /**
     * Fetch the configured IPv4 routes, mapping IPv4 CIDR blocks to the switch port
     * used for sending out that traffic, and optionally a gateway.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv4",
        versions = ..VERSION_V4_OVER_V6_ROUTES
    }]
    async fn route_ipv4_list_v1(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<EmptyScanParams, v1::route::Ipv4RouteToken>,
        >,
    ) -> Result<HttpResponseOk<ResultsPage<v1::route::Ipv4Routes>>, HttpError>
    {
        let page = Self::route_ipv4_list_v4(rqctx, query).await?.0;
        Ok(HttpResponseOk(ResultsPage {
            next_page: page.next_page,
            items: page.items.into_iter().map(Into::into).collect(),
        }))
    }

    /**
     * Get the configured route for the given IPv4 subnet.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv4/{cidr}",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn route_ipv4_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::RoutePathV4>,
    ) -> Result<HttpResponseOk<Vec<latest::route::Route>>, HttpError>;

    /**
     * Get the configured route for the given IPv4 subnet.
     */
    #[endpoint {
        method = GET,
        path = "/route/ipv4/{cidr}",
        versions = VERSION_V4_OVER_V6_ROUTES..VERSION_OPENAPI_LINT,
        operation_id = "route_ipv4_get",
    }]
    async fn route_ipv4_get_v4(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::route::RoutePathV4>,
    ) -> Result<HttpResponseOk<Vec<v4::route::Route>>, HttpError> {
        let result = Self::route_ipv4_get(rqctx, path).await?.0;
        Ok(HttpResponseOk(result.into_iter().map(Into::into).collect()))
    }

    #[endpoint {
        method = GET,
        path = "/route/ipv4/{cidr}",
        versions = ..VERSION_V4_OVER_V6_ROUTES
    }]
    async fn route_ipv4_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::route::RoutePathV4>,
    ) -> Result<HttpResponseOk<Vec<v1::route::Ipv4Route>>, HttpError> {
        let result = Self::route_ipv4_get_v4(rqctx, path).await?.0;
        Ok(HttpResponseOk(
            result
                .into_iter()
                .filter_map(|r| match r {
                    v4::route::Route::V4(r) => Some(r),
                    v4::route::Route::V6(_) => None,
                })
                .collect(),
        ))
    }

    /**
     * Route an IPv4 subnet to a link and a nexthop gateway (IPv4 or IPv6).
     *
     * This call can be used to create a new single-path route or to add new targets
     * to a multipath route.
     */
    #[endpoint {
        method = POST,
        path = "/route/ipv4",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn route_ipv4_add(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<latest::route::Ipv4RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Route an IPv4 subnet to a link and a nexthop gateway (IPv4 or IPv6).
     *
     * This call can be used to create a new single-path route or to add new targets
     * to a multipath route.
     */
    #[endpoint {
        method = POST,
        path = "/route/ipv4",
        versions = VERSION_CONSOLIDATED_V4_ROUTES..VERSION_OPENAPI_LINT,
        operation_id = "route_ipv4_add",
    }]
    async fn route_ipv4_add_v6(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<v6::route::Ipv4RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::route_ipv4_add(rqctx, update.map(Into::into)).await
    }

    /**
     * Route an IPv4 subnet to a link and an IPv6 nexthop gateway.
     *
     * This call can be used to create a new single-path route or to add new targets
     * to a multipath route.
     */
    #[endpoint {
        method = POST,
        path = "/route/ipv4-over-ipv6",
        versions = VERSION_V4_OVER_V6_ROUTES..VERSION_CONSOLIDATED_V4_ROUTES,
        operation_id = "route_ipv4_over_ipv6_add",
    }]
    async fn route_ipv4_over_ipv6_add_v4(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<v4::route::Ipv4OverIpv6RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::route_ipv4_add_v6(rqctx, update.map(Into::into)).await
    }

    /**
     * Route an IPv4 subnet to a link and a nexthop gateway.
     *
     * This call can be used to create a new single-path route or to add new targets
     * to a multipath route.
     */
    #[endpoint {
        method = POST,
        path = "/route/ipv4",
        versions = ..VERSION_CONSOLIDATED_V4_ROUTES,
        operation_id = "route_ipv4_add",
    }]
    async fn route_ipv4_add_v1(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<v1::route::Ipv4RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::route_ipv4_add_v6(rqctx, update.map(Into::into)).await
    }

    /**
     * Route an IPv4 subnet to a link and a nexthop gateway (IPv4 or IPv6).
     *
     * This call can be used to create a new single-path route or to replace any
     * existing routes with a new single-path route.
     */
    #[endpoint {
        method = PUT,
        path = "/route/ipv4",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn route_ipv4_set(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<latest::route::Ipv4RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Route an IPv4 subnet to a link and a nexthop gateway (IPv4 or IPv6).
     *
     * This call can be used to create a new single-path route or to replace any
     * existing routes with a new single-path route.
     */
    #[endpoint {
        method = PUT,
        path = "/route/ipv4",
        versions = VERSION_CONSOLIDATED_V4_ROUTES..VERSION_OPENAPI_LINT,
        operation_id = "route_ipv4_set",
    }]
    async fn route_ipv4_set_v6(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<v6::route::Ipv4RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::route_ipv4_set(rqctx, update.map(Into::into)).await
    }

    /**
     * Route an IPv4 subnet to a link and an IPv6 nexthop gateway.
     *
     * This call can be used to create a new single-path route or to replace any
     * existing routes with a new single-path route.
     */
    #[endpoint {
        method = PUT,
        path = "/route/ipv4-over-ipv6",
        versions = VERSION_V4_OVER_V6_ROUTES..VERSION_CONSOLIDATED_V4_ROUTES,
        operation_id = "route_ipv4_over_ipv6_set",
    }]
    async fn route_ipv4_over_ipv6_set_v4(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<v4::route::Ipv4OverIpv6RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::route_ipv4_set_v6(rqctx, update.map(Into::into)).await
    }

    /**
     * Route an IPv4 subnet to a link and a nexthop gateway.
     *
     * This call can be used to create a new single-path route or to replace any
     * existing routes with a new single-path route.
     */
    #[endpoint {
        method = PUT,
        path = "/route/ipv4",
        versions = ..VERSION_CONSOLIDATED_V4_ROUTES,
        operation_id = "route_ipv4_set",
    }]
    async fn route_ipv4_set_v1(
        rqctx: RequestContext<Self::Context>,
        update: TypedBody<v1::route::Ipv4RouteUpdate>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::route_ipv4_set_v6(rqctx, update.map(Into::into)).await
    }

    /**
     * Remove all targets for the given subnet
     */
    #[endpoint {
        method = DELETE,
        path = "/route/ipv4/{cidr}",
    }]
    async fn route_ipv4_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::RoutePathV4>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Remove a single target for the given IPv4 subnet (IPv4 or IPv6 next hop)
     */
    #[endpoint {
        method = DELETE,
        path = "/route/ipv4/{cidr}/{port_id}/{link_id}/{tgt_ip}",
        versions = VERSION_CONSOLIDATED_V4_ROUTES..
    }]
    async fn route_ipv4_delete_target(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::RouteTargetIpv4Path>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Remove a single target for the given IPv4 subnet
     */
    #[endpoint {
        method = DELETE,
        path = "/route/ipv4/{cidr}/{port_id}/{link_id}/{tgt_ip}",
        versions = ..VERSION_CONSOLIDATED_V4_ROUTES,
        operation_id = "route_ipv4_delete_target",
    }]
    async fn route_ipv4_delete_target_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::route::RouteTargetIpv4Path>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::route_ipv4_delete_target(rqctx, path.map(Into::into)).await
    }

    /// List all switch ports on the system.
    #[endpoint {
        method = GET,
        path = "/ports",
    }]
    async fn port_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::port::PortId>>, HttpError>;

    /// Get the set of available channels for all ports.
    ///
    /// This returns the unused MAC channels for each physical switch port. This can
    /// be used to determine how many additional links can be created on a physical
    /// switch port.
    #[endpoint {
        method = GET,
        path = "/channels",
    }]
    async fn channels_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::port::FreeChannels>>, HttpError>;

    /// Return information about a single switch port.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn port_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::switch_port::SwitchPortView>, HttpError>;

    /// Return information about a single switch port.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "port_get",
    }]
    async fn port_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<v1::switch_port::SwitchPortView>, HttpError>
    {
        Self::port_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /// Return the current management mode of a QSFP switch port.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/management-mode",
    }]
    async fn management_mode_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::switch_port::ManagementMode>, HttpError>;

    /// Set the current management mode of a QSFP switch port.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/management-mode",
    }]
    async fn management_mode_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
        body: TypedBody<latest::switch_port::ManagementMode>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return the current state of the attention LED on a front-facing QSFP port.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/led",
    }]
    async fn led_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::switch_port::Led>, HttpError>;

    /// Override the current state of the attention LED on a front-facing QSFP port.
    ///
    /// The attention LED normally follows the state of the port itself. For
    /// example, if a transceiver is powered and operating normally, then the LED is
    /// solid on. An unexpected power fault would then be reflected by powering off
    /// the LED.
    ///
    /// The client may override this behavior, explicitly setting the LED to a
    /// specified state. This can be undone, sending the LED back to its default
    /// policy, with the endpoint `/ports/{port_id}/led/auto`.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/led",
    }]
    async fn led_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
        body: TypedBody<latest::switch_port::LedState>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return the full backplane map.
    ///
    /// This returns the entire mapping of all cubbies in a rack, through the cabled
    /// backplane, and into the Sidecar main board. It also includes the Tofino
    /// "connector", which is included in some contexts such as reporting counters.
    #[endpoint {
        method = GET,
        path = "/backplane-map",
    }]
    async fn backplane_map(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<
            BTreeMap<latest::port::PortId, latest::port_map::BackplaneLink>,
        >,
        HttpError,
    >;

    /// Return the backplane mapping for a single switch port.
    #[endpoint {
        method = GET,
        path = "/backplane-map/{port_id}",
    }]
    async fn port_backplane_link(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::port_map::BackplaneLink>, HttpError>;

    /// Return the state of all attention LEDs on the Sidecar QSFP ports.
    #[endpoint {
        method = GET,
        path = "/leds",
    }]
    async fn leds_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<
            BTreeMap<latest::port::PortId, latest::switch_port::Led>,
        >,
        HttpError,
    >;

    /// Set the LED policy to automatic.
    ///
    /// The automatic LED policy ensures that the state of the LED follows the state
    /// of the switch port itself.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/led/auto",
    }]
    async fn led_set_auto(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return information about all QSFP transceivers.
    #[endpoint {
        method = GET,
        path = "/transceivers",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn transceivers_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<
            BTreeMap<latest::port::PortId, latest::transceivers::Transceiver>,
        >,
        HttpError,
    >;

    /// Return information about all QSFP transceivers.
    #[endpoint {
        method = GET,
        path = "/transceivers",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "transceivers_list",
    }]
    async fn transceivers_list_v1(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<
            BTreeMap<v1::port::PortId, v1::transceivers::Transceiver>,
        >,
        HttpError,
    > {
        Self::transceivers_list(rqctx).await.map(|resp| {
            resp.map(|transceivers| {
                transceivers
                    .into_iter()
                    .map(|(port_id, transceiver)| (port_id, transceiver.into()))
                    .collect()
            })
        })
    }

    /// Return the information about a port's transceiver.
    ///
    /// This returns the status (presence, power state, etc) of the transceiver
    /// along with its identifying information. If the port is an optical switch
    /// port, but has no transceiver, then the identifying information is empty.
    ///
    /// If the switch port is not a QSFP port, and thus could never have a
    /// transceiver, then "Not Found" is returned.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/transceiver",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn transceiver_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::transceivers::Transceiver>, HttpError>;

    /// Return the information about a port's transceiver.
    ///
    /// This returns the status (presence, power state, etc) of the transceiver
    /// along with its identifying information. If the port is an optical switch
    /// port, but has no transceiver, then the identifying information is empty.
    ///
    /// If the switch port is not a QSFP port, and thus could never have a
    /// transceiver, then "Not Found" is returned.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/transceiver",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "transceiver_get",
    }]
    async fn transceiver_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<v1::transceivers::Transceiver>, HttpError> {
        Self::transceiver_get(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Effect a module-level reset of a QSFP transceiver.
    ///
    /// If the QSFP port has no transceiver or is not a QSFP port, then a client
    /// error is returned.
    #[endpoint {
        method = POST,
        path = "/ports/{port_id}/transceiver/reset",
    }]
    async fn transceiver_reset(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Control the power state of a transceiver.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/transceiver/power",
    }]
    async fn transceiver_power_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
        state: TypedBody<latest::transceivers::PowerState>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return the power state of a transceiver.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/transceiver/power",
    }]
    async fn transceiver_power_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::transceivers::PowerState>, HttpError>;

    /// Fetch the monitored environmental information for the provided transceiver.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/transceiver/monitors",
    }]
    async fn transceiver_monitors_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::transceivers::Monitors>, HttpError>;

    /// Fetch the state of the datapath for the provided transceiver.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/transceiver/datapath"
    }]
    async fn transceiver_datapath_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<latest::transceivers::Datapath>, HttpError>;

    /// Create a link on a switch port.
    ///
    /// Create an interface that can be used for sending Ethernet frames on the
    /// provided switch port. This will use the first available lanes in the
    /// physical port to create an interface of the desired speed, if possible.
    #[endpoint {
        method = POST,
        versions = VERSION_OPENAPI_LINT..,
        path = "/ports/{port_id}/links"
    }]
    async fn link_create(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
        params: TypedBody<latest::link::LinkCreate>,
    ) -> Result<HttpResponseCreated<latest::link::LinkId>, HttpError>;

    /// Create a link on a switch port.
    ///
    /// Create an interface that can be used for sending Ethernet frames on the
    /// provided switch port. This will use the first available lanes in the
    /// physical port to create an interface of the desired speed, if possible.
    #[endpoint {
        method = POST,
        versions = VERSION_ALLOW_DDM_TRAFFIC..VERSION_OPENAPI_LINT,
        path = "/ports/{port_id}/links",
        operation_id = "link_create",
    }]
    async fn link_create_v13(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        params: TypedBody<v13::link::LinkCreate>,
    ) -> Result<HttpResponseCreated<v1::link::LinkId>, HttpError> {
        Self::link_create(rqctx, path, params.map(Into::into)).await
    }

    /// Create a link on a switch port.
    ///
    /// Create an interface that can be used for sending Ethernet frames on the
    /// provided switch port. This will use the first available lanes in the
    /// physical port to create an interface of the desired speed, if possible.
    #[endpoint {
        method = POST,
        versions = ..VERSION_ALLOW_DDM_TRAFFIC,
        path = "/ports/{port_id}/links",
        operation_id = "link_create",
    }]
    async fn link_create_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        params: TypedBody<v1::link::LinkCreate>,
    ) -> Result<HttpResponseCreated<v1::link::LinkId>, HttpError> {
        Self::link_create_v13(rqctx, path, params.map(Into::into)).await
    }

    /// Get an existing link by ID.
    #[endpoint {
        method = GET,
        versions = VERSION_OPENAPI_LINT..,
        path = "/ports/{port_id}/links/{link_id}"
    }]
    async fn link_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::link::LinkView>, HttpError>;

    /// Get an existing link by ID.
    #[endpoint {
        method = GET,
        versions = VERSION_PRBS_ERROR_TRACKING..VERSION_OPENAPI_LINT,
        path = "/ports/{port_id}/links/{link_id}",
        operation_id = "link_get",
    }]
    async fn link_get_v12(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v12::link::LinkView>, HttpError> {
        Self::link_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /// Get an existing link by ID.
    #[endpoint {
        method = GET,
        versions = ..VERSION_PRBS_ERROR_TRACKING,
        path = "/ports/{port_id}/links/{link_id}",
        operation_id = "link_get",
    }]
    async fn link_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::link::LinkView>, HttpError> {
        Self::link_get_v12(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /// Delete a link from a switch port.
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}",
    }]
    async fn link_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /// List the links within a single switch port.
    #[endpoint {
        method = GET,
        versions = VERSION_OPENAPI_LINT..,
        path = "/ports/{port_id}/links",
    }]
    async fn link_list(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<Vec<latest::link::LinkView>>, HttpError>;

    /// List the links within a single switch port.
    #[endpoint {
        method = GET,
        versions = VERSION_PRBS_ERROR_TRACKING..VERSION_OPENAPI_LINT,
        path = "/ports/{port_id}/links",
        operation_id = "link_list",
    }]
    async fn link_list_v12(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<Vec<v12::link::LinkView>>, HttpError> {
        Self::link_list(rqctx, path).await.map(|resp| {
            resp.map(|list| {
                list.into_iter()
                    .map(Into::into)
                    .collect::<Vec<v12::link::LinkView>>()
            })
        })
    }

    /// List the links within a single switch port.
    #[endpoint {
        method = GET,
        versions = ..VERSION_PRBS_ERROR_TRACKING,
        path = "/ports/{port_id}/links",
        operation_id = "link_list",
    }]
    async fn link_list_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
    ) -> Result<HttpResponseOk<Vec<v1::link::LinkView>>, HttpError> {
        Self::link_list_v12(rqctx, path).await.map(|resp| {
            resp.map(|list| {
                list.into_iter()
                    .map(Into::into)
                    .collect::<Vec<v1::link::LinkView>>()
            })
        })
    }

    /// List all links, on all switch ports.
    #[endpoint {
        method = GET,
        versions = VERSION_OPENAPI_LINT..,
        path = "/links",
    }]
    async fn link_list_all(
        rqctx: RequestContext<Self::Context>,
        query: Query<latest::link::LinkFilter>,
    ) -> Result<HttpResponseOk<Vec<latest::link::LinkView>>, HttpError>;

    /// List all links, on all switch ports.
    #[endpoint {
        method = GET,
        versions = VERSION_PRBS_ERROR_TRACKING..VERSION_OPENAPI_LINT,
        path = "/links",
        operation_id = "link_list_all",
    }]
    async fn link_list_all_v12(
        rqctx: RequestContext<Self::Context>,
        query: Query<v1::link::LinkFilter>,
    ) -> Result<HttpResponseOk<Vec<v12::link::LinkView>>, HttpError> {
        Self::link_list_all(rqctx, query).await.map(|resp| {
            resp.map(|list| {
                list.into_iter()
                    .map(Into::into)
                    .collect::<Vec<v12::link::LinkView>>()
            })
        })
    }

    /// List all links, on all switch ports.
    #[endpoint {
        method = GET,
        versions = ..VERSION_PRBS_ERROR_TRACKING,
        path = "/links",
        operation_id = "link_list_all",
    }]
    async fn link_list_all_v1(
        rqctx: RequestContext<Self::Context>,
        query: Query<v1::link::LinkFilter>,
    ) -> Result<HttpResponseOk<Vec<v1::link::LinkView>>, HttpError> {
        Self::link_list_all_v12(rqctx, query).await.map(|resp| {
            resp.map(|list| {
                list.into_iter()
                    .map(Into::into)
                    .collect::<Vec<v1::link::LinkView>>()
            })
        })
    }

    /// Return whether the link is enabled.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/enabled",
    }]
    async fn link_enabled_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError>;

    /// Enable or disable a link.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/enabled",
    }]
    async fn link_enabled_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return whether the link is configured to act as an IPv6 endpoint
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/ipv6-enabled",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_ipv6_enabled_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError>;

    /// Return whether the link is configured to act as an IPv6 endpoint
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/ipv6_enabled",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_ipv6_enabled_get",
    }]
    async fn link_ipv6_enabled_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError> {
        Self::link_ipv6_enabled_get(rqctx, path).await
    }

    /// Set whether a port is configured to act as an IPv6 endpoint
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/ipv6-enabled",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_ipv6_enabled_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Set whether a port is configured to act as an IPv6 endpoint
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/ipv6_enabled",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_ipv6_enabled_set",
    }]
    async fn link_ipv6_enabled_set_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::link_ipv6_enabled_set(rqctx, path, body).await
    }

    /// Return whether the link is in KR mode.
    ///
    /// "KR" refers to the Ethernet standard for the link, which are defined in
    /// various clauses of the IEEE 802.3 specification. "K" is used to denote a
    /// link over an electrical cabled backplane, and "R" refers to "scrambled
    /// encoding", a 64B/66B bit-encoding scheme.
    ///
    /// Thus this should be true iff a link is on the cabled backplane.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/kr",
    }]
    async fn link_kr_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError>;

    /// Enable or disable a link.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/kr",
    }]
    async fn link_kr_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return whether the link is configured to use autonegotiation with its peer
    /// link.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/autoneg",
    }]
    async fn link_autoneg_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError>;

    /// Set whether a port is configured to use autonegotation with its peer link.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/autoneg",
    }]
    async fn link_autoneg_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Set a link's PRBS speed and mode.
    #[endpoint {
        method = PUT,
        versions = VERSION_OPENAPI_LINT..,
        path = "/ports/{port_id}/links/{link_id}/prbs",
    }]
    async fn link_prbs_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<latest::port::PortPrbsMode>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Set a link's PRBS speed and mode.
    #[endpoint {
        method = PUT,
        versions = VERSION_PRBS_ERROR_TRACKING..VERSION_OPENAPI_LINT,
        path = "/ports/{port_id}/links/{link_id}/prbs",
        operation_id = "link_prbs_set",
    }]
    async fn link_prbs_set_v12(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
        body: TypedBody<v12::port::PortPrbsMode>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::link_prbs_set(rqctx, path, body.map(Into::into)).await
    }

    /// Set a link's PRBS speed and mode.
    #[endpoint {
        method = PUT,
        versions = ..VERSION_PRBS_ERROR_TRACKING,
        path = "/ports/{port_id}/links/{link_id}/prbs",
        operation_id = "link_prbs_set",
    }]
    async fn link_prbs_set_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
        body: TypedBody<v1::port::PortPrbsMode>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mode = v12::port::PortPrbsMode::try_from(body.into_inner())
            .map_err(|e| {
                HttpError::for_bad_request(None, format!("bad PRBS mode: {e}"))
            })?;

        Self::link_prbs_set_v12(rqctx, path, TypedBody::from(mode)).await
    }

    /// Return the link's PRBS speed and mode.
    ///
    /// During link training, a pseudorandom bit sequence (PRBS) is used to allow
    /// each side to synchronize their clocks and set various parameters on the
    /// underlying circuitry (such as filter gains).
    #[endpoint {
        method = GET,
        versions = VERSION_OPENAPI_LINT..,
        path = "/ports/{port_id}/links/{link_id}/prbs",
    }]
    async fn link_prbs_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::port::PortPrbsMode>, HttpError>;

    /// Return the link's PRBS speed and mode.
    ///
    /// During link training, a pseudorandom bit sequence (PRBS) is used to allow
    /// each side to synchronize their clocks and set various parameters on the
    /// underlying circuitry (such as filter gains).
    #[endpoint {
        method = GET,
        versions = VERSION_PRBS_ERROR_TRACKING..VERSION_OPENAPI_LINT,
        path = "/ports/{port_id}/links/{link_id}/prbs",
        operation_id = "link_prbs_get",
    }]
    async fn link_prbs_get_v12(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v12::port::PortPrbsMode>, HttpError> {
        Self::link_prbs_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /// Return the link's PRBS speed and mode.
    ///
    /// During link training, a pseudorandom bit sequence (PRBS) is used to allow
    /// each side to synchronize their clocks and set various parameters on the
    /// underlying circuitry (such as filter gains).
    #[endpoint {
        method = GET,
        versions = ..VERSION_PRBS_ERROR_TRACKING,
        path = "/ports/{port_id}/links/{link_id}/prbs",
        operation_id = "link_prbs_get",
    }]
    async fn link_prbs_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::port::PortPrbsMode>, HttpError> {
        Self::link_prbs_get_v12(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Return whether a link is up.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/linkup",
    }]
    async fn link_linkup_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError>;

    /// Return any fault currently set on this link
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/fault",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_fault_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::fault::FaultCondition>, HttpError>;

    /// Return any fault currently set on this link
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/fault",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_fault_get",
    }]
    async fn link_fault_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::fault::FaultCondition>, HttpError> {
        Self::link_fault_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /// Clear any fault currently set on this link
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/fault",
    }]
    async fn link_fault_clear(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /// Inject a fault on this link
    #[endpoint {
        method = POST,
        path = "/ports/{port_id}/links/{link_id}/fault",
    }]
    async fn link_fault_inject(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        entry: TypedBody<String>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// List the IPv4 addresses associated with a link.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/ipv4",
    }]
    async fn link_ipv4_list(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        query: Query<
            PaginationParams<EmptyScanParams, latest::addr::IpToken<Ipv4Addr>>,
        >,
    ) -> Result<HttpResponseOk<ResultsPage<latest::port::Ipv4Entry>>, HttpError>;

    /// Add an IPv4 address to a link.
    #[endpoint {
        method = POST,
        path = "/ports/{port_id}/links/{link_id}/ipv4",
    }]
    async fn link_ipv4_create(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        entry: TypedBody<latest::port::Ipv4Entry>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Clear all IPv4 addresses from a link.
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/ipv4",
        versions = ..VERSION_ADDRESS_TAGS
    }]
    async fn link_ipv4_reset(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        // This endpoint had no users at the time of deprecation.
        // This blanket rejection enabled entirely removing the
        // corresponding (unused) handler code from DPD.

        let _ = rqctx;
        let _ = path;

        Err(HttpError::for_client_error(
            None,
            ClientErrorStatusCode::GONE,
            ADDR_RESET_EMSG.to_string(),
        ))
    }

    /// Remove an IPv4 address from this link.
    ///
    /// If no tag is provided, the address is immediately deleted.
    /// If a tag is provided, this tag's claim on the address is released,
    /// and the address is deleted if it has no remaining tags.
    ///
    /// Returns 404 NOT_FOUND if the (tagged) address is not registered
    /// on this link. The address may still be registered on another
    /// link or tag.
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/ipv4/{address}",
        versions = VERSION_ADDRESS_TAGS..
    }]
    async fn link_ipv4_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkIpv4Path>,
        tag: Query<latest::misc::MaybeTagged<()>>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    // This version's replacement allows users to specify a tag
    // scope for deletion. That allows callers to cooperate more easily.
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/ipv4/{address}",
        versions = ..VERSION_ADDRESS_TAGS,
        operation_id = "link_ipv4_delete"
    }]
    async fn link_ipv4_delete_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkIpv4Path>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::link_ipv4_delete(
            rqctx,
            path,
            latest::misc::MaybeTagged::default().into(),
        )
        .await
    }

    /// List the IPv6 addresses associated with a link.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/ipv6",
    }]
    async fn link_ipv6_list(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        query: Query<
            PaginationParams<EmptyScanParams, latest::addr::IpToken<Ipv6Addr>>,
        >,
    ) -> Result<HttpResponseOk<ResultsPage<latest::port::Ipv6Entry>>, HttpError>;

    /// Add an IPv6 address to a link.
    #[endpoint {
        method = POST,
        path = "/ports/{port_id}/links/{link_id}/ipv6",
    }]
    async fn link_ipv6_create(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        entry: TypedBody<latest::port::Ipv6Entry>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Clear all IPv6 addresses from a link.
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/ipv6",
        versions = ..VERSION_ADDRESS_TAGS
    }]
    async fn link_ipv6_reset(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let _ = rqctx;
        let _ = path;

        Err(HttpError::for_client_error(
            None,
            ClientErrorStatusCode::GONE,
            ADDR_RESET_EMSG.to_string(),
        ))
    }

    /// Remove an IPv6 address from this link.
    ///
    /// If no tag is provided, the address is immediately deleted.
    /// If a tag is provided, this tag's claim on the address is released,
    /// and the address is deleted if it has no remaining tags.
    ///
    /// Returns 404 NOT_FOUND if the (tagged) address is not registered
    /// on this link. The address may still be registered on another
    /// link or tag.
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/ipv6/{address}",
        versions = VERSION_ADDRESS_TAGS..,
    }]
    async fn link_ipv6_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkIpv6Path>,
        tag: Query<latest::misc::MaybeTagged<()>>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    // Replaced for the same reason as [`link_ipv4_delete_v1`].
    #[endpoint {
        method = DELETE,
        path = "/ports/{port_id}/links/{link_id}/ipv6/{address}",
        versions = ..VERSION_ADDRESS_TAGS,
        operation_id = "link_ipv6_delete"
    }]
    async fn link_ipv6_delete_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkIpv6Path>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::link_ipv6_delete(
            rqctx,
            path,
            latest::misc::MaybeTagged::default().into(),
        )
        .await
    }

    /// Get a link's MAC address.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/mac",
    }]
    async fn link_mac_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::network::MacAddr>, HttpError>;

    /// Set a link's MAC address.
    // TODO-correctness: A link's MAC address should be determined by the FRUID
    // data, not under the control of the client. We really only need this for
    // the integration tests in `dpd-client`. We should consider removing it for
    // production.
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/mac",
    }]
    async fn link_mac_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<latest::network::MacAddr>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Return whether the link is configured to drop non-nat traffic
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/nat_only",
        versions = ..VERSION_UPLINK_PORTS,
        operation_id = "link_nat_only_get",
    }]
    async fn link_nat_only_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError> {
        Self::link_uplink_get(rqctx, path).await
    }

    /// Return whether a port is intended to carry uplink traffic
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/uplink",
        versions = VERSION_UPLINK_PORTS..,
    }]
    async fn link_uplink_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<bool>, HttpError>;

    /// Set whether a port is configured to use drop non-nat traffic
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/nat_only",
        versions = ..VERSION_UPLINK_PORTS,
        operation_id = "link_nat_only_set",
    }]
    async fn link_nat_only_set_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::link_uplink_set(rqctx, path, body).await
    }

    /// Set whether a port is intended to carry uplink traffic
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/uplink",
        versions = VERSION_UPLINK_PORTS..,
    }]
    async fn link_uplink_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<bool>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Get the event history for the given link.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/history",
        versions = VERSION_WALLCLOCK_HISTORY..,
    }]
    async fn link_history_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::link::LinkHistory>, HttpError>;

    /// Get the event history for the given link.
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/history",
        versions = ..VERSION_WALLCLOCK_HISTORY,
        operation_id = "link_history_get",
    }]
    async fn link_history_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::link::LinkHistory>, HttpError> {
        Self::link_history_get(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get loopback IPv4 addresses.
     */
    #[endpoint {
        method = GET,
        path = "/loopback/ipv4",
    }]
    async fn loopback_ipv4_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::port::Ipv4Entry>>, HttpError>;

    /// Creates an IPv4 loopback address if one does not yet exist.
    ///
    /// Returns CONFLICT 409 if this address already belongs to another
    /// interface.
    #[endpoint {
        method = POST,
        path = "/loopback/ipv4",
        versions = VERSION_ADDRESS_TAGS..,
    }]
    async fn loopback_ipv4_create(
        rqctx: RequestContext<Self::Context>,
        val: TypedBody<latest::port::Ipv4Entry>,
    ) -> Result<HttpResponseOk<latest::misc::CmdAck>, HttpError>;

    /// Add a loopback IPv4.
    #[endpoint {
        method = POST,
        path = "/loopback/ipv4",
        versions = ..VERSION_ADDRESS_TAGS,
        operation_id = "loopback_ipv4_create"
    }]
    async fn loopback_ipv4_create_v1(
        rqctx: RequestContext<Self::Context>,
        val: TypedBody<latest::port::Ipv4Entry>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::loopback_ipv4_create(rqctx, val).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    /// Remove a loopback IPv4 address.
    ///
    /// If no tag is provided, the address is immediately deleted.
    /// If a tag is provided, this tag's claim on the address is released,
    /// and the address is deleted if it has no remaining tags.
    ///
    /// Returns 200 for any exit condition in which this address
    /// does not exist on loopback, even if the address still
    /// exists on another interface.
    #[endpoint {
        method = DELETE,
        path = "/loopback/ipv4/{ipv4}",
        versions = VERSION_ADDRESS_TAGS..
    }]
    async fn loopback_ipv4_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::loopback::LoopbackIpv4Path>,
        tag: Query<latest::misc::MaybeTagged<()>>,
    ) -> Result<HttpResponseOk<latest::misc::CmdAck>, HttpError>;

    // Replaced for the same reason as [`link_ipv4_delete_v1`].
    #[endpoint {
        method = DELETE,
        path = "/loopback/ipv4/{ipv4}",
        versions = ..VERSION_ADDRESS_TAGS,
        operation_id = "loopback_ipv4_delete"
    }]
    async fn loopback_ipv4_delete_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::loopback::LoopbackIpv4Path>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::loopback_ipv4_delete(
            rqctx,
            path,
            latest::misc::MaybeTagged::default().into(),
        )
        .await?;
        Ok(HttpResponseDeleted())
    }

    /**
     * Get loopback IPv6 addresses.
     */
    #[endpoint {
        method = GET,
        path = "/loopback/ipv6",
    }]
    async fn loopback_ipv6_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::port::Ipv6Entry>>, HttpError>;

    /// Creates an IPv6 loopback address if one does not yet exist.
    ///
    /// Returns CONFLICT 409 if this address already belongs to another
    /// interface.
    #[endpoint {
        method = POST,
        path = "/loopback/ipv6",
        versions = VERSION_ADDRESS_TAGS..
    }]
    async fn loopback_ipv6_create(
        rqctx: RequestContext<Self::Context>,
        val: TypedBody<latest::port::Ipv6Entry>,
    ) -> Result<HttpResponseOk<latest::misc::CmdAck>, HttpError>;

    /// Add a loopback IPv6.
    #[endpoint {
        method = POST,
        path = "/loopback/ipv6",
        versions = ..VERSION_ADDRESS_TAGS,
        operation_id = "loopback_ipv6_create"
    }]
    async fn loopback_ipv6_create_v1(
        rqctx: RequestContext<Self::Context>,
        val: TypedBody<latest::port::Ipv6Entry>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::loopback_ipv6_create(rqctx, val).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    /// Remove a loopback IPv6 address.
    ///
    /// If no tag is provided, the address is immediately deleted.
    /// If a tag is provided, this tag's claim on the address is released,
    /// and the address is deleted if it has no remaining tags.
    ///
    /// Returns 200 for any exit condition in which this address
    /// does not exist on loopback, even if the address still
    /// exists on another interface.
    #[endpoint {
        method = DELETE,
        path = "/loopback/ipv6/{ipv6}",
        versions = VERSION_ADDRESS_TAGS..,
    }]
    async fn loopback_ipv6_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::loopback::LoopbackIpv6Path>,
        tag: Query<latest::misc::MaybeTagged<()>>,
    ) -> Result<HttpResponseOk<latest::misc::CmdAck>, HttpError>;

    // Replaced for the same reason as [`link_ipv4_delete_v1`].
    #[endpoint {
        method = DELETE,
        path = "/loopback/ipv6/{ipv6}",
        versions = ..VERSION_ADDRESS_TAGS,
        operation_id = "loopback_ipv6_delete"
    }]
    async fn loopback_ipv6_delete_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::loopback::LoopbackIpv6Path>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::loopback_ipv6_delete(
            rqctx,
            path,
            latest::misc::MaybeTagged::default().into(),
        )
        .await?;
        Ok(HttpResponseDeleted())
    }

    /**
     * Get all of the external addresses in use for NAT mappings.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv6",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn nat_ipv6_addresses_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<PaginationParams<EmptyScanParams, latest::arp::Ipv6Token>>,
    ) -> Result<
        HttpResponseOk<ResultsPage<latest::nat::NatIpv6Address>>,
        HttpError,
    >;

    /**
     * Get all of the external addresses in use for NAT mappings.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv6",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "nat_ipv6_addresses_list",
    }]
    async fn nat_ipv6_addresses_list_v1(
        rqctx: RequestContext<Self::Context>,
        query: Query<PaginationParams<EmptyScanParams, v1::arp::Ipv6Token>>,
    ) -> Result<HttpResponseOk<ResultsPage<Ipv6Addr>>, HttpError> {
        let page = Self::nat_ipv6_addresses_list(rqctx, query).await?.0;
        Ok(HttpResponseOk(ResultsPage {
            next_page: page.next_page,
            items: page.items.into_iter().map(Into::into).collect(),
        }))
    }

    /**
     * Get all of the external->internal NAT mappings for a given address.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv6/{ipv6}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn nat_ipv6_list(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv6Path>,
        query: Query<PaginationParams<EmptyScanParams, latest::nat::NatToken>>,
    ) -> Result<
        HttpResponseOk<ResultsPage<latest::nat::IpNat<Ipv6Addr>>>,
        HttpError,
    >;

    /**
     * Get all of the external->internal NAT mappings for a given address.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv6/{ipv6}",
        versions = ..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "nat_ipv6_list",
    }]
    async fn nat_ipv6_list_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::nat::NatIpv6Path>,
        query: Query<PaginationParams<EmptyScanParams, v1::nat::NatToken>>,
    ) -> Result<HttpResponseOk<ResultsPage<v1::nat::Ipv6Nat>>, HttpError> {
        let HttpResponseOk(page) =
            Self::nat_ipv6_list(rqctx, path, query).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * Get the NAT mapping for an external IPv6 address and starting L3 port.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv6/{ipv6}/{low}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn nat_ipv6_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv6PortPath>,
    ) -> Result<HttpResponseOk<latest::network::NatTarget>, HttpError>;

    /**
     * Get the external->internal NAT mapping for the given address and starting L3
     * port.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv6/{ipv6}/{low}",
        versions = ..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "nat_ipv6_get",
    }]
    async fn nat_ipv6_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::nat::NatIpv6PortPath>,
    ) -> Result<HttpResponseOk<v1::network::NatTarget>, HttpError> {
        Self::nat_ipv6_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /**
     * Add a NAT mapping for an external IPv6 address and L3 port range.
     *
     * This maps an external IPv6 address and L3 port range to:
     *  - A gimlet's IPv6 address
     *  - A gimlet's MAC address
     *  - A Geneve VNI
     *
     * These identify the gimlet on which a guest is running, and give OPTE the
     * information it needs to identify the guest VM that uses the external IPv6
     * and port range when making connections outside of an Oxide rack.
     */
    #[endpoint {
        method = PUT,
        path = "/nat/ipv6/{ipv6}/{low}/{high}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn nat_ipv6_create(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv6RangePath>,
        target: TypedBody<latest::network::NatTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Add an external->internal NAT mapping for the given address and L3 port
     * range.
     *
     * This maps an external IPv6 address and L3 port range to:
     *  - A gimlet's IPv6 address
     *  - A gimlet's MAC address
     *  - A Geneve VNI
     *
     * These identify the gimlet on which a guest is running, and gives OPTE the
     * information it needs to  identify the guest VM that uses the external IPv6
     * and port range when making connections outside of an Oxide rack.
     */
    #[endpoint {
        method = PUT,
        path = "/nat/ipv6/{ipv6}/{low}/{high}",
        versions = ..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "nat_ipv6_create",
    }]
    async fn nat_ipv6_create_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::nat::NatIpv6RangePath>,
        target: TypedBody<v1::network::NatTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::nat_ipv6_create(rqctx, path, target.map(Into::into)).await
    }

    /**
     * Delete the NAT mapping for an IPv6 address and starting L3 port.
     */
    #[endpoint {
        method = DELETE,
        path = "/nat/ipv6/{ipv6}/{low}"
    }]
    async fn nat_ipv6_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv6PortPath>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Clear all IPv6 NAT mappings.
     */
    #[endpoint {
        method = DELETE,
        path = "/nat/ipv6"
    }]
    async fn nat_ipv6_reset(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Get all of the external addresses in use for IPv4 NAT mappings.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv4",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn nat_ipv4_addresses_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<PaginationParams<EmptyScanParams, latest::arp::Ipv4Token>>,
    ) -> Result<
        HttpResponseOk<ResultsPage<latest::nat::NatIpv4Address>>,
        HttpError,
    >;

    /**
     * Get all of the external addresses in use for IPv4 NAT mappings.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv4",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "nat_ipv4_addresses_list",
    }]
    async fn nat_ipv4_addresses_list_v1(
        rqctx: RequestContext<Self::Context>,
        query: Query<PaginationParams<EmptyScanParams, v1::arp::Ipv4Token>>,
    ) -> Result<HttpResponseOk<ResultsPage<Ipv4Addr>>, HttpError> {
        let page = Self::nat_ipv4_addresses_list(rqctx, query).await?.0;
        Ok(HttpResponseOk(ResultsPage {
            next_page: page.next_page,
            items: page.items.into_iter().map(Into::into).collect(),
        }))
    }

    /**
     * Get all of the external->internal NAT mappings for a given IPv4 address.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv4/{ipv4}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn nat_ipv4_list(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv4Path>,
        query: Query<PaginationParams<EmptyScanParams, latest::nat::NatToken>>,
    ) -> Result<
        HttpResponseOk<ResultsPage<latest::nat::IpNat<Ipv4Addr>>>,
        HttpError,
    >;

    /**
     * Get all of the external->internal NAT mappings for a given IPv4 address.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv4/{ipv4}",
        versions = ..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "nat_ipv4_list",
    }]
    async fn nat_ipv4_list_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::nat::NatIpv4Path>,
        query: Query<PaginationParams<EmptyScanParams, v1::nat::NatToken>>,
    ) -> Result<HttpResponseOk<ResultsPage<v1::nat::Ipv4Nat>>, HttpError> {
        let HttpResponseOk(page) =
            Self::nat_ipv4_list(rqctx, path, query).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * Get the NAT mapping for an external IPv4 address and starting L3 port.
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv4/{ipv4}/{low}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn nat_ipv4_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv4PortPath>,
    ) -> Result<HttpResponseOk<latest::network::NatTarget>, HttpError>;

    /**
     * Get the external->internal NAT mapping for the given address/port
     */
    #[endpoint {
        method = GET,
        path = "/nat/ipv4/{ipv4}/{low}",
        versions = ..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "nat_ipv4_get",
    }]
    async fn nat_ipv4_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::nat::NatIpv4PortPath>,
    ) -> Result<HttpResponseOk<v1::network::NatTarget>, HttpError> {
        Self::nat_ipv4_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /**
     * Add a NAT mapping for an external IPv4 address and L3 port range.
     *
     * This maps an external IPv4 address and L3 port range to:
     *  - A sled's IPv6 address
     *  - The destination NIC's MAC address
     *  - A Geneve VNI
     *
     * These identify the sled on which a guest is running, and give OPTE the
     * information it needs to identify the guest VM that uses the external IPv4
     * address and port range when making connections outside of an Oxide rack.
     */

    #[endpoint {
        method = PUT,
        path = "/nat/ipv4/{ipv4}/{low}/{high}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn nat_ipv4_create(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv4RangePath>,
        target: TypedBody<latest::network::NatTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Add an external->internal NAT mapping for the given address/port range
     *
     * This maps an external IPv6 address and L3 port range to:
     *  - A gimlet's IPv6 address
     *  - A gimlet's MAC address
     *  - A Geneve VNI
     *
     * These identify the gimlet on which a guest is running, and gives OPTE the
     * information it needs to  identify the guest VM that uses the external IPv6
     * and port range when making connections outside of an Oxide rack.
     */
    #[endpoint {
        method = PUT,
        path = "/nat/ipv4/{ipv4}/{low}/{high}",
        versions = ..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "nat_ipv4_create",
    }]
    async fn nat_ipv4_create_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::nat::NatIpv4RangePath>,
        target: TypedBody<v1::network::NatTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::nat_ipv4_create(rqctx, path, target.map(Into::into)).await
    }

    /**
     * Clear the NAT mappings for an IPv4 address and starting L3 port.
     */
    #[endpoint {
        method = DELETE,
        path = "/nat/ipv4/{ipv4}/{low}"
    }]
    async fn nat_ipv4_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::nat::NatIpv4PortPath>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Clear all IPv4 NAT mappings.
     */
    #[endpoint {
        method = DELETE,
        path = "/nat/ipv4"
    }]
    async fn nat_ipv4_reset(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Get all of the external subnets with internal mappings
     */
    #[endpoint {
        method = GET,
        path = "/attached-subnet",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn attached_subnet_list(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<
                EmptyScanParams,
                latest::route::AttachedSubnetToken,
            >,
        >,
    ) -> Result<
        HttpResponseOk<
            ResultsPage<latest::attached_subnet::AttachedSubnetEntry>,
        >,
        HttpError,
    >;

    /**
     * Get all of the external subnets with internal mappings
     */
    #[endpoint {
        method = GET,
        path = "/attached-subnet",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "attached_subnet_list",
    }]
    async fn attached_subnet_list_v14(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<EmptyScanParams, v3::route::AttachedSubnetToken>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v3::attached_subnet::AttachedSubnetEntry>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::attached_subnet_list(rqctx, query).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * Get all of the external subnets with internal mappings
     */
    #[endpoint {
        method = GET,
        path = "/attached_subnet",
        versions = VERSION_ATTACHED_SUBNETS..VERSION_OPENAPI_LINT,
        operation_id = "attached_subnet_list",
    }]
    async fn attached_subnet_list_v3(
        rqctx: RequestContext<Self::Context>,
        query: Query<
            PaginationParams<EmptyScanParams, v3::route::AttachedSubnetToken>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v3::attached_subnet::AttachedSubnetEntry>>,
        HttpError,
    > {
        Self::attached_subnet_list_v14(rqctx, query).await
    }

    /**
     * Get the mapping for the given external subnet.
     */
    #[endpoint {
        method = GET,
        path = "/attached-subnet/{subnet}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn attached_subnet_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::SubnetPath>,
    ) -> Result<HttpResponseOk<latest::network::InstanceTarget>, HttpError>;

    /**
     * Get the mapping for the given external subnet.
     */
    #[endpoint {
        method = GET,
        path = "/attached-subnet/{subnet}",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "attached_subnet_get",
    }]
    async fn attached_subnet_get_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v3::route::SubnetPath>,
    ) -> Result<HttpResponseOk<v3::network::InstanceTarget>, HttpError> {
        Self::attached_subnet_get(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get the mapping for the given external subnet.
     */
    #[endpoint {
        method = GET,
        path = "/attached_subnet/{subnet}",
        versions = VERSION_ATTACHED_SUBNETS..VERSION_OPENAPI_LINT,
        operation_id = "attached_subnet_get",
    }]
    async fn attached_subnet_get_v3(
        rqctx: RequestContext<Self::Context>,
        path: Path<v3::route::SubnetPath>,
    ) -> Result<HttpResponseOk<v3::network::InstanceTarget>, HttpError> {
        Self::attached_subnet_get_v14(rqctx, path).await
    }

    /**
     * Add a mapping to an internal target for an external subnet address.
     *
     * The target identifies the gimlet on which a guest is running, and gives
     * OPTE the information it needs to identify the guest VM that uses the
     * external subnet.
     */
    #[endpoint {
        method = PUT,
        path = "/attached-subnet/{subnet}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn attached_subnet_create(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::SubnetPath>,
        target: TypedBody<latest::network::InstanceTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Add a mapping to an internal target for an external subnet address.
     *
     * These identify the gimlet on which a guest is running, and gives OPTE the
     * information it needs to  identify the guest VM that uses the external
     * subnet.
     */
    #[endpoint {
        method = PUT,
        path = "/attached-subnet/{subnet}",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "attached_subnet_create",
    }]
    async fn attached_subnet_create_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v3::route::SubnetPath>,
        target: TypedBody<v3::network::InstanceTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::attached_subnet_create(rqctx, path, target.map(Into::into)).await
    }

    /**
     * Add a mapping to an internal target for an external subnet address.
     *
     * These identify the gimlet on which a guest is running, and gives OPTE the
     * information it needs to  identify the guest VM that uses the external
     * subnet.
     */
    #[endpoint {
        method = PUT,
        path = "/attached_subnet/{subnet}",
        versions = VERSION_ATTACHED_SUBNETS..VERSION_OPENAPI_LINT,
        operation_id = "attached_subnet_create",
    }]
    async fn attached_subnet_create_v3(
        rqctx: RequestContext<Self::Context>,
        path: Path<v3::route::SubnetPath>,
        target: TypedBody<v3::network::InstanceTarget>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::attached_subnet_create_v14(rqctx, path, target).await
    }

    /**
     * Delete the mapping for an external subnet
     */
    #[endpoint {
        method = DELETE,
        path = "/attached-subnet/{subnet}",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn attached_subnet_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::route::SubnetPath>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Delete the mapping for an external subnet
     */
    #[endpoint {
        method = DELETE,
        path = "/attached_subnet/{subnet}",
        versions = VERSION_ATTACHED_SUBNETS..VERSION_OPENAPI_LINT,
        operation_id = "attached_subnet_delete",
    }]
    async fn attached_subnet_delete_v3(
        rqctx: RequestContext<Self::Context>,
        path: Path<v3::route::SubnetPath>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::attached_subnet_delete(rqctx, path).await
    }

    /**
     * Clear all external subnet mappings
     */
    #[endpoint {
        method = DELETE,
        path = "/attached-subnet",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn attached_subnet_reset(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Clear all external subnet mappings
     */
    #[endpoint {
        method = DELETE,
        path = "/attached_subnet",
        versions = VERSION_ATTACHED_SUBNETS..VERSION_OPENAPI_LINT,
        operation_id = "attached_subnet_reset",
    }]
    async fn attached_subnet_reset_v3(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::attached_subnet_reset(rqctx).await
    }

    /// Clear all settings associated with a specific tag.
    ///
    /// This removes:
    ///
    /// - All ARP or NDP table entries.
    /// - All routes
    /// - All links on all switch ports
    // Note: This endpoint does not clear multicast groups.
    // TODO-security: This endpoint should probably not exist.
    #[endpoint {
        method = DELETE,
        path = "/all-settings/{tag}",
    }]
    async fn reset_all_tagged(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::misc::TagPath>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Clear all settings.
    ///
    /// This removes all data entirely.
    // Note: Unlike `reset_all_tagged`, this endpoint does clear multicast groups.
    // TODO-security: This endpoint should probably not exist.
    #[endpoint {
        method = DELETE,
        path = "/all-settings"
    }]
    async fn reset_all(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Get the LinkUp counters for all links.
    #[endpoint {
        method = GET,
        path = "/counters/linkup",
    }]
    async fn link_up_counters_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::link::LinkUpCounter>>, HttpError>;

    /// Get the LinkUp counters for the given link.
    #[endpoint {
        method = GET,
        path = "/counters/linkup/{port_id}/{link_id}",
    }]
    async fn link_up_counters_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::link::LinkUpCounter>, HttpError>;

    /// Get the autonegotiation FSM counters for the given link.
    #[endpoint {
        method = GET,
        path = "/counters/fsm/{port_id}/{link_id}",
    }]
    async fn link_fsm_counters_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::link::LinkFsmCounters>, HttpError>;

    /// Return detailed build information about the `dpd` server itself.
    #[endpoint {
        method = GET,
        path = "/build-info",
    }]
    async fn build_info(
        _rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<latest::misc::BuildInfo>, HttpError>;

    /**
     * Return the version of the `dpd` server itself.
     */
    #[endpoint {
        method = GET,
        path = "/dpd-version",
    }]
    async fn dpd_version(
        _rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<String>, HttpError>;

    /**
     * Return the server uptime.
     */
    #[endpoint {
        method = GET,
        path = "/dpd-uptime",
    }]
    async fn dpd_uptime(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<i64>, HttpError>;

    /// Used to request the metadata used to identify this dpd instance and its
    /// data with oximeter.
    #[endpoint {
        method = GET,
        path = "/oximeter-metadata",
        unpublished = true,
    }]
    async fn oximeter_collect_meta_endpoint(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<Option<latest::oxstats::OximeterMetadata>>,
        HttpError,
    >;

    /// Apply port settings atomically.
    ///
    /// These settings will be applied holistically, and to the extent possible
    /// atomically to a given port. In the event of a failure, a rollback is
    /// attempted. If the rollback fails, there will be inconsistent state. This
    /// failure mode returns the error code "rollback failure". For more details see
    /// the docs on the [`PortSettings`] type.
    ///
    /// Modifications within a link respect address tags. However, this may still
    /// delete a link even if it contains addresses belonging to other tags.
    ///
    /// This endpoint rejects all addresses not conforming to
    /// DPD's RouterIfaceIpAddr type
    #[endpoint {
        method = POST,
        versions = VERSION_ADDRESS_TAGS..,
        path = "/port/{port_id}/settings"
    }]
    async fn port_settings_apply(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
        query: Query<latest::misc::Tagged<()>>,
        body: TypedBody<latest::port::PortSettings>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    // This was replaced by a version that requires a tag.
    //
    // - DPD tags all addresses, so allowing a `None` tag just used
    //   an implicit empty string tag. That's confusing and unnecessary.
    // - This method ostensibly only succeeds if all settings were
    //   idempotently applied. So returning those same settings
    //   isn't super useful. And doing so implicates awkward
    //   async reconciler assumptions.
    #[endpoint {
        method = POST,
        versions = VERSION_OPENAPI_LINT..VERSION_ADDRESS_TAGS,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_apply"
    }]
    async fn port_settings_apply_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
        body: TypedBody<v14::port::PortSettings>,
    ) -> Result<HttpResponseOk<v14::port::PortSettings>, HttpError> {
        let tag = query.map(|inner| latest::misc::Tagged {
            tag: inner.tag.unwrap_or_default(),
            value: (),
        });

        let mut v14_settings = v14::port::PortSettings::default();
        let body = body.map(|s| {
            let v16_settings = v16::port::PortSettings::from(s);
            v14_settings = v16_settings.clone().into();
            v16_settings
        });

        Self::port_settings_apply(rqctx, path, tag, body).await?;
        Ok(HttpResponseOk(v14_settings))
    }

    /**
     * Apply port settings atomically.
     *
     * These settings will be applied holistically, and to the extent possible
     * atomically to a given port. In the event of a failure a rollback is
     * attempted. If the rollback fails there will be inconsistent state. This
     * failure mode returns the error code "rollback failure". For more details see
     * the docs on the [`PortSettings`] type.
     */
    #[endpoint {
        method = POST,
        versions = VERSION_ALLOW_DDM_TRAFFIC..VERSION_OPENAPI_LINT,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_apply",
    }]
    async fn port_settings_apply_v13(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
        body: TypedBody<v13::port::PortSettings>,
    ) -> Result<HttpResponseOk<v13::port::PortSettings>, HttpError> {
        Self::port_settings_apply_v14(rqctx, path, query, body.map(Into::into))
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Apply port settings atomically.
     *
     * These settings will be applied holistically, and to the extent possible
     * atomically to a given port. In the event of a failure a rollback is
     * attempted. If the rollback fails there will be inconsistent state. This
     * failure mode returns the error code "rollback failure". For more details see
     * the docs on the [`PortSettings`] type.
     */
    #[endpoint {
        method = POST,
        versions = ..VERSION_ALLOW_DDM_TRAFFIC,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_apply",
    }]
    async fn port_settings_apply_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
        body: TypedBody<v1::port::PortSettings>,
    ) -> Result<HttpResponseOk<v1::port::PortSettings>, HttpError> {
        Self::port_settings_apply_v13(rqctx, path, query, body.map(Into::into))
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Clears port settings atomically.
    ///
    /// This is similar to calling link_delete on all links of
    /// a port, however it also attempts to roll back to the
    /// previous state if something fails.
    #[endpoint {
        method = DELETE,
        versions = VERSION_ADDRESS_TAGS..,
        path = "/port/{port_id}/settings"
    }]
    async fn port_settings_clear(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    // This was replaced due to two issues:
    // - Tags have no effect on link deletion, and requiring
    //   an unused tag parameter was misleading.
    // - This returns PortSettings. It's unclear whether that's the previous
    //   settings or the resulting settings. The implementation chose the
    //   latter, which is pointless because a successful clear definitionally
    //   produces empty settings.
    #[endpoint {
        method = DELETE,
        versions = VERSION_OPENAPI_LINT..VERSION_ADDRESS_TAGS,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_clear"
    }]
    async fn port_settings_clear_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
    ) -> Result<HttpResponseOk<v14::port::PortSettings>, HttpError> {
        let _ = query;
        Self::port_settings_clear(rqctx, path)
            .await
            .map(|_| HttpResponseOk(v14::port::PortSettings::default()))
    }

    /**
     * Clear port settings atomically.
     */
    #[endpoint {
        method = DELETE,
        versions = VERSION_ALLOW_DDM_TRAFFIC..VERSION_OPENAPI_LINT,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_clear",
    }]
    async fn port_settings_clear_v13(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
    ) -> Result<HttpResponseOk<v13::port::PortSettings>, HttpError> {
        Self::port_settings_clear_v14(rqctx, path, query)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Clear port settings atomically.
     */
    #[endpoint {
        method = DELETE,
        versions = ..VERSION_ALLOW_DDM_TRAFFIC,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_clear",
    }]
    async fn port_settings_clear_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
    ) -> Result<HttpResponseOk<v1::port::PortSettings>, HttpError> {
        Self::port_settings_clear_v13(rqctx, path, query)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Retrieves the settings for all links on this port.
    ///
    /// Among tagged resources, only those matching the given
    /// tag are returned.
    ///
    /// This endpoint filters out the link's IPv6 link local address.
    /// Use link_ipv*_list if you want all addresses on a link
    /// regardless of tag or link local identity.
    #[endpoint {
        method = GET,
        versions = VERSION_ADDRESS_TAGS..,
        path = "/port/{port_id}/settings"
    }]
    async fn port_settings_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::port::PortIdPathParams>,
        query: Query<latest::misc::Tagged<()>>,
    ) -> Result<HttpResponseOk<latest::port::PortSettings>, HttpError>;

    /// Retrieves the settings for all links on this port.
    ///
    /// Addresses that fail conversion into `RouterIfaceIpAddr`
    /// are silently dropped.
    //
    // The version replacing this makes tag a required parameter.
    // Reconciler usage doesn't want tag `None` to return all addresses,
    // which forced dpd to implicitly unwrap tag `None` to a default `""`.
    #[endpoint {
        method = GET,
        versions = VERSION_OPENAPI_LINT..VERSION_ADDRESS_TAGS,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_get"
    }]
    async fn port_settings_get_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
    ) -> Result<HttpResponseOk<v14::port::PortSettings>, HttpError> {
        let query = query.map(|prev| latest::misc::Tagged {
            tag: prev.tag.unwrap_or_default(),
            value: (),
        });

        let settings = Self::port_settings_get(rqctx, path, query).await?;
        Ok(settings.map(v14::port::PortSettings::from))
    }

    /**
     * Get port settings atomically.
     */
    #[endpoint {
        method = GET,
        versions = VERSION_ALLOW_DDM_TRAFFIC..VERSION_OPENAPI_LINT,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_get",
    }]
    async fn port_settings_get_v13(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
    ) -> Result<HttpResponseOk<v13::port::PortSettings>, HttpError> {
        Self::port_settings_get_v14(rqctx, path, query)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get port settings atomically.
     */
    #[endpoint {
        method = GET,
        versions = ..VERSION_ALLOW_DDM_TRAFFIC,
        path = "/port/{port_id}/settings",
        operation_id = "port_settings_get",
    }]
    async fn port_settings_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::port::PortIdPathParams>,
        query: Query<v1::port::PortSettingsTag>,
    ) -> Result<HttpResponseOk<v1::port::PortSettings>, HttpError> {
        Self::port_settings_get_v13(rqctx, path, query)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Get switch identifiers.
    ///
    /// This endpoint returns the switch identifiers, which can be used for
    /// consistent field definitions across oximeter time series schemas.
    #[endpoint {
        method = GET,
        path = "/switch/identifiers",
        versions = VERSION_ASIC_DETAILS..,
    }]
    async fn switch_identifiers(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<latest::switch_identifiers::SwitchIdentifiers>,
        HttpError,
    >;

    /// Get switch identifiers.
    ///
    /// This endpoint returns the switch identifiers, which can be used for
    /// consistent field definitions across oximeter time series schemas.
    #[endpoint {
        method = GET,
        path = "/switch/identifiers",
        operation_id = "switch_identifiers",
        versions = ..VERSION_ASIC_DETAILS,
    }]
    async fn switch_identifiers_v1(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<v1::switch_identifiers::SwitchIdentifiers>,
        HttpError,
    > {
        let result = Self::switch_identifiers(rqctx).await?.0;
        Ok(HttpResponseOk(result.into()))
    }

    /// Collect the link data consumed by `tfportd`.  This app-specific convenience
    /// routine is meant to reduce the time and traffic expended on this once-per-
    /// second operation, by consolidating multiple per-link requests into a single
    /// per-switch request.
    #[endpoint {
        method = GET,
        path = "/links/tfport-data",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn tfport_data(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::link::TfportData>>, HttpError>;

    /// Collect the link data consumed by `tfportd`.  This app-specific convenience
    /// routine is meant to reduce the time and traffic expended on this once-per-
    /// second operation, by consolidating multiple per-link requests into a single
    /// per-switch request.
    #[endpoint {
        method = GET,
        path = "/links/tfport_data",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "tfport_data",
    }]
    async fn tfport_data_v1(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<v1::link::TfportData>>, HttpError> {
        Self::tfport_data(rqctx).await
    }

    /**
     * Get NAT generation number
     */
    #[endpoint {
        method = GET,
        path = "/rpw/nat/gen",
        versions = VERSION_DUAL_STACK_NAT_WORKFLOW..
    }]
    async fn nat_generation(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<i64>, HttpError>;

    /**
     * Get NATv4 generation number
     */
    #[endpoint {
        method = GET,
        path = "/rpw/nat/ipv4/gen",
        versions = ..VERSION_DUAL_STACK_NAT_WORKFLOW,
        operation_id = "ipv4_nat_generation",
    }]
    async fn ipv4_nat_generation_v1(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<i64>, HttpError> {
        Self::nat_generation(rqctx).await
    }

    /**
     * Trigger NAT Reconciliation
     */
    #[endpoint {
        method = POST,
        path = "/rpw/nat/trigger",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn nat_trigger_update(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Trigger NAT Reconciliation
     */
    #[endpoint {
        method = POST,
        path = "/rpw/nat/trigger",
        versions = VERSION_DUAL_STACK_NAT_WORKFLOW..VERSION_OPENAPI_LINT,
        operation_id = "nat_trigger_update",
    }]
    async fn nat_trigger_update_v2(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<()>, HttpError> {
        Self::nat_trigger_update(rqctx).await?;
        Ok(HttpResponseOk(()))
    }

    /**
     * Trigger NATv4 Reconciliation
     */
    #[endpoint {
        method = POST,
        path = "/rpw/nat/ipv4/trigger",
        versions = ..VERSION_DUAL_STACK_NAT_WORKFLOW,
        operation_id = "ipv4_nat_trigger_update",
    }]
    async fn ipv4_nat_trigger_update_v1(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<()>, HttpError> {
        Self::nat_trigger_update_v2(rqctx).await
    }

    /**
     * Get the list of P4 tables
     */
    #[endpoint {
        method = GET,
        path = "/table"
    }]
    async fn table_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<String>>, HttpError>;

    /**
     * Get the contents of a single P4 table.
     * The name of the table should match one of those returned by the
     * `table_list()` call.
     */
    #[endpoint {
        method = GET,
        path = "/table/{table}/dump",
        versions = VERSION_SNAPSHOT..
    }]
    async fn table_dump(
        rqctx: RequestContext<Self::Context>,
        query: Query<latest::snapshot::TableDumpOptions>,
        path: Path<latest::table::TableParam>,
    ) -> Result<HttpResponseOk<latest::table::Table>, HttpError>;

    /**
     * Get the contents of a single P4 table.
     * The name of the table should match one of those returned by the
     * `table_list()` call.
     */
    #[endpoint {
        method = GET,
        path = "/table/{table}/dump",
        versions = ..VERSION_SNAPSHOT,
        operation_id = "table_dump"
    }]
    async fn table_dump_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::table::TableParam>,
    ) -> Result<HttpResponseOk<v1::table::Table>, HttpError> {
        Self::table_dump(
            rqctx,
            Query::from(latest::snapshot::TableDumpOptions {
                from_hardware: false,
            }),
            path,
        )
        .await
    }

    /**
     * Get any counter data from a single P4 match-action table.
     * The name of the table should match one of those returned by the
     * `table_list()` call.
     */
    #[endpoint {
        method = GET,
        path = "/table/{table}/counters"
    }]
    async fn table_counters(
        rqctx: RequestContext<Self::Context>,
        query: Query<latest::counters::CounterSync>,
        path: Path<latest::table::TableParam>,
    ) -> Result<HttpResponseOk<Vec<latest::table::TableCounterEntry>>, HttpError>;

    /**
     * Get a list of all the available p4-defined counters.
     */
    #[endpoint {
        method = GET,
        path = "/counters/p4",
    }]
    async fn counter_list(
        _rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<String>>, HttpError>;

    /**
     * Reset a single p4-defined counter.
     * The name of the counter should match one of those returned by the
     * `counter_list()` call.
     */
    #[endpoint {
        method = POST,
        path = "/counters/p4/{counter}/reset",
    }]
    async fn counter_reset(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::counters::CounterPath>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Get the values for a given counter.
     * The name of the counter should match one of those returned by the
     * `counter_list()` call.
     */
    #[endpoint {
        method = GET,
        path = "/counters/p4/{counter}",
    }]
    async fn counter_get(
        rqctx: RequestContext<Self::Context>,
        query: Query<latest::counters::CounterSync>,
        path: Path<latest::counters::CounterPath>,
    ) -> Result<HttpResponseOk<Vec<latest::table::TableCounterEntry>>, HttpError>;

    /**
     * Create an external-only multicast group configuration.
     *
     * External-only groups carry either IPv4 or IPv6 traffic and share their
     * NAT target's replication groups. Any IPv6 scope from 3 through f can be
     * used, including admin-local, except for the reserved underlay subnet of
     * ff04::/64, which belongs specifically to the internal multicast API.
     *
     * The group address determines whether the group is any-source (ASM) or
     * source-specific (SSM). An SSM group requires at least one exact source.
     *
     * These groups have no member subscribers, as membership lives
     * only on the underlay group mapped to by the required NAT target.
     *
     * The NAT target must reference an existing underlay group. The underlay
     * group cannot already be referenced by another external group.
     */
    #[endpoint {
        method = POST,
        path = "/multicast/external-groups",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_group_create_external(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<latest::mcast::MulticastGroupCreateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<latest::mcast::MulticastGroupExternalResponse>,
        HttpError,
    >;

    /**
     * Create an external-only multicast group configuration.
     *
     * External-only groups are used for IPv4 and non-admin-local IPv6 multicast
     * traffic that doesn't require replication infrastructure. These groups use
     * simple forwarding tables and require a NAT target.
     */
    #[endpoint {
        method = POST,
        path = "/multicast/external-groups",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_group_create_external",
    }]
    async fn multicast_group_create_external_v14(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<v14::mcast::MulticastGroupCreateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<v14::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        let body = group
            .try_map(|entry| {
                v15::mcast::MulticastGroupCreateExternalEntry::try_from(entry)
            })
            .map_err(|e: v15::mcast::MulticastGroupCreateExternalError| {
                HttpError::for_bad_request(None, e.to_string())
            })?;

        // As of v14 (`OPENAPI_LINT`), a NAT target naming a missing underlay
        // group returned a 400, and this path now returns the v15 409.
        // v14 and earlier never reached production racks, which means there
        // was no existing caller for this to break.
        Self::multicast_group_create_external(rqctx, body)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Create an external-only multicast group configuration.
     *
     * External-only groups are used for IPv4 and non-admin-local IPv6 multicast
     * traffic that doesn't require replication infrastructure. These groups use
     * simple forwarding tables and require a NAT target.
     */
    #[endpoint {
        method = POST,
        path = "/multicast/external-groups",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_group_create_external",
    }]
    async fn multicast_group_create_external_v8(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<v7::mcast::MulticastGroupCreateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<v8::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        Self::multicast_group_create_external_v14(rqctx, group.map(Into::into))
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Create an external-only multicast group configuration.
    #[endpoint {
        method = POST,
        path = "/multicast/external-groups",
        versions = VERSION_MCAST_SOURCE_FILTER_ANY..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_create_external",
    }]
    async fn multicast_group_create_external_v7(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<v7::mcast::MulticastGroupCreateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<v7::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        Self::multicast_group_create_external_v8(rqctx, group)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Create an external-only multicast group configuration.
     *
     * External-only groups are used for IPv4 and non-admin-scoped IPv6
     * multicast traffic that doesn't require replication infrastructure.
     * These groups use simple forwarding tables and require a NAT target.
     */
    #[endpoint {
        method = POST,
        path = "/multicast/external-groups",
        versions = ..VERSION_MCAST_SOURCE_FILTER_ANY,
        operation_id = "multicast_group_create_external",
    }]
    async fn multicast_group_create_external_v1(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<v1::mcast::MulticastGroupCreateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<v1::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        Self::multicast_group_create_external_v7(rqctx, group.map(Into::into))
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Create an underlay (internal) multicast group configuration.
    #[endpoint {
        method = POST,
        path = "/multicast/underlay-groups",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn multicast_group_create_underlay(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<latest::mcast::MulticastGroupCreateUnderlayEntry>,
    ) -> Result<
        HttpResponseCreated<latest::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    >;

    /// Create an underlay (internal) multicast group configuration.
    #[endpoint {
        method = POST,
        path = "/multicast/underlay-groups",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_group_create_underlay",
    }]
    async fn multicast_group_create_underlay_v8(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<v8::mcast::MulticastGroupCreateUnderlayEntry>,
    ) -> Result<
        HttpResponseCreated<v8::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        Self::multicast_group_create_underlay(rqctx, group.map(Into::into))
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Create an underlay (internal) multicast group configuration.
     *
     * Underlay groups are used for admin-scoped IPv6 multicast traffic that
     * requires replication infrastructure. These groups support both external
     * and underlay members with full replication capabilities.
     */
    #[endpoint {
        method = POST,
        path = "/multicast/underlay-groups",
        versions = ..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_create_underlay",
    }]
    async fn multicast_group_create_underlay_v1(
        rqctx: RequestContext<Self::Context>,
        group: TypedBody<v1::mcast::MulticastGroupCreateUnderlayEntry>,
    ) -> Result<
        HttpResponseCreated<v1::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        let v4_body = group
            .try_map(|entry| {
                let group_ip =
                    v8::mcast::UnderlayMulticastIpv6::try_from(entry.group_ip)?;
                Ok(v8::mcast::MulticastGroupCreateUnderlayEntry {
                    group_ip,
                    tag: entry.tag,
                    members: entry.members,
                })
            })
            .map_err(|e: String| HttpError::for_bad_request(None, e))?;
        Self::multicast_group_create_underlay_v8(rqctx, v4_body)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Delete a multicast group configuration by IP address.
     *
     * The `tag` query parameter must match the group's existing tag.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/groups/{group_ip}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_group_delete(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastGroupIpParam>,
        query: Query<latest::mcast::MulticastGroupTagQuery>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Delete a multicast group configuration by IP address (API version 4+).
     *
     * All groups have tags (auto-generated if not provided at creation).
     * The tag query parameter must match the group's existing tag.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/groups/{group_ip}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_group_delete",
    }]
    async fn multicast_group_delete_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
        query: Query<v8::mcast::MulticastGroupTagQuery>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::multicast_group_delete(rqctx, path, query.map(Into::into)).await
    }

    /**
     * Delete a multicast group configuration by IP address.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/groups/{group_ip}",
        versions = ..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_delete",
    }]
    async fn multicast_group_delete_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        let param = path.into_inner();
        let tag = Self::multicast_group_tag(rqctx.context(), param.group_ip)?;
        Self::multicast_group_delete_v8(
            rqctx,
            Path::from(param),
            Query::from(v8::mcast::MulticastGroupTagQuery { tag: tag.into() }),
        )
        .await
    }

    fn multicast_group_tag(
        context: &Self::Context,
        group_ip: IpAddr,
    ) -> Result<String, HttpError>;

    /**
     * Reset all multicast group configurations.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/groups",
    }]
    async fn multicast_reset(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Get the multicast group configuration for a given group IP address.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups/{group_ip}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_group_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastGroupIpParam>,
    ) -> Result<HttpResponseOk<latest::mcast::MulticastGroupResponse>, HttpError>;

    /**
     * Get the multicast group configuration for a given group IP address.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups/{group_ip}",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_group_get",
    }]
    async fn multicast_group_get_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
    ) -> Result<HttpResponseOk<v14::mcast::MulticastGroupResponse>, HttpError>
    {
        Self::multicast_group_get(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get the multicast group configuration for a given group IP address.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups/{group_ip}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_group_get",
    }]
    async fn multicast_group_get_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
    ) -> Result<HttpResponseOk<v8::mcast::MulticastGroupResponse>, HttpError>
    {
        Self::multicast_group_get_v14(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Get the multicast group configuration for a given group IP address.
    #[endpoint {
        method = GET,
        path = "/multicast/groups/{group_ip}",
        versions = VERSION_MCAST_SOURCE_FILTER_ANY..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_get",
    }]
    async fn multicast_group_get_v7(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
    ) -> Result<HttpResponseOk<v7::mcast::MulticastGroupResponse>, HttpError>
    {
        Self::multicast_group_get_v8(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get the multicast group configuration for a given group IP address.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups/{group_ip}",
        versions = ..VERSION_MCAST_SOURCE_FILTER_ANY,
        operation_id = "multicast_group_get",
    }]
    async fn multicast_group_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
    ) -> Result<HttpResponseOk<v1::mcast::MulticastGroupResponse>, HttpError>
    {
        Self::multicast_group_get_v7(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Get an underlay (internal) multicast group configuration.
    #[endpoint {
        method = GET,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn multicast_group_get_underlay(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastUnderlayGroupIpParam>,
    ) -> Result<
        HttpResponseOk<latest::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    >;

    /// Get an underlay (internal) multicast group configuration.
    #[endpoint {
        method = GET,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_group_get_underlay",
    }]
    async fn multicast_group_get_underlay_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v8::mcast::MulticastUnderlayGroupIpParam>,
    ) -> Result<
        HttpResponseOk<v8::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        Self::multicast_group_get_underlay(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get an underlay (internal) multicast group configuration by admin-scoped
     * IPv6 address.
     *
     * Underlay groups handle admin-scoped IPv6 multicast traffic with
     * replication infrastructure for external and underlay members.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = ..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_get_underlay",
    }]
    async fn multicast_group_get_underlay_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastUnderlayGroupIpParam>,
    ) -> Result<
        HttpResponseOk<v1::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        let v4_path = path.try_map(|p| {
            v8::mcast::UnderlayMulticastIpv6::try_from(p.group_ip)
                .map(|group_ip| v8::mcast::MulticastUnderlayGroupIpParam {
                    group_ip,
                })
                .map_err(|e| {
                    HttpError::for_bad_request(
                        None,
                        format!("invalid group_ip: {e}"),
                    )
                })
        })?;

        Self::multicast_group_get_underlay_v8(rqctx, v4_path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /// Update an underlay (internal) multicast group configuration.
    ///
    /// The `tag` query parameter must match the group's existing tag.
    #[endpoint {
        method = PUT,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_group_update_underlay(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastUnderlayGroupIpParam>,
        query: Query<latest::mcast::MulticastGroupTagQuery>,
        group: TypedBody<latest::mcast::MulticastGroupUpdateUnderlayEntry>,
    ) -> Result<
        HttpResponseOk<latest::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    >;

    /// Update an underlay (internal) multicast group configuration.
    ///
    /// The `tag` query parameter must match the group's existing tag.
    #[endpoint {
        method = PUT,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_group_update_underlay",
    }]
    async fn multicast_group_update_underlay_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v8::mcast::MulticastUnderlayGroupIpParam>,
        query: Query<v8::mcast::MulticastGroupTagQuery>,
        group: TypedBody<v14::mcast::MulticastGroupUpdateUnderlayEntry>,
    ) -> Result<
        HttpResponseOk<v14::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        Self::multicast_group_update_underlay(
            rqctx,
            path,
            query.map(Into::into),
            group,
        )
        .await
    }

    /// Update an underlay (internal) multicast group configuration.
    ///
    /// The `tag` query parameter must match the group's existing tag.
    #[endpoint {
        method = PUT,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_group_update_underlay",
    }]
    async fn multicast_group_update_underlay_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v8::mcast::MulticastUnderlayGroupIpParam>,
        query: Query<v8::mcast::MulticastGroupTagQuery>,
        group: TypedBody<v8::mcast::MulticastGroupUpdateUnderlayEntry>,
    ) -> Result<
        HttpResponseOk<v8::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        Self::multicast_group_update_underlay_v14(
            rqctx,
            path,
            query,
            group.map(Into::into),
        )
        .await
        .map(|resp| resp.map(Into::into))
    }

    /**
     * Update an underlay (internal) multicast group configuration for a given
     * group IP address.
     *
     * Underlay groups are used for admin-scoped IPv6 multicast traffic that
     * requires replication infrastructure with external and underlay members.
     */
    #[endpoint {
        method = PUT,
        path = "/multicast/underlay-groups/{group_ip}",
        versions = ..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_update_underlay",
    }]
    async fn multicast_group_update_underlay_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastUnderlayGroupIpParam>,
        group: TypedBody<v1::mcast::MulticastGroupUpdateUnderlayEntry>,
    ) -> Result<
        HttpResponseOk<v1::mcast::MulticastGroupUnderlayResponse>,
        HttpError,
    > {
        let addr = path.into_inner().group_ip;
        let group_ip = v8::mcast::UnderlayMulticastIpv6::try_from(addr)
            .map_err(|e| {
                HttpError::for_bad_request(
                    None,
                    format!("invalid group_ip: {e}"),
                )
            })?;
        let mut entry = group.into_inner();
        let tag = match entry.tag.take() {
            Some(tag) => tag,
            None => {
                Self::multicast_group_tag(rqctx.context(), group_ip.into())?
            }
        };
        let path =
            Path::from(v8::mcast::MulticastUnderlayGroupIpParam { group_ip });
        let entry = v8::mcast::MulticastGroupUpdateUnderlayEntry::from(entry);

        Self::multicast_group_update_underlay_v8(
            rqctx,
            path,
            Query::from(v8::mcast::MulticastGroupTagQuery { tag: tag.into() }),
            TypedBody::from(entry),
        )
        .await
        .map(|resp| resp.map(Into::into))
    }

    /**
     * Update an external-only multicast group configuration for a given group IP address.
     *
     * External-only groups carry IPv4 or IPv6 traffic and share their NAT
     * target's replication groups. Any IPv6 scope from 3 through f can be
     * used, including admin-local, except for the reserved underlay subnet of
     * ff04::/64, which belongs to the internal multicast API.
     *
     * The path address must be a valid external multicast address.
     *
     * Omitting `sources` preserves the group's existing source filter.
     *
     * The `tag` query parameter must match the group's existing tag.
     * The NAT target must reference an existing underlay group. The underlay
     * group cannot be referenced by another external group.
     */
    #[endpoint {
        method = PUT,
        path = "/multicast/external-groups/{group_ip}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_group_update_external(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastExternalGroupIpParam>,
        query: Query<latest::mcast::MulticastGroupTagQuery>,
        group: TypedBody<latest::mcast::MulticastGroupUpdateExternalEntry>,
    ) -> Result<
        HttpResponseOk<latest::mcast::MulticastGroupExternalResponse>,
        HttpError,
    >;

    /**
     * Update an external-only multicast group configuration for a given group IP address.
     *
     * External-only groups are used for IPv4 and non-admin-local IPv6 multicast
     * traffic that doesn't require replication infrastructure.
     *
     * The `tag` query parameter must match the group's existing tag.
     */
    #[endpoint {
        method = PUT,
        path = "/multicast/external-groups/{group_ip}",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_group_update_external",
    }]
    async fn multicast_group_update_external_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
        query: Query<v8::mcast::MulticastGroupTagQuery>,
        group: TypedBody<v14::mcast::MulticastGroupUpdateExternalEntry>,
    ) -> Result<
        HttpResponseOk<v14::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        let path = path.try_map(|param| {
            v15::mcast::ensure_ssm_range_matches(param.group_ip)
                .map_err(|e| HttpError::for_bad_request(None, e.to_string()))?;
            v15::mcast::MulticastExternalGroupIpParam::try_from(param)
                .map_err(|e| HttpError::for_bad_request(None, e.to_string()))
        })?;

        let group = group
            .try_map(|entry| {
                v15::mcast::MulticastGroupUpdateExternalEntry::try_from(entry)
            })
            .map_err(|e: v15::mcast::MulticastGroupCreateExternalError| {
                HttpError::for_bad_request(None, e.to_string())
            })?;

        // As of v14 (`OPENAPI_LINT`), a NAT target naming a missing underlay
        // group returned a 400, and this path now returns the v15 409.
        // v14 and earlier never reached production racks, which means there
        // was no existing caller for this to break.
        Self::multicast_group_update_external(
            rqctx,
            path,
            query.map(Into::into),
            group,
        )
        .await
        .map(|resp| resp.map(Into::into))
    }

    /**
     * Update an external-only multicast group configuration for a given group IP address.
     *
     * External-only groups are used for IPv4 and non-admin-local IPv6 multicast
     * traffic that doesn't require replication infrastructure.
     *
     * The `tag` query parameter must match the group's existing tag.
     */
    #[endpoint {
        method = PUT,
        path = "/multicast/external-groups/{group_ip}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_group_update_external",
    }]
    async fn multicast_group_update_external_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
        query: Query<v8::mcast::MulticastGroupTagQuery>,
        group: TypedBody<v8::mcast::MulticastGroupUpdateExternalEntry>,
    ) -> Result<
        HttpResponseOk<v8::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        Self::multicast_group_update_external_v14(
            rqctx,
            path,
            query,
            group.map(Into::into),
        )
        .await
        .map(|resp| resp.map(Into::into))
    }

    /**
     * Update an external-only multicast group configuration.
     *
     * Tags are optional for backward compatibility.
     */
    #[endpoint {
        method = PUT,
        path = "/multicast/external-groups/{group_ip}",
        versions = VERSION_MCAST_SOURCE_FILTER_ANY..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_group_update_external",
    }]
    async fn multicast_group_update_external_v7(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
        group: TypedBody<v7::mcast::MulticastGroupUpdateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<v7::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        let param = path.into_inner();
        let mut entry = group.into_inner();
        let tag = match entry.tag.take() {
            Some(tag) => tag,
            None => Self::multicast_group_tag(rqctx.context(), param.group_ip)?,
        };

        let entry = v8::mcast::MulticastGroupUpdateExternalEntry::from(entry);
        let HttpResponseOk(response) =
            Self::multicast_group_update_external_v8(
                rqctx,
                Path::from(param),
                Query::from(v8::mcast::MulticastGroupTagQuery {
                    tag: tag.into(),
                }),
                TypedBody::from(entry),
            )
            .await?;
        Ok(HttpResponseCreated(response.into()))
    }

    /**
     * Update an external-only multicast group configuration for a given group IP address.
     *
     * External-only groups are used for IPv4 and non-admin-scoped IPv6
     * multicast traffic that doesn't require replication infrastructure.
     */
    #[endpoint {
        method = PUT,
        path = "/multicast/external-groups/{group_ip}",
        versions = ..VERSION_MCAST_SOURCE_FILTER_ANY,
        operation_id = "multicast_group_update_external",
    }]
    async fn multicast_group_update_external_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::mcast::MulticastGroupIpParam>,
        group: TypedBody<v1::mcast::MulticastGroupUpdateExternalEntry>,
    ) -> Result<
        HttpResponseCreated<v1::mcast::MulticastGroupExternalResponse>,
        HttpError,
    > {
        Self::multicast_group_update_external_v7(
            rqctx,
            path,
            group.map(Into::into),
        )
        .await
        .map(|resp| resp.map(Into::into))
    }

    /**
     * List all multicast groups.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_groups_list(
        rqctx: RequestContext<Self::Context>,
        query_params: Query<
            PaginationParams<
                EmptyScanParams,
                latest::mcast::MulticastGroupIpParam,
            >,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<latest::mcast::MulticastGroupResponse>>,
        HttpError,
    >;

    /**
     * List all multicast groups.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_groups_list",
    }]
    async fn multicast_groups_list_v14(
        rqctx: RequestContext<Self::Context>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v14::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::multicast_groups_list(rqctx, query_params).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * List all multicast groups.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_groups_list",
    }]
    async fn multicast_groups_list_v8(
        rqctx: RequestContext<Self::Context>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v8::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::multicast_groups_list_v14(rqctx, query_params).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /// List all multicast groups.
    #[endpoint {
        method = GET,
        path = "/multicast/groups",
        versions = VERSION_MCAST_SOURCE_FILTER_ANY..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_groups_list",
    }]
    async fn multicast_groups_list_v7(
        rqctx: RequestContext<Self::Context>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v7::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::multicast_groups_list_v8(rqctx, query_params).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * List all multicast groups.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/groups",
        versions = ..VERSION_MCAST_SOURCE_FILTER_ANY,
        operation_id = "multicast_groups_list",
    }]
    async fn multicast_groups_list_v1(
        rqctx: RequestContext<Self::Context>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v1::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::multicast_groups_list_v7(rqctx, query_params).await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * List all multicast groups with a given tag.
     *
     * Returns paginated multicast groups matching the specified tag. Tags are
     * assigned at group creation and are immutable. Use this endpoint to find
     * all groups associated with a specific client or component.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/tags/{tag}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_groups_list_by_tag(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastTagPath>,
        query_params: Query<
            PaginationParams<
                EmptyScanParams,
                latest::mcast::MulticastGroupIpParam,
            >,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<latest::mcast::MulticastGroupResponse>>,
        HttpError,
    >;

    /**
     * List all multicast groups with a given tag.
     *
     * Returns paginated multicast groups matching the specified tag. Tags are
     * assigned at group creation and are immutable. Use this endpoint to find
     * all groups associated with a specific client or component.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/tags/{tag}",
        versions = VERSION_OPENAPI_LINT..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_groups_list_by_tag",
    }]
    async fn multicast_groups_list_by_tag_v14(
        rqctx: RequestContext<Self::Context>,
        path: Path<v8::mcast::MulticastTagPath>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v14::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) = Self::multicast_groups_list_by_tag(
            rqctx,
            path.map(Into::into),
            query_params,
        )
        .await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * List all multicast groups with a given tag.
     *
     * Returns paginated multicast groups matching the specified tag. Tags are
     * assigned at group creation and are immutable. Use this endpoint to find
     * all groups associated with a specific client or component.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/tags/{tag}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_OPENAPI_LINT,
        operation_id = "multicast_groups_list_by_tag",
    }]
    async fn multicast_groups_list_by_tag_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v8::mcast::MulticastTagPath>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v8::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::multicast_groups_list_by_tag_v14(rqctx, path, query_params)
                .await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /// List all multicast groups with a given tag.
    #[endpoint {
        method = GET,
        path = "/multicast/tags/{tag}",
        versions = VERSION_MCAST_SOURCE_FILTER_ANY..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_groups_list_by_tag",
    }]
    async fn multicast_groups_list_by_tag_v7(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::misc::TagPath>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v7::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) = Self::multicast_groups_list_by_tag_v8(
            rqctx,
            path.map(Into::into),
            query_params,
        )
        .await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * List all multicast groups with a given tag.
     */
    #[endpoint {
        method = GET,
        path = "/multicast/tags/{tag}",
        versions = ..VERSION_MCAST_SOURCE_FILTER_ANY,
        operation_id = "multicast_groups_list_by_tag",
    }]
    async fn multicast_groups_list_by_tag_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::misc::TagPath>,
        query_params: Query<
            PaginationParams<EmptyScanParams, v1::mcast::MulticastGroupIpParam>,
        >,
    ) -> Result<
        HttpResponseOk<ResultsPage<v1::mcast::MulticastGroupResponse>>,
        HttpError,
    > {
        let HttpResponseOk(page) =
            Self::multicast_groups_list_by_tag_v7(rqctx, path, query_params)
                .await?;
        Ok(HttpResponseOk(ResultsPage {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page: page.next_page,
        }))
    }

    /**
     * Delete all multicast groups (and associated routes) with a given tag.
     *
     * Succeeds when no group has the tag.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/tags/{tag}",
        versions = VERSION_MCAST_EXTERNAL_SCOPE..,
    }]
    async fn multicast_reset_by_tag(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::mcast::MulticastTagPath>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Delete all multicast groups (and associated routes) with a given tag.
     *
     * This is idempotent: if no groups exist with the given tag, the operation
     * returns success (the desired end state of "no groups with this tag" is
     * achieved). Use this endpoint for bulk cleanup of all groups associated
     * with a specific client or component.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/tags/{tag}",
        versions = VERSION_MCAST_STRICT_UNDERLAY..VERSION_MCAST_EXTERNAL_SCOPE,
        operation_id = "multicast_reset_by_tag",
    }]
    async fn multicast_reset_by_tag_v8(
        rqctx: RequestContext<Self::Context>,
        path: Path<v8::mcast::MulticastTagPath>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::multicast_reset_by_tag(rqctx, path.map(Into::into)).await
    }

    /**
     * Delete all multicast groups (and associated routes) with a given tag.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/tags/{tag}",
        versions = ..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_reset_by_tag",
    }]
    async fn multicast_reset_by_tag_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::misc::TagPath>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Self::multicast_reset_by_tag_v8(rqctx, path.map(Into::into)).await
    }

    /**
     * Delete all multicast groups (and associated routes) without a tag.
     *
     * DEPRECATED: All groups have default tags generated at creation time.
     * This endpoint returns HTTP 410 Gone. Use `multicast_reset_by_tag`
     * with the tag returned from group creation instead.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/untagged",
        versions = VERSION_MCAST_STRICT_UNDERLAY..,
    }]
    async fn multicast_reset_untagged(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseDeleted, HttpError>;

    /**
     * Delete all multicast groups (and associated routes) without a tag.
     */
    #[endpoint {
        method = DELETE,
        path = "/multicast/untagged",
        versions = ..VERSION_MCAST_STRICT_UNDERLAY,
        operation_id = "multicast_reset_untagged",
    }]
    async fn multicast_reset_untagged_v1(
        _rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseDeleted, HttpError> {
        Ok(HttpResponseDeleted())
    }

    /**
     * Get the physical coding sublayer (PCS) counters for all links.
     */
    #[endpoint {
        method = GET,
        path = "/counters/pcs",
    }]
    async fn pcs_counters_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<latest::counters::LinkPcsCounters>>, HttpError>;

    /**
     * Get the Physical Coding Sublayer (PCS) counters for the given link.
     */
    #[endpoint {
        method = GET,
        path = "/counters/pcs/{port_id}/{link_id}",
    }]
    async fn pcs_counters_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::counters::LinkPcsCounters>, HttpError>;

    /**
     * Get the FEC RS counters for all links.
     */
    #[endpoint {
        method = GET,
        path = "/counters/fec",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn fec_rs_counters_list(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<
        HttpResponseOk<Vec<latest::counters::LinkFecRsCounters>>,
        HttpError,
    >;

    /**
     * Get the FEC RS counters for all links.
     */
    #[endpoint {
        method = GET,
        path = "/counters/fec",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "fec_rs_counters_list",
    }]
    async fn fec_rs_counters_list_v1(
        rqctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<Vec<v1::counters::LinkFecRSCounters>>, HttpError>
    {
        Self::fec_rs_counters_list(rqctx).await.map(|resp| {
            resp.map(|list| list.into_iter().map(Into::into).collect())
        })
    }

    /**
     * Get the FEC RS counters for the given link.
     */
    #[endpoint {
        method = GET,
        path = "/counters/fec/{port_id}/{link_id}",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn fec_rs_counters_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::counters::LinkFecRsCounters>, HttpError>;

    /**
     * Get the FEC RS counters for the given link.
     */
    #[endpoint {
        method = GET,
        path = "/counters/fec/{port_id}/{link_id}",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "fec_rs_counters_get",
    }]
    async fn fec_rs_counters_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::counters::LinkFecRSCounters>, HttpError>
    {
        Self::fec_rs_counters_get(rqctx, path)
            .await
            .map(|resp| resp.map(Into::into))
    }

    /**
     * Get the most relevant subset of traffic counters for the given link.
     */
    #[endpoint {
        method = GET,
        path = "/counters/rmon/{port_id}/{link_id}/subset",
    }]
    async fn rmon_counters_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::counters::LinkRMonCounters>, HttpError>;

    /**
     * Get the full set of traffic counters for the given link.
     */
    #[endpoint {
        method = GET,
        path = "/counters/rmon/{port_id}/{link_id}/all",
    }]
    async fn rmon_counters_get_all(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::counters::LinkRMonCountersAll>, HttpError>;

    /**
     * Get the logical->physical mappings for each lane in this port
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/lane-map",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn lane_map_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::serdes::LaneMap>, HttpError>;

    /**
     * Get the logical->physical mappings for each lane in this port
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/lane_map",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "lane_map_get",
    }]
    async fn lane_map_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::serdes::LaneMap>, HttpError> {
        Self::lane_map_get(rqctx, path).await.map(|resp| resp.map(Into::into))
    }

    /**
     * Get the per-lane tx eq settings for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/tx-eq",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_tx_eq_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<latest::port::TxEqSwHw>>, HttpError>;

    /**
     * Get the per-lane tx eq settings for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/tx_eq",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_tx_eq_get",
    }]
    async fn link_tx_eq_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<v1::port::TxEqSwHw>>, HttpError> {
        Self::link_tx_eq_get(rqctx, path).await
    }

    /**
     * Update the per-lane tx eq settings for all lanes on this link
     */
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/serdes/tx-eq",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_tx_eq_set(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        args: TypedBody<latest::port::TxEq>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /**
     * Update the per-lane tx eq settings for all lanes on this link
     */
    #[endpoint {
        method = PUT,
        path = "/ports/{port_id}/links/{link_id}/serdes/tx_eq",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_tx_eq_set",
    }]
    async fn link_tx_eq_set_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
        args: TypedBody<v1::port::TxEq>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::link_tx_eq_set(rqctx, path, args).await
    }

    /**
     * Get the per-lane rx signal info for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/rx-sig",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_rx_sig_info_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<latest::serdes::RxSigInfo>>, HttpError>;

    /**
     * Get the per-lane rx signal info for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/rx_sig",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_rx_sig_info_get",
    }]
    async fn link_rx_sig_info_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<v1::serdes::RxSigInfo>>, HttpError> {
        Self::link_rx_sig_info_get(rqctx, path).await
    }

    /**
     * Get the per-lane adaptation counts for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/adapt",
    }]
    async fn link_rx_adapt_count_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<
        HttpResponseOk<Vec<latest::serdes::DfeAdaptationState>>,
        HttpError,
    >;

    /**
     * Get the per-lane eye measurements for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/eye",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_eye_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<latest::serdes::SerdesEye>>, HttpError>;

    /**
     * Get the per-lane eye measurements for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/eye",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_eye_get",
    }]
    async fn link_eye_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<v1::serdes::SerdesEye>>, HttpError> {
        Self::link_eye_get(rqctx, path).await.map(|resp| {
            resp.map(|eyes| eyes.into_iter().map(Into::into).collect())
        })
    }

    /**
     * Get the per-lane speed and encoding for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/enc-speed",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_enc_speed_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<latest::serdes::EncSpeed>>, HttpError>;

    /**
     * Get the per-lane speed and encoding for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/enc_speed",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_enc_speed_get",
    }]
    async fn link_enc_speed_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<Vec<v1::serdes::EncSpeed>>, HttpError> {
        Self::link_enc_speed_get(rqctx, path).await.map(|resp| {
            resp.map(|speeds| speeds.into_iter().map(Into::into).collect())
        })
    }

    /**
     * Get the per-lane AN/LT status for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/anlt-status",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_an_lt_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::serdes::AnLtStatus>, HttpError>;

    /**
     * Get the per-lane AN/LT status for each lane on this link
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/serdes/anlt_status",
        versions = ..VERSION_OPENAPI_LINT,
        operation_id = "link_an_lt_get",
    }]
    async fn link_an_lt_get_v1(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
    ) -> Result<HttpResponseOk<v1::serdes::AnLtStatus>, HttpError> {
        Self::link_an_lt_get(rqctx, path).await
    }

    /**
     * Return the estimated bit-error rate (BER) for a link.
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/ber",
    }]
    async fn link_ber_get(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
    ) -> Result<HttpResponseOk<latest::serdes::Ber>, HttpError>;

    /**
     * Return the measured bit-error rate for a link with an active PRBS
     * connection to another switch.
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/prbs-get-err",
        versions = VERSION_OPENAPI_LINT..,
    }]
    async fn link_prbs_get_err(
        rqctx: RequestContext<Self::Context>,
        path: Path<latest::link::LinkPath>,
        body: TypedBody<latest::link::MsDuration>,
    ) -> Result<HttpResponseOk<Vec<u32>>, HttpError>;

    /**
     * Return the measured bit-error rate for a link with an active PRBS
     * connection to another switch.
     */
    #[endpoint {
        method = GET,
        path = "/ports/{port_id}/links/{link_id}/prbs_get_err",
        versions = VERSION_PRBS_ERROR_TRACKING..VERSION_OPENAPI_LINT,
        operation_id = "link_prbs_get_err",
    }]
    async fn link_prbs_get_err_v12(
        rqctx: RequestContext<Self::Context>,
        path: Path<v1::link::LinkPath>,
        body: TypedBody<v12::link::MsDuration>,
    ) -> Result<HttpResponseOk<Vec<u32>>, HttpError> {
        Self::link_prbs_get_err(rqctx, path, body).await
    }

    /// Capture a PHV snapshot: create snapshot, set triggers, arm, wait
    /// for trigger, read capture, decode fields, and clean up.
    #[endpoint {
        method = POST,
        path = "/snapshot/capture",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn snapshot_capture(
        rqctx: RequestContext<Self::Context>,
        body: TypedBody<latest::snapshot::SnapshotCreate>,
    ) -> Result<HttpResponseOk<latest::snapshot::SnapshotResult>, HttpError>;

    /// Capture a PHV snapshot: create snapshot, set triggers, arm, wait
    /// for trigger, read capture, decode fields, and clean up.
    #[endpoint {
        method = POST,
        path = "/snapshot/capture",
        versions = VERSION_SNAPSHOT..VERSION_OPENAPI_LINT,
        operation_id = "snapshot_capture",
    }]
    async fn snapshot_capture_v9(
        rqctx: RequestContext<Self::Context>,
        body: TypedBody<v9::snapshot::SnapshotCreate>,
    ) -> Result<HttpResponseOk<v9::snapshot::SnapshotResult>, HttpError> {
        Self::snapshot_capture(rqctx, body.map(Into::into)).await
    }

    /// Check which fields are in scope at a given stage.
    #[endpoint {
        method = POST,
        path = "/snapshot/scope",
        versions = VERSION_OPENAPI_LINT..
    }]
    async fn snapshot_scope(
        rqctx: RequestContext<Self::Context>,
        body: TypedBody<latest::snapshot::SnapshotScopeRequest>,
    ) -> Result<
        HttpResponseOk<Vec<latest::snapshot::SnapshotFieldScope>>,
        HttpError,
    >;

    /// Check which fields are in scope at a given stage.
    #[endpoint {
        method = POST,
        path = "/snapshot/scope",
        versions = VERSION_SNAPSHOT..VERSION_OPENAPI_LINT,
        operation_id = "snapshot_scope",
    }]
    async fn snapshot_scope_v9(
        rqctx: RequestContext<Self::Context>,
        body: TypedBody<v9::snapshot::SnapshotScopeRequest>,
    ) -> Result<HttpResponseOk<Vec<v9::snapshot::SnapshotFieldScope>>, HttpError>
    {
        Self::snapshot_scope(rqctx, body.map(Into::into)).await
    }
}

const ADDR_RESET_EMSG: &str = "This endpoint was deprecated because it provides redundant functionality and interacts poorly with ownership tags. The following endpoints may also be used to delete addresses:

- link_ipv*_list followed by link_ipv*_delete
- port_settings_apply
- port_settings_clear
";
