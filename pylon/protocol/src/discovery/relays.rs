/// Koinon's own relays, by URL: one of the two sets of iroh relays every Pylon app is built with,
/// the other being the public relays iroh's makers run, as iroh's `defaults::prod` names them. With
/// both, either set can be down while two apps stay connected and make new connections.
///
/// A station homes on one relay of the two sets, whichever iroh finds best among those it can
/// reach, and moves to another once that one stops answering. A party that knows a station by its
/// key alone addresses it at every relay of both sets at once: iroh sends a connection's first
/// packets through each relay an address names, and the station's home relay passes them on. So
/// no registry, lookup service or invitation says where a station is homed, and finding one needs
/// no Koinon service while iroh's makers' relays run, nor theirs while Koinon's run. A party on the
/// station's own network needs no relay at all ([`super::LOCAL_NETWORK_SERVICE`]).
///
/// Koinon's relays carry relayed traffic over HTTPS alone, behind a load balancer that passes no
/// QUIC, so an endpoint asks them for no QUIC address discovery.
///
/// The sets change only with care, since a party reaches a station only at a relay it was built
/// with: a relay joins those the apps dial through a release before stations may home on it, and
/// stops being one stations home on a release before the apps stop dialing through it.
///
/// The test that a new connection needs either set alone: on one computer, with a relay standing
/// for each set, a party that addresses a station at both reaches it homed on either, with the
/// other relay stopped. The test that a new pairing needs neither: on a network with no internet, a
/// new station is paired with and printed to by `pylon-party`, which binds with no relay at all.
pub const KOINON_RELAYS: &[&str] = &["https://relay.koinon.cloud"];
