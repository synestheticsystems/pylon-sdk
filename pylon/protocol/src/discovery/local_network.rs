/// The service under which a station advertises its iroh endpoint on its local network with
/// multicast DNS, so that a party there finds the station by its key alone, with no relay,
/// registry or internet: `koinon-pylon`.
///
/// A station's advertisement is the instance `<name>._koinon-pylon._udp.local`, where `<name>` is
/// the station's key, its 32 bytes in RFC 4648 base32 in lower case without padding, 52
/// characters. It carries the TXT attribute `relay`, the URL of the relay the station is homed on
/// when it has one and the URL is at most 249 bytes, and the attribute `user-data`, which Pylon
/// leaves empty. A party looks the station's key up under the same service. The station's
/// addresses travel as swarm-discovery 0.6 writes them, the crate beneath iroh's mDNS address
/// lookup, `iroh-mdns-address-lookup` 0.6.1, which is this contract's reference implementation
/// when given this as its service name: until the contract writes out how the addresses travel, a
/// party finds a station with that crate, or with one that reads the same records.
///
/// The test that the path needs nothing else: a party bound with no relay (`RelayMode::Disabled`)
/// and this lookup alone finds a station's advertisement under this service and reaches it. A
/// party on another network reaches the station through its relays instead
/// ([`super::KOINON_RELAYS`]).
pub const LOCAL_NETWORK_SERVICE: &str = "koinon-pylon";
