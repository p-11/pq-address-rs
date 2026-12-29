use pq_address::{AddressParams, Network, PubKeyType, Version, decode_address, encode_address};

fn synthetic_address(network: Network) -> String {
    encode_address(&AddressParams {
        network,
        version: Version::V1,
        pubkey_type: PubKeyType::MlDsa44,
        pubkey_bytes: &[0x17; 1312],
    })
    .expect("synthetic address should encode")
}

#[test]
fn both_networks_accept_all_uppercase_and_reencode_lowercase() {
    for network in [Network::Mainnet, Network::Testnet] {
        let address = synthetic_address(network);
        assert_eq!(address, address.to_ascii_lowercase());
        let lowercase = decode_address(&address).expect("lowercase must decode");
        let uppercase = decode_address(&address.to_ascii_uppercase())
            .expect("all-uppercase address must decode");
        assert_eq!(lowercase.network, network);
        assert_eq!(uppercase.network, network);
        assert_eq!(uppercase.version, lowercase.version);
        assert_eq!(uppercase.pubkey_type, lowercase.pubkey_type);
        assert_eq!(uppercase.pubkey_hash_hex(), lowercase.pubkey_hash_hex());
        assert_eq!(uppercase.to_string(), address);
    }
}

#[test]
fn both_networks_still_reject_mixed_case() {
    for network in [Network::Mainnet, Network::Testnet] {
        let mut address = synthetic_address(network);
        address[..1].make_ascii_uppercase();
        assert!(decode_address(&address).is_err());
    }
}
