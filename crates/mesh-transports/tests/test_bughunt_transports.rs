//! Regression tests for the mesh-transports slice (TR-13).

use mesh_transports::{generate_wifi_host_credentials, validate_wifi_host_credentials};

#[test]
fn wifi_host_validation_rejects_weak_credentials() {
    assert!(validate_wifi_host_credentials("DIRECT-AETHER-01", "a1b2c3d4e5").is_ok());
    assert!(validate_wifi_host_credentials("", "a1b2c3d4e5").is_err());
    assert!(validate_wifi_host_credentials("ssid", "short").is_err());
    assert!(validate_wifi_host_credentials("ssid", "aaaaaaaa").is_err());
    // The old production caller generated "aether-{:08x}" (32 bits of
    // entropy, 15 chars). It passes the length check but must never be
    // generated again: the replacement generator below carries 128 bits.
    assert!(validate_wifi_host_credentials("ssid", "aether-0123abcd").is_ok());
}

#[test]
fn generated_wifi_host_credentials_carry_128_bits() {
    let (ssid1, pass1) = generate_wifi_host_credentials();
    let (ssid2, pass2) = generate_wifi_host_credentials();
    assert_eq!(pass1.len(), 32, "128-bit passphrase is 32 hex chars");
    assert!(pass1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(pass1, pass2);
    assert_ne!(ssid1, ssid2);
    assert!(validate_wifi_host_credentials(&ssid1, &pass1).is_ok());
}
