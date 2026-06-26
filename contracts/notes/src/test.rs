#![cfg(test)]

use super::*;
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env};

/// Helper to create a mock content hash
fn mock_hash(env: &Env, seed: u8) -> BytesN<32> {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[31] = seed;
    BytesN::from_array(env, &bytes)
}

/// Test 1 (Happy Path): Complete MVP transaction flow
/// Reporter submits incident, it gets recorded, and can be verified
#[test]
fn test_happy_path_report_and_verify() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, SecureChainReporter);
    let client = SecureChainReporterClient::new(&env, &contract_id);

    // Setup: Initialize contract and authorize a reporter
    let admin = Address::generate(&env);
    let reporter = Address::generate(&env);

    client.initialize(&admin);
    client.add_authorized_reporter(&reporter);

    // MVP Action: Reporter submits a phishing incident
    let content_hash = mock_hash(&env, 42);
    let incident_id = client.report_incident(
        &reporter,
        &content_hash,
        &IncidentType::Phishing,
        &Severity::High,
    );

    // Verify: Incident was recorded correctly
    assert_eq!(incident_id, 0);

    let record = client.get_incident(&incident_id);
    assert_eq!(record.content_hash, content_hash);
    assert_eq!(record.reporter, reporter);
    assert_eq!(record.incident_type, IncidentType::Phishing);
    assert_eq!(record.severity, Severity::High);
    assert!(!record.verified);

    // Verify: Content hash verification works
    assert!(client.verify_incident(&incident_id, &content_hash));

    // Verify: Wrong hash returns false
    let wrong_hash = mock_hash(&env, 99);
    assert!(!client.verify_incident(&incident_id, &wrong_hash));
}

/// Test 2 (Edge Case): Unauthorized reporter cannot submit incidents
#[test]
#[should_panic(expected = "Reporter not authorized")]
fn test_unauthorized_reporter_fails() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, SecureChainReporter);
    let client = SecureChainReporterClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let unauthorized_reporter = Address::generate(&env);

    client.initialize(&admin);
    // Note: We do NOT authorize the reporter

    let content_hash = mock_hash(&env, 1);

    // This should panic because the reporter is not authorized
    client.report_incident(
        &unauthorized_reporter,
        &content_hash,
        &IncidentType::Malware,
        &Severity::Critical,
    );
}

/// Test 3 (State Verification): Contract storage reflects correct state after multiple incidents
#[test]
fn test_state_after_multiple_incidents() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, SecureChainReporter);
    let client = SecureChainReporterClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let reporter1 = Address::generate(&env);
    let reporter2 = Address::generate(&env);

    client.initialize(&admin);
    client.add_authorized_reporter(&reporter1);
    client.add_authorized_reporter(&reporter2);

    // Reporter 1 submits 2 incidents
    let hash1 = mock_hash(&env, 1);
    let hash2 = mock_hash(&env, 2);
    let id1 = client.report_incident(&reporter1, &hash1, &IncidentType::DDoS, &Severity::Medium);
    let id2 = client.report_incident(
        &reporter1,
        &hash2,
        &IncidentType::DataBreach,
        &Severity::Critical,
    );

    // Reporter 2 submits 1 incident
    let hash3 = mock_hash(&env, 3);
    let id3 = client.report_incident(
        &reporter2,
        &hash3,
        &IncidentType::Ransomware,
        &Severity::Critical,
    );

    // Verify total count
    assert_eq!(client.get_incident_count(), 3);

    // Verify reporter1's incidents
    let reporter1_incidents = client.get_reporter_incidents(&reporter1);
    assert_eq!(reporter1_incidents.len(), 2);
    assert_eq!(reporter1_incidents.get(0).unwrap(), id1);
    assert_eq!(reporter1_incidents.get(1).unwrap(), id2);

    // Verify reporter2's incidents
    let reporter2_incidents = client.get_reporter_incidents(&reporter2);
    assert_eq!(reporter2_incidents.len(), 1);
    assert_eq!(reporter2_incidents.get(0).unwrap(), id3);

    // Verify each incident stored correctly
    let record1 = client.get_incident(&id1);
    assert_eq!(record1.incident_type, IncidentType::DDoS);

    let record3 = client.get_incident(&id3);
    assert_eq!(record3.reporter, reporter2);
}

/// Test 4: Admin can mark incidents as verified
#[test]
fn test_admin_verify_incident() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, SecureChainReporter);
    let client = SecureChainReporterClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let reporter = Address::generate(&env);

    client.initialize(&admin);
    client.add_authorized_reporter(&reporter);

    let content_hash = mock_hash(&env, 10);
    let incident_id = client.report_incident(
        &reporter,
        &content_hash,
        &IncidentType::InsiderThreat,
        &Severity::High,
    );

    // Initially not verified
    let record_before = client.get_incident(&incident_id);
    assert!(!record_before.verified);

    // Admin marks as verified
    client.mark_verified(&incident_id);

    // Now verified
    let record_after = client.get_incident(&incident_id);
    assert!(record_after.verified);
}

/// Test 5: Authorization management works correctly
#[test]
fn test_authorization_management() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, SecureChainReporter);
    let client = SecureChainReporterClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let reporter = Address::generate(&env);

    client.initialize(&admin);

    // Initially not authorized
    assert!(!client.is_authorized_reporter(&reporter));

    // Admin is always authorized
    assert!(client.is_authorized_reporter(&admin));

    // Add reporter
    client.add_authorized_reporter(&reporter);
    assert!(client.is_authorized_reporter(&reporter));

    // Reporter can now submit
    let content_hash = mock_hash(&env, 50);
    let incident_id = client.report_incident(
        &reporter,
        &content_hash,
        &IncidentType::Phishing,
        &Severity::Low,
    );
    assert_eq!(incident_id, 0);

    // Remove reporter
    client.remove_authorized_reporter(&reporter);
    assert!(!client.is_authorized_reporter(&reporter));
}
