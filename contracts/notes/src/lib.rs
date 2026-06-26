#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, Address, BytesN, Env, Map, String, Symbol,
    Vec,
};

/// Incident severity levels
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Incident type classification
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IncidentType {
    Malware,
    Phishing,
    DDoS,
    DataBreach,
    Ransomware,
    InsiderThreat,
    Other,
}

/// Stored incident record
#[contracttype]
#[derive(Clone, Debug)]
pub struct IncidentRecord {
    pub id: u64,
    pub content_hash: BytesN<32>,    // SHA-256 hash of full report content
    pub reporter: Address,            // Freighter wallet address of submitter
    pub incident_type: IncidentType,
    pub severity: Severity,
    pub timestamp: u64,               // Ledger timestamp when recorded
    pub verified: bool,               // Whether incident has been verified by admin
}

/// Storage keys for the contract
#[contracttype]
pub enum DataKey {
    Admin,
    IncidentCount,
    Incident(u64),
    ReporterIncidents(Address),
    AuthorizedReporters,
}

#[contract]
pub struct SecureChainReporter;

#[contractimpl]
impl SecureChainReporter {
    /// Initialize the contract with an admin address
    /// Admin can verify incidents and manage authorized reporters
    pub fn initialize(env: Env, admin: Address) {
        // Ensure contract hasn't been initialized already
        if env.storage().instance().has(&DataKey::Admin) {
            panic!("Contract already initialized");
        }

        admin.require_auth();

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::IncidentCount, &0u64);

        // Initialize empty authorized reporters list
        let empty_reporters: Vec<Address> = Vec::new(&env);
        env.storage()
            .instance()
            .set(&DataKey::AuthorizedReporters, &empty_reporters);
    }

    /// Add an authorized reporter (admin only)
    /// Authorized reporters can submit incidents without additional approval
    pub fn add_authorized_reporter(env: Env, reporter: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();

        let mut reporters: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::AuthorizedReporters)
            .unwrap_or(Vec::new(&env));

        // Check if reporter already exists
        for i in 0..reporters.len() {
            if reporters.get(i).unwrap() == reporter {
                panic!("Reporter already authorized");
            }
        }

        reporters.push_back(reporter);
        env.storage()
            .instance()
            .set(&DataKey::AuthorizedReporters, &reporters);
    }

    /// Remove an authorized reporter (admin only)
    pub fn remove_authorized_reporter(env: Env, reporter: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();

        let reporters: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::AuthorizedReporters)
            .unwrap_or(Vec::new(&env));

        let mut new_reporters: Vec<Address> = Vec::new(&env);
        let mut found = false;

        for i in 0..reporters.len() {
            let r = reporters.get(i).unwrap();
            if r != reporter {
                new_reporters.push_back(r);
            } else {
                found = true;
            }
        }

        if !found {
            panic!("Reporter not found");
        }

        env.storage()
            .instance()
            .set(&DataKey::AuthorizedReporters, &new_reporters);
    }

    /// Report a new security incident
    /// Returns the incident ID for future reference
    pub fn report_incident(
        env: Env,
        reporter: Address,
        content_hash: BytesN<32>,
        incident_type: IncidentType,
        severity: Severity,
    ) -> u64 {
        // Reporter must sign the transaction (Freighter wallet authentication)
        reporter.require_auth();

        // Check if reporter is authorized
        let reporters: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::AuthorizedReporters)
            .unwrap_or(Vec::new(&env));

        let mut is_authorized = false;
        for i in 0..reporters.len() {
            if reporters.get(i).unwrap() == reporter {
                is_authorized = true;
                break;
            }
        }

        // Also allow admin to report
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if reporter == admin {
            is_authorized = true;
        }

        if !is_authorized {
            panic!("Reporter not authorized");
        }

        // Get and increment incident counter
        let incident_id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::IncidentCount)
            .unwrap_or(0);
        let new_count = incident_id + 1;
        env.storage()
            .instance()
            .set(&DataKey::IncidentCount, &new_count);

        // Create the incident record with ledger timestamp
        let record = IncidentRecord {
            id: incident_id,
            content_hash,
            reporter: reporter.clone(),
            incident_type,
            severity,
            timestamp: env.ledger().timestamp(),
            verified: false,
        };

        // Store the incident
        env.storage()
            .persistent()
            .set(&DataKey::Incident(incident_id), &record);

        // Track incidents by reporter for easy lookup
        let mut reporter_incidents: Vec<u64> = env
            .storage()
            .persistent()
            .get(&DataKey::ReporterIncidents(reporter.clone()))
            .unwrap_or(Vec::new(&env));
        reporter_incidents.push_back(incident_id);
        env.storage()
            .persistent()
            .set(&DataKey::ReporterIncidents(reporter), &reporter_incidents);

        // Emit event for off-chain indexing
        env.events().publish(
            (symbol_short!("incident"), symbol_short!("reported")),
            incident_id,
        );

        incident_id
    }

    /// Verify an incident report matches the stored hash
    /// Returns true if the provided content hashes to the stored value
    pub fn verify_incident(env: Env, incident_id: u64, content_hash: BytesN<32>) -> bool {
        let record: IncidentRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Incident(incident_id))
            .expect("Incident not found");

        record.content_hash == content_hash
    }

    /// Mark an incident as verified by admin after investigation
    pub fn mark_verified(env: Env, incident_id: u64) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();

        let mut record: IncidentRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Incident(incident_id))
            .expect("Incident not found");

        record.verified = true;

        env.storage()
            .persistent()
            .set(&DataKey::Incident(incident_id), &record);

        env.events().publish(
            (symbol_short!("incident"), symbol_short!("verified")),
            incident_id,
        );
    }

    /// Get incident details by ID
    pub fn get_incident(env: Env, incident_id: u64) -> IncidentRecord {
        env.storage()
            .persistent()
            .get(&DataKey::Incident(incident_id))
            .expect("Incident not found")
    }

    /// Get all incident IDs reported by a specific address
    pub fn get_reporter_incidents(env: Env, reporter: Address) -> Vec<u64> {
        env.storage()
            .persistent()
            .get(&DataKey::ReporterIncidents(reporter))
            .unwrap_or(Vec::new(&env))
    }

    /// Get total number of incidents reported
    pub fn get_incident_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::IncidentCount)
            .unwrap_or(0)
    }

    /// Get the admin address
    pub fn get_admin(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("Contract not initialized")
    }

    /// Check if an address is an authorized reporter
    pub fn is_authorized_reporter(env: Env, reporter: Address) -> bool {
        let reporters: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::AuthorizedReporters)
            .unwrap_or(Vec::new(&env));

        for i in 0..reporters.len() {
            if reporters.get(i).unwrap() == reporter {
                return true;
            }
        }

        // Admin is always authorized
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        reporter == admin
    }
}
