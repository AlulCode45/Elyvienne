pub fn canonical_authenticate_payload(
    client_id: &str,
    request_id: &str,
    timestamp: i64,
) -> Vec<u8> {
    format!("POST|/api/v1/agent/authenticate|{client_id}|{request_id}|{timestamp}").into_bytes()
}

pub fn canonical_events_payload(client_id: &str, request_id: &str, timestamp: i64) -> Vec<u8> {
    format!("GET|/api/v1/agent/events|{client_id}|{request_id}|{timestamp}").into_bytes()
}

pub fn canonical_authorize_request_payload(
    client_id: &str,
    resource_id: &str,
    key_version: u32,
    wrapped_dek_b64: &str,
    agent_eph_pubkey_b64: &str,
    request_id: &str,
    timestamp: i64,
) -> Vec<u8> {
    format!(
        "POST|/api/v1/decrypt/authorize|{client_id}|{resource_id}|{key_version}|{wrapped_dek_b64}|{agent_eph_pubkey_b64}|{request_id}|{timestamp}"
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_authorize_response_payload(
    authorization_id: &str,
    client_id: &str,
    resource_id: &str,
    key_version: u32,
    request_id: &str,
    expires_at: &str,
    core_eph_pubkey_b64: &str,
    transport_wrapped_dek_b64: &str,
) -> Vec<u8> {
    format!(
        "ELVN_AUTH_RESP_V1|{authorization_id}|{client_id}|{resource_id}|{key_version}|{request_id}|{expires_at}|{core_eph_pubkey_b64}|{transport_wrapped_dek_b64}"
    )
    .into_bytes()
}
