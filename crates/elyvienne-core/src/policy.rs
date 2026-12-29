use elyvienne_common::api::ClientPolicyDto;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn validate_cidr(cidr: &str) -> bool {
    parse_cidr(cidr).is_some()
}

pub fn cidr_matches(ip: IpAddr, cidr: &str) -> bool {
    match (ip, parse_cidr(cidr)) {
        (IpAddr::V4(v4), Some((IpAddr::V4(net), prefix))) => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(v4) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(v6), Some((IpAddr::V6(net), prefix))) => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(v6) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn parse_cidr(raw: &str) -> Option<(IpAddr, u32)> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part.parse().ok()?;
        let prefix: u32 = prefix_part.parse().ok()?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix <= max_prefix {
            Some((ip, prefix))
        } else {
            None
        }
    } else if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        Some((IpAddr::V4(v4), 32))
    } else if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        Some((IpAddr::V6(v6), 128))
    } else {
        None
    }
}

pub fn evaluate_policy(
    policy: &ClientPolicyDto,
    peer_ip: Option<IpAddr>,
    resource_id: &str,
    utc_hour: u8,
) -> Result<(), (&'static str, String)> {
    if !policy.allowed_cidrs.is_empty() {
        let Some(ip) = peer_ip else {
            return Err((
                "POLICY_IP_DENIED",
                "client IP address unavailable for CIDR policy check".to_string(),
            ));
        };
        if !policy.allowed_cidrs.iter().any(|c| cidr_matches(ip, c)) {
            return Err((
                "POLICY_IP_DENIED",
                format!("source IP {ip} is not in client allowed_cidrs"),
            ));
        }
    }

    if !policy.allowed_resource_prefixes.is_empty()
        && !policy
            .allowed_resource_prefixes
            .iter()
            .any(|p| resource_id.starts_with(p))
    {
        return Err((
            "POLICY_RESOURCE_DENIED",
            format!("resource '{resource_id}' is outside allowed_resource_prefixes"),
        ));
    }

    if let (Some(start), Some(end)) = (policy.allowed_utc_start_hour, policy.allowed_utc_end_hour) {
        let allowed = if start <= end {
            utc_hour >= start && utc_hour <= end
        } else {
            utc_hour >= start || utc_hour <= end
        };
        if !allowed {
            return Err((
                "POLICY_TIME_WINDOW_DENIED",
                format!("UTC hour {utc_hour} is outside allowed window {start}..={end}"),
            ));
        }
    }

    Ok(())
}
