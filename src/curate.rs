use std::{collections::BTreeMap, fs, net::IpAddr};

use reader::{Answer, Reader};
use serde::Deserialize;

const SHARED_SERVICES: [&str; 3] = ["private_relay", "anonymous_vpn", "tor_exit_node"];
const INNOCENT_USERS: [&str; 4] = ["search_engine_spider", "content", "cdn", "cellular"];
const THREAT_ORDER: [&str; 3] = ["bruteforce", "web_attack", "scanner"];
const HEADER: &str = "network\tthreat\tcategories\tfirst_seen\tlast_seen\trequests\t\
    country\tregion\tcity\tasn\tas_handle\toperator\toperator_type\t\
    website\tabuse_email\tprovider\tuser_type\tresearch_scanner\trisk\treports";
const RESEARCH_SCANNERS: [&str; 24] = [
    "BinaryEdge",
    "BitSight",
    "Censys",
    "Criminal IP",
    "CybCube",
    "Driftnet",
    "FOFA",
    "Hunter",
    "InfraWatch",
    "Internet Census",
    "LeakIX",
    "Modat",
    "Netlas",
    "ONYPHE",
    "Palo Alto Networks",
    "Quake",
    "Rapid7",
    "Shadowserver",
    "Shodan",
    "Stretchoid",
    "Tenable",
    "University of Michigan",
    "VisionHeight",
    "ZoomEye",
];

#[derive(Deserialize)]
struct Entry {
    first_seen: i64,
    last_seen: i64,
    requests: u64,
    categories: Vec<String>,
}

pub fn run(abuse_path: &str, database_path: &str, output_path: &str) {
    let entries: BTreeMap<String, Entry> =
        serde_json::from_slice(&fs::read(abuse_path).expect("abuse list"))
            .expect("abuse list JSON");
    let reader = Reader::open(database_path).expect("iplore database");

    let mut networks: Vec<(IpAddr, &String, &Entry)> = entries
        .iter()
        .filter_map(|(network, entry)| Some((address(network)?, network, entry)))
        .collect();
    networks.sort_by_key(|(address, ..)| sort_key(*address));

    let mut lines = vec![HEADER.to_string()];
    for (address, network, entry) in &networks {
        let found = reader.lookup(&address.to_string()).unwrap_or_default();
        if !is_shared_or_innocent(&found) && !is_weak(entry, &found) {
            lines.push(row(network, entry, &found).join("\t"));
        }
    }

    let kept = lines.len() - 1;
    fs::write(output_path, lines.join("\n") + "\n").expect("write curated list");
    println!("kept {kept} of {}", networks.len());
}

fn address(network: &str) -> Option<IpAddr> {
    network.split('/').next()?.parse().ok()
}

fn sort_key(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u32::from(address).into(),
        IpAddr::V6(address) => address.into(),
    }
}

fn is_shared_or_innocent(found: &Answer) -> bool {
    let Some(abuse) = &found.abuse else {
        return false;
    };
    let service = abuse.service.as_deref().unwrap_or_default();
    let user_type = abuse.user_type.as_deref().unwrap_or_default();
    SHARED_SERVICES.contains(&service) || INNOCENT_USERS.contains(&user_type)
}

fn is_weak(entry: &Entry, found: &Answer) -> bool {
    let operator_type = found
        .network
        .as_ref()
        .and_then(|network| network.operator.as_ref())
        .and_then(|operator| operator.category.as_deref());
    let user_type = found
        .abuse
        .as_ref()
        .and_then(|abuse| abuse.user_type.as_deref());
    let mobile_carrier =
        operator_type == Some("cellular") && user_type != Some("hosting");
    let odd_method_once = entry.requests == 1 && entry.categories == ["method"];
    mobile_carrier || odd_method_once
}

fn is_research_scanner(found: &Answer) -> bool {
    let provider = found
        .abuse
        .as_ref()
        .and_then(|abuse| abuse.provider.as_deref());
    provider.is_some_and(|provider| RESEARCH_SCANNERS.contains(&provider))
}

fn threat(categories: &[String]) -> &'static str {
    let kind = |category: &String| match category.as_str() {
        "bruteforce" => 0,
        "portscan" | "scanner" => 2,
        _ => 1,
    };
    THREAT_ORDER[categories.iter().map(kind).min().unwrap_or(1)]
}

fn day(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524
        - day_of_era / 146_096)
        / 365;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn cell(value: Option<impl ToString>) -> String {
    let text = value.map(|value| value.to_string()).unwrap_or_default();
    text.replace(['\t', '\n', '\r'], " ").replace('"', "'")
}

fn row(network: &str, entry: &Entry, found: &Answer) -> Vec<String> {
    let place = found.place.clone().unwrap_or_default();
    let net = found.network.clone().unwrap_or_default();
    let operator = net.operator.clone().unwrap_or_default();
    let abuse = found.abuse.clone().unwrap_or_default();
    let research = is_research_scanner(found);
    let threat = if research {
        "scanner"
    } else {
        threat(&entry.categories)
    };
    let mut categories = entry.categories.clone();
    categories.sort();

    vec![
        network.to_string(),
        threat.to_string(),
        categories.join(","),
        day(entry.first_seen),
        day(entry.last_seen),
        entry.requests.to_string(),
        cell(place.country.and_then(|country| country.code)),
        cell(place.region.and_then(|region| region.iso)),
        cell(place.city.and_then(|city| city.name)),
        cell(net.asn),
        cell(net.handle),
        cell(operator.company),
        cell(operator.category),
        cell(operator.website),
        cell(operator.abuse_email),
        cell(abuse.provider),
        cell(abuse.user_type),
        if research { "yes" } else { "" }.to_string(),
        cell(abuse.risk),
        cell(abuse.reports),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_utc_dates() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(1_795_824_000), "2026-11-28");
        assert_eq!(day(951_782_400), "2000-02-29");
    }

    #[test]
    fn strongest_threat_wins() {
        let categories =
            |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        let list: Vec<String> = categories(&["portscan", "php"]);
        assert_eq!(threat(&list), "web_attack");
        let list: Vec<String> = categories(&["scanner", "bruteforce"]);
        assert_eq!(threat(&list), "bruteforce");
        let list: Vec<String> = categories(&["portscan"]);
        assert_eq!(threat(&list), "scanner");
    }
}
