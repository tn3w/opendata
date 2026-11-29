import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from ipaddress import ip_network

abuse_path, reader, database, output = sys.argv[1:]

threats = {"bruteforce": "bruteforce", "portscan": "scanner", "scanner": "scanner"}
strength = ["bruteforce", "web_attack", "scanner"]
shared_services = {"private_relay", "anonymous_vpn", "tor_exit_node"}
innocent_users = {"search_engine_spider", "content", "cdn", "cellular"}
columns = ["network", "threat", "categories", "first_seen", "last_seen", "requests",
           "country", "asn", "operator", "provider", "user_type", "known"]


def day(seconds):
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%d")


def lookup(network):
    address = network.split("/")[0]
    result = subprocess.run([reader, database, address], capture_output=True, text=True)
    return json.loads(result.stdout or "{}")


def odd(found):
    abuse = found.get("abuse") or {}
    return abuse.get("service") in shared_services or abuse.get("user_type") in innocent_users


def row(network, entry, found):
    country = (found.get("place") or {}).get("country") or {}
    net = found.get("network") or {}
    operator = net.get("operator") or {}
    abuse = found.get("abuse") or {}
    kinds = {threats.get(category, "web_attack") for category in entry["categories"]}
    return [network, min(kinds, key=strength.index), ",".join(sorted(entry["categories"])),
            day(entry["first_seen"]), day(entry["last_seen"]), entry["requests"],
            country.get("code"), net.get("asn"), operator.get("company"),
            abuse.get("provider"), abuse.get("user_type"),
            "yes" if abuse.get("threat") else "no"]


def cell(value):
    text = "" if value is None else str(value)
    return text.replace("\t", " ").replace('"', "'")


def address_order(network):
    return ip_network(network, strict=False).network_address.packed.rjust(16)


entries = json.load(open(abuse_path))
networks = sorted(entries, key=address_order)
with ThreadPoolExecutor(16) as pool:
    found = dict(zip(networks, pool.map(lookup, networks)))

kept = [network for network in networks if not odd(found[network])]
lines = ["\t".join(columns)]
lines += ["\t".join(map(cell, row(network, entries[network], found[network])))
          for network in kept]
open(output, "w").write("\n".join(lines) + "\n")
print(f"kept {len(kept)} of {len(networks)}")
