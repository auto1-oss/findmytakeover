# ABOUTME: Tests how NS delegations in Route 53 zones and the name servers of hosted zones become comparable values.
# ABOUTME: A delegation is only covered when a hosted zone with the delegated name is served by the same name servers.
from findmytakeover.collector.aws import delegation_records, zone_name_server_values

ROUTE53_NS = [
    {"Value": "ns-1.awsdns-01.com."},
    {"Value": "ns-512.awsdns-00.net."},
]


def ns_record(name, values):
    return {"Name": name, "Type": "NS", "TTL": 172800, "ResourceRecords": values}


def test_delegation_below_the_apex_gives_one_value_per_route53_name_server():
    record = ns_record("sub.example.com.", ROUTE53_NS)

    assert delegation_records("example.com.", record) == [
        ["sub.example.com", "sub.example.com NS ns-1.awsdns-01.com"],
        ["sub.example.com", "sub.example.com NS ns-512.awsdns-00.net"],
    ]


def test_the_zone_apex_ns_record_is_no_delegation():
    record = ns_record("example.com.", ROUTE53_NS)

    assert delegation_records("example.com.", record) == []


def test_delegation_to_name_servers_outside_route53_is_not_checked():
    record = ns_record("sub.example.com.", [{"Value": "ns1.example-dns.net."}])

    assert delegation_records("example.com.", record) == []


def test_names_are_compared_in_lower_case():
    record = ns_record("Sub.Example.com.", [{"Value": "NS-1.AWSDNS-01.COM."}])

    assert delegation_records("Example.com.", record) == [
        ["sub.example.com", "sub.example.com NS ns-1.awsdns-01.com"],
    ]


def test_hosted_zone_name_servers_match_the_delegation_values():
    record = ns_record("sub.example.com.", ROUTE53_NS)
    zone_values = zone_name_server_values("sub.example.com.", ["ns-1.awsdns-01.com", "ns-512.awsdns-00.net"])

    assert [value for _, value in delegation_records("example.com.", record)] == zone_values


def test_a_zone_with_the_same_name_servers_but_another_name_does_not_cover_the_delegation():
    record = ns_record("sub.example.com.", ROUTE53_NS)
    other_zone = zone_name_server_values("other.example.com.", ["ns-1.awsdns-01.com", "ns-512.awsdns-00.net"])

    assert not set(value for _, value in delegation_records("example.com.", record)) & set(other_zone)


def test_delegation_value_does_not_end_with_the_delegated_name():
    # A wildcard record of the parent zone (*.example.com) must not hide the delegation as an internal forward.
    [[_, value]] = delegation_records("example.com.", ns_record("sub.example.com.", ROUTE53_NS[:1]))

    assert not value.endswith(".example.com")
