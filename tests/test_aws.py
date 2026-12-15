# ABOUTME: Tests how the AWS collector reports an AWS error that ends the collection in a region.
# ABOUTME: The error messages follow the text AWS returns; account, organization and policy ids are placeholders.
import botocore.exceptions

from findmytakeover.collector.aws import region_error_messages

SCP_DENY = (
    "You are not authorized to perform this operation. User: arn:aws:sts::123456789012:assumed-role/"
    "scanner/findmytakeover is not authorized to perform: ec2:DescribeInstances with an explicit deny "
    "in a service control policy: arn:aws:organizations::210987654321:policy/o-example/"
    "service_control_policy/p-example. Go to https://eu-central-1.console.aws.amazon.com/iam/home"
    "?region=eu-central-1#/authorization-details/example for complete details, or call the "
    "GetRequestAuthorizationDetails API with the following authorization id: example"
)
IAM_DENY = (
    "User: arn:aws:sts::123456789012:assumed-role/scanner/findmytakeover is not authorized to perform: "
    "elasticache:DescribeCacheClusters on resource: arn:aws:elasticache:eu-west-1:123456789012:cluster:* "
    "because no identity-based policy allows the elasticache:DescribeCacheClusters action"
)


def client_error(code, message, operation):
    return botocore.exceptions.ClientError({"Error": {"Code": code, "Message": message}}, operation)


def test_region_denied_by_service_control_policy_is_skipped_not_an_error():
    error = client_error("UnauthorizedOperation", SCP_DENY, "DescribeInstances")

    postfix, line = region_error_messages("123456789012", "eu-central-1", error)

    assert "❌" not in postfix and "❌" not in line
    assert postfix == "⏭️ Skipped eu-central-1: denied by a service control policy"
    assert line.startswith("⏭️  Skipped region eu-central-1 in account 123456789012")
    assert line.endswith(str(error))


def test_other_region_error_keeps_the_progress_bar_text_and_prints_the_full_error():
    error = client_error("AccessDenied", IAM_DENY, "DescribeCacheClusters")

    postfix, line = region_error_messages("123456789012", "eu-west-1", error)

    assert postfix == f"❌ Error in eu-west-1: {str(error)[:50]}"
    assert line.startswith("❌ Error in region eu-west-1 in account 123456789012")
    assert line.endswith(str(error))
    assert "because no identity-based policy allows" in line
