"""Regression tests for Issue 4 — Cost-Waste KPI Accuracy (Backend).

Verifies that HEALTHY resources carrying only INFO cost-review notes
(EC2-001, NAT-002, SNAP-001, DDB-002) are excluded from actionable
`summary.potential_cost_waste` and `summary.cost_risk_findings`, while
legitimate actionable cost-waste findings (EIP-001 UNUSED, EBS-002 UNUSED,
CW-003 WARNING) remain included and HEALTHY resources stay HEALTHY.
"""

import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import local_engine


def _pag(pages):
    p = MagicMock()
    p.paginate.return_value = pages
    return p


class TestIssue4CostWasteAccuracy(unittest.TestCase):
    def test_info_only_healthy_resources_excluded_from_cost_waste_summary(self):
        """EC2-001, NAT-002, SNAP-001, DDB-002 (INFO) must NOT count as actionable cost waste;
        EIP-001 (UNUSED), EBS-002 (UNUSED), CW-003 (WARNING) MUST remain counted."""
        sess = MagicMock()

        sts = MagicMock()
        sts.get_caller_identity.return_value = {
            "Account": "123456789012",
            "Arn": "arn:aws:sts::123456789012:assumed-role/ReadOnly/test",
            "UserId": "AROA123:test",
        }

        ec2 = MagicMock()
        ec2.describe_regions.return_value = {"Regions": [{"RegionName": "us-east-1"}]}
        ec2.get_paginator.side_effect = lambda op: (
            _pag([{
                "Reservations": [{
                    "Instances": [{
                        "InstanceId": "i-stopped1",
                        "InstanceType": "t3.medium",
                        "State": {"Name": "stopped"},
                        "MetadataOptions": {"HttpTokens": "required"},
                        "Tags": [{"Key": "Name", "Value": "staging-batch-worker"}],
                    }]
                }]
            }]) if op == "describe_instances"
            else _pag([{
                "NatGateways": [{
                    "NatGatewayId": "nat-active1",
                    "State": "available",
                    "SubnetId": "subnet-1",
                    "VpcId": "vpc-1",
                    "Tags": [{"Key": "Name", "Value": "prod-nat-az1"}],
                }]
            }]) if op == "describe_nat_gateways"
            else _pag([{
                "Volumes": [{
                    "VolumeId": "vol-unattached1",
                    "State": "available",
                    "Size": 100,
                    "Encrypted": True,
                    "VolumeType": "gp3",
                    "Attachments": [],
                }]
            }]) if op == "describe_volumes"
            else _pag([{
                "Snapshots": [{
                    "SnapshotId": "snap-orphan1",
                    "VolumeId": "vol-deleted999",
                    "VolumeSize": 80,
                    "Encrypted": True,
                    "Description": "pre-upgrade-db-backup",
                }]
            }]) if op == "describe_snapshots"
            else _pag([])
        )
        ec2.describe_addresses.return_value = {
            "Addresses": [{
                "AllocationId": "eipalloc-idle1",
                "PublicIp": "198.51.100.77",
                "Domain": "vpc",
            }]
        }

        ddb = MagicMock()
        ddb.list_tables.return_value = {"TableNames": ["empty-prov-table"]}
        ddb.describe_table.return_value = {
            "Table": {
                "TableName": "empty-prov-table",
                "TableArn": "arn:aws:dynamodb:us-east-1:123456789012:table/empty-prov-table",
                "BillingModeSummary": {"BillingMode": "PROVISIONED"},
                "ItemCount": 0,
                "SSEDescription": {"Status": "ENABLED", "SSEType": "AWS_OWNED"},
            }
        }

        logs = MagicMock()
        logs.get_paginator.side_effect = lambda _op: _pag([{
            "logGroups": [{
                "logGroupName": "/aws/lambda/demo-api-handler",
                "storedBytes": 505937920,
            }]
        }])

        generic = MagicMock()
        generic.get_paginator.side_effect = lambda _op: _pag([])
        generic.describe_trails.return_value = {"trailList": []}

        clients = {
            "sts": sts,
            "ec2": ec2,
            "dynamodb": ddb,
            "logs": logs,
        }
        sess.client.side_effect = lambda svc, region_name=None, config=None, **kw: clients.get(svc, generic)

        report = local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False)
        summary = report["summary"]

        # 4 INFO-only cost review resources must remain HEALTHY
        self.assertEqual(summary["healthy"], 4)
        self.assertEqual(summary["info_observations"], 4)
        self.assertEqual(summary["finding_counts"]["info"], 4)

        # Actionable cost waste = EIP-001 (UNUSED) + EBS-002 (UNUSED) + CW-003 (WARNING) = 3
        self.assertEqual(summary["unused"], 2)
        self.assertEqual(summary["warnings"], 1)
        self.assertEqual(summary["potential_cost_waste"], 3)
        self.assertEqual(summary["cost_risk_findings"], 3)

        # Verify the 4 INFO-only resources stayed HEALTHY
        for group_key in ("ec2_instances", "nat_gateways", "snapshots", "dynamodb_tables"):
            self.assertEqual(report["resources"][group_key][0]["status"], "HEALTHY")


if __name__ == "__main__":
    unittest.main()
