"""Rough list-price estimates (USD, on-demand, us-east-1 / eastus, Nov 2026).

These are *estimates* used to rank savings, not invoices. Override any value in
infralens.yaml under provider_options.<cloud>.prices.
"""

HOURS_PER_MONTH = 730

AWS = {
    "ebs_gb_month": {"gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015,
                     "standard": 0.05},
    "snapshot_gb_month": 0.05,
    "eip_hour": 0.005,
    "ec2_hour": {
        "t3.nano": 0.0052, "t3.micro": 0.0104, "t3.small": 0.0208, "t3.medium": 0.0416,
        "t3.large": 0.0832, "t3.xlarge": 0.1664, "m5.large": 0.096, "m5.xlarge": 0.192,
        "m5.2xlarge": 0.384, "c5.large": 0.085, "c5.xlarge": 0.17, "r5.large": 0.126,
        "r5.xlarge": 0.252, "m6i.large": 0.096, "m6i.xlarge": 0.192, "t2.micro": 0.0116,
    },
    "ec2_hour_default": 0.10,
    "rds_hour": {"db.t3.micro": 0.017, "db.t3.small": 0.034, "db.t3.medium": 0.068,
                 "db.m5.large": 0.171, "db.r5.large": 0.24},
    "rds_hour_default": 0.10,
    "rds_storage_gb_month": 0.115,
    "nat_gateway_hour": 0.045,
    "eks_cluster_hour": 0.10,
    "lb_hour": 0.0225,
}

AZURE = {
    "disk_gb_month": {"Premium_LRS": 0.135, "StandardSSD_LRS": 0.075, "Standard_LRS": 0.045},
    "public_ip_hour": 0.005,
}


def aws_ec2_monthly(instance_type: str) -> float:
    return round(AWS["ec2_hour"].get(instance_type, AWS["ec2_hour_default"]) * HOURS_PER_MONTH, 2)


def aws_rds_monthly(instance_class: str, storage_gb: int = 0) -> float:
    compute = AWS["rds_hour"].get(instance_class, AWS["rds_hour_default"]) * HOURS_PER_MONTH
    return round(compute + storage_gb * AWS["rds_storage_gb_month"], 2)


def aws_ebs_monthly(size_gb: int, volume_type: str = "gp3") -> float:
    return round(size_gb * AWS["ebs_gb_month"].get(volume_type, 0.08), 2)
