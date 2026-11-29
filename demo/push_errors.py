"""Push a burst of ERROR log lines to a CloudWatch log group (to trigger an error-spike finding)."""
import sys
import time

import boto3

group = sys.argv[1] if len(sys.argv) > 1 else "/demo/payment-api"
logs = boto3.client("logs")
stream = f"demo-{int(time.time())}"
logs.create_log_stream(logGroupName=group, logStreamName=stream)
now = int(time.time() * 1000)
msgs = ["ERROR connection pool exhausted (max=20)", "ERROR POST /v1/charge 503 upstream timeout"]
logs.put_log_events(logGroupName=group, logStreamName=stream,
                    logEvents=[{"timestamp": now - (60 - i) * 1000, "message": msgs[i % 2]} for i in range(60)])
print(f"pushed 60 ERROR lines to {group}")
