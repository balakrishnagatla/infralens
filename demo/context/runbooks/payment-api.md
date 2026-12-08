---
services: [payment-api]
checks: [alarm_firing, log_error_spike]
---
# payment-api: 5xx rate and error spikes

1. Check the latest deploy of payment-api; roll back if the spike started right after it.
2. Look at the database connection pool (max 20); exhaustion shows as `connection pool exhausted`.
3. If upstream timeouts dominate, check the card processor status page before scaling.
4. Page the payments on-call if the 5xx rate stays above 50 for 15 minutes.
