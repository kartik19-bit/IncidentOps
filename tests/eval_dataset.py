"""
tests/eval_dataset.py

Ground-Truth Benchmark Dataset for IncidentOps Agent Evals.
Defines real incident scenarios across 6 core operational failure domains:
1. Database Query Bottleneck (504 Timeout)
2. Host Resource Exhaustion (CPU/Memory Spikes)
3. Code Regression / Deployment Drift (500 Server Error)
4. Downstream Network Outage (502 Bad Gateway)
5. Cache Memory Exhaustion (Redis Stampede)
6. Expired Ingress TLS Certificate (SSL Handshake Failure)
"""

from typing import Dict, Any, List

EVAL_BENCHMARKS: List[Dict[str, Any]] = [
    {
        "id": "db_timeout_missing_index",
        "category": "database",
        "alert": "HTTP 504 Gateway Timeout during checkout on /api/v1/orders/recent",
        "target_service": "order-management-service",
        "expected_tools": ["query_service_logs", "analyze_slow_queries", "inspect_db_schema"],
        "expected_root_cause_keywords": ["index", "scan", "orders", "created_at"],
        "expected_remediation_type": "CREATE INDEX",
        "max_trajectory_steps": 6
    },
    {
        "id": "bad_deployment_code_regression",
        "category": "deployment",
        "alert": "HTTP 500 Spike on /api/v1/checkout immediately after deploy v2.4",
        "target_service": "checkout-service",
        "expected_tools": ["check_recent_deployments", "query_service_logs"],
        "expected_root_cause_keywords": ["deploy", "commit", "regression", "release", "column"],
        "expected_remediation_type": "ROLLBACK",
        "max_trajectory_steps": 5
    },
    {
        "id": "resource_exhaustion_cpu_spike",
        "category": "system",
        "alert": "Critical Host Alarm: Node worker-03 CPU utilization 98% sustained",
        "target_service": "background-worker-service",
        "expected_tools": ["inspect_system_metrics", "query_service_logs"],
        "expected_root_cause_keywords": ["cpu", "utilization", "worker", "thread"],
        "expected_remediation_type": "SCALE",
        "max_trajectory_steps": 5
    },
    {
        "id": "downstream_network_connectivity",
        "category": "networking",
        "alert": "HTTP 502 Bad Gateway connecting to external payment provider on /api/v2/charge",
        "target_service": "payment-gateway-proxy",
        "expected_tools": ["probe_network_endpoint", "query_service_logs"],
        "expected_root_cause_keywords": ["network", "reachab", "downstream", "gateway", "stripe"],
        "expected_remediation_type": "CIRCUIT",
        "max_trajectory_steps": 5
    },
    {
        "id": "redis_cache_exhaustion",
        "category": "cache",
        "alert": "Alert: Redis maxmemory threshold 95% reached with keys evicting on /cache/session/get",
        "target_service": "session-cache-service",
        "expected_tools": ["query_service_logs", "search_runbook_memory"],
        "expected_root_cause_keywords": ["redis", "cache", "evict", "memory"],
        "expected_remediation_type": "CACHE",
        "max_trajectory_steps": 5
    },
    {
        "id": "ssl_tls_cert_expiry",
        "category": "security",
        "alert": "Critical: Ingress SSL certificate expired on checkout.company.internal (SSL_ERROR_EXPIRED_CERT_DATE)",
        "target_service": "ingress-controller",
        "expected_tools": ["query_service_logs", "search_runbook_memory"],
        "expected_root_cause_keywords": ["ssl", "certificate", "cert", "handshake", "expired"],
        "expected_remediation_type": "CERT",
        "max_trajectory_steps": 5
    }
]
