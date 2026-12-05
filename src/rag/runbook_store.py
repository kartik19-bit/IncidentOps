"""
src/rag/runbook_store.py

Episodic Memory & Historical Incident RAG.
Stores and semantically retrieves past SRE post-mortems, operational runbooks,
and remediation procedures using ChromaDB.
"""

from pathlib import Path
from typing import List, Dict, Any, Optional
import chromadb
from chromadb.config import Settings

from src.config import settings

CHROMA_DATA_DIR = settings.BASE_DIR / "demo_data" / "chroma_db"

# Canonical SRE Historical Post-Mortems, GitHub Outages, Cloud Docs & Vulnerabilities
SEED_INCIDENT_RUNBOOKS = [
    {
        "id": "RB-001-DB-TIMEOUT",
        "title": "Post-Mortem: Unindexed Order Table Full Scans (504 Gateway Timeout)",
        "source": "GitHub Production Outage & SRE Post-Mortem",
        "symptoms": "HTTP 504 Gateway Timeout during checkout on /api/v1/orders/recent. High query latency on SELECT COUNT(*) from orders table. Database pool QueuePool limit reached.",
        "root_cause": "Missing composite index on orders table filtering by created_at and status, forcing synchronous full table scans.",
        "remediation": "Execute non-blocking DDL: CREATE INDEX idx_orders_created_at_status ON orders(created_at, status);",
        "service": "order-management-service"
    },
    {
        "id": "RB-002-POOL-EXHAUSTION",
        "title": "Runbook: SQLAlchemy / AsyncPG Connection Pool Starvation",
        "source": "Google Cloud Architecture & SRE Book",
        "symptoms": "QueuePool limit of size 20 overflow 10 reached. HTTP 503 Service Unavailable. Requests timing out waiting for DB connection handle.",
        "root_cause": "Leaked database session context managers inside async background tasks without proper try/finally closing.",
        "remediation": "Recycle idle connections, increase pool max_overflow to 50, and audit session.close() in worker loop.",
        "service": "checkout-service"
    },
    {
        "id": "RB-003-DEPLOY-REGRESSION",
        "title": "Post-Mortem: Code Drift and Schema Mismatch Post-Release",
        "source": "GitLab CI/CD Release Post-Mortem",
        "symptoms": "HTTP 500 OperationalError: no such column or undefined column immediately after production deployment.",
        "root_cause": "Application code release deployed before database schema migration completed.",
        "remediation": "Apply missing backward-compatible column migration or trigger fast rollback to previous git tag.",
        "service": "order-management-service"
    },
    {
        "id": "RB-004-HOST-CPU-PEG",
        "title": "Runbook: Pod CPU Starvation and Event Loop Blocking",
        "source": "Kubernetes Production Best Practices (K8s Docs)",
        "symptoms": "Host CPU utilization >95%. Kubernetes node throttling CPU shares. Event loop latency exceeding 5000ms across all endpoints.",
        "root_cause": "CPU-bound cryptographic operations or synchronous regex parsing executed inside the main async event loop.",
        "remediation": "Offload CPU-bound task to concurrent.futures.ThreadPoolExecutor or horizontal pod autoscaler (HPA).",
        "service": "auth-service"
    },
    {
        "id": "RB-005-DOWNSTREAM-OUTAGE",
        "title": "Runbook: Payment Gateway Downstream Outage & Thundering Herd",
        "source": "Stripe/PayPal Integration Engineering Docs",
        "symptoms": "HTTP 502 Bad Gateway connecting to external payment provider. SocketTimeoutExceptions cascading up ingress proxy.",
        "root_cause": "Downstream payment API degraded without client-side timeout or circuit breaker, consuming all ingress worker threads.",
        "remediation": "Trip circuit breaker pattern, fallback to async checkout queue, and set aggressive 2000ms socket timeouts.",
        "service": "payment-gateway-proxy"
    },
    {
        "id": "RB-006-REDIS-OOM-EVICTION",
        "title": "Post-Mortem: Redis Cache Eviction & Database Thundering Herd",
        "source": "AWS ElastiCache Incident Reports",
        "symptoms": "Redis memory usage >95%. maxmemory-policy volatile-lru evicting session tokens. Sudden 20x spike in database read QPS.",
        "root_cause": "Cache keys created without TTL (Time-To-Live) during seasonal flash sale, causing memory exhaustion and cache stampede.",
        "remediation": "Enforce mandatory TTL on all cache set operations, switch eviction policy to allkeys-lru, and add single-flight query coalescing.",
        "service": "session-cache-service"
    },
    {
        "id": "RB-007-K8S-OOMKILLED",
        "title": "Runbook: Kubernetes Container OOMKilled (Exit Code 137)",
        "source": "Google Kubernetes Engine (GKE) Troubleshooting Docs",
        "symptoms": "Pods crashing with OOMKilled status. Container restarted with Exit Code 137. Sudden 502 Bad Gateway during peak ingest.",
        "root_cause": "JVM/Node heap allocated without cgroup v2 awareness, exceeding Kubernetes memory resource limits.",
        "remediation": "Tune container memory limits to 1.5x heap, enable -XX:+UseContainerSupport, and configure graceful pod termination grace period.",
        "service": "ingestion-worker"
    },
    {
        "id": "RB-008-CVE-DEPENDENCY-DENIAL",
        "title": "Vulnerability Advisory: ReDoS & Input Exploitation (CVE-2023-34462)",
        "source": "NIST National Vulnerability Database (NVD) & GitHub Security Advisory",
        "symptoms": "Host CPU utilization spikes to 100% on specific HTTP endpoints with malformed JSON or regex payload. Event loop freeze.",
        "root_cause": "Catastrophic backtracking Regular Expression Denial of Service (ReDoS) vulnerability in unpatched dependency parser.",
        "remediation": "Upgrade affected library to latest patched minor version or enforce strict input length validation before regex evaluation.",
        "service": "api-gateway"
    },
    {
        "id": "RB-009-SSL-CERT-EXPIRY",
        "title": "Post-Mortem: Ingress TLS/SSL Certificate Expiration Outage",
        "source": "Cloudflare / Let's Encrypt Incident Compendium",
        "symptoms": "Browser SSL_ERROR_EXPIRED_CERT_DATE. API clients failing with certificate verify failed: certificate has expired.",
        "root_cause": "Cert-manager ACME automated certificate renewal failed due to DNS challenge token rate limiting.",
        "remediation": "Force immediate emergency cert issuance via fallback HTTP-01 challenge and set alert threshold at 30 days prior to expiry.",
        "service": "ingress-controller"
    },
    {
        "id": "RB-010-CASSANDRA-GC-PAUSE",
        "title": "Runbook: Distributed DB Stop-the-World Major GC Pauses",
        "source": "Netflix TechBlog & Datastax SRE Guidelines",
        "symptoms": "P99 read latency spikes to 8,000ms. Node marked UNREACHABLE by cluster gossip protocol. Heap memory usage sawtooth pattern.",
        "root_cause": "Tombstone accumulation from massive DELETE statements triggering Stop-The-World garbage collection cycles.",
        "remediation": "Lower gc_grace_seconds, trigger manual nodetool compact, and rewrite queries to avoid unbounded range tombstones.",
        "service": "timeseries-db"
    }
]


class RunbookStore:
    """Manages semantic indexing and retrieval of past incident runbooks."""

    def __init__(self):
        CHROMA_DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(
            path=str(CHROMA_DATA_DIR),
            settings=Settings(anonymized_telemetry=False)
        )
        self.collection = self.client.get_or_create_collection(
            name="incident_runbooks",
            metadata={"hnsw:space": "cosine"}
        )
        self._ensure_seed_data()

    def _ensure_seed_data(self):
        """Seeds the collection if empty, or updates existing entries."""
        if self.collection.count() < len(SEED_INCIDENT_RUNBOOKS):
            ids = [rb["id"] for rb in SEED_INCIDENT_RUNBOOKS]
            documents = [
                f"{rb['title']}\nSource: {rb.get('source', 'SRE Docs')}\nSymptoms: {rb['symptoms']}\nRoot Cause: {rb['root_cause']}\nRemediation: {rb['remediation']}"
                for rb in SEED_INCIDENT_RUNBOOKS
            ]
            metadatas = [
                {
                    "title": rb["title"],
                    "source": rb.get("source", "SRE Docs"),
                    "service": rb["service"],
                    "root_cause": rb["root_cause"],
                    "remediation": rb["remediation"]
                }
                for rb in SEED_INCIDENT_RUNBOOKS
            ]
            self.collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

    def search_similar_incidents(self, query: str, top_k: int = 2) -> List[Dict[str, Any]]:
        """
        Performs semantic vector search over past post-mortems and runbooks.
        Returns the top matching historical incidents.
        """
        results = self.collection.query(query_texts=[query], n_results=top_k)
        matches = []
        if results and results.get("ids") and len(results["ids"]) > 0:
            for idx in range(len(results["ids"][0])):
                matches.append({
                    "id": results["ids"][0][idx],
                    "document": results["documents"][0][idx],
                    "metadata": results["metadatas"][0][idx],
                    "distance": results["distances"][0][idx] if results.get("distances") else 0.0
                })
        return matches


# Global singleton instance
runbook_store = RunbookStore()
