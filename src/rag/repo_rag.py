"""
src/rag/repo_rag.py

Repository Audit Vector Store & Semantic Q&A RAG Engine.
Automatically indexes:
1. Executive Audit Report (chunked by sections)
2. All Multi-MCP tool findings (PyPI advisories, CVE vulnerabilities, AST smells, Secrets, CI/CD)
3. Key manifests and source files from the inspected repository

Uses ChromaDB with lightweight fast embeddings for targeted retrieval during Q&A.
"""

import os
from pathlib import Path
from typing import List, Dict, Any, Optional
import chromadb
from chromadb.config import Settings

from src.router.dispatcher import get_model_chain
from src.router.classifier import ModelTier
from langchain_core.messages import SystemMessage, HumanMessage

_default_chroma_dir = Path(os.getenv("LOCALAPPDATA", Path.home())) / "IncidentOps" / "chroma_db"
CHROMA_PERSIST_DIR = Path(os.getenv("CHROMA_PERSIST_DIR", str(_default_chroma_dir)))
CHROMA_PERSIST_DIR.mkdir(parents=True, exist_ok=True)


class RepoKnowledgeRAG:
    """
    Manages vector storage and semantic Q&A for audited repositories.
    Supports remote ChromaDB HttpClient (via CHROMA_HOST/CHROMA_PORT) or local PersistentClient outside the repo.
    """

    def __init__(self):
        chroma_host = os.getenv("CHROMA_HOST")
        chroma_port = int(os.getenv("CHROMA_PORT", "8001"))
        if chroma_host:
            self.client = chromadb.HttpClient(host=chroma_host, port=chroma_port)
        else:
            self.client = chromadb.PersistentClient(path=str(CHROMA_PERSIST_DIR))
        self.collection = self.client.get_or_create_collection(
            name="repo_audit_knowledge",
            metadata={"description": "Audited repositories, MCP findings, and architectural reports"}
        )

    def index_audit(
        self,
        audit_id: int,
        repo_target: str,
        report_markdown: str,
        mcp_findings: List[Dict[str, Any]],
        workspace_path: Optional[str] = None
    ) -> int:
        """
        Embeds and indexes all knowledge from a completed repository audit into ChromaDB.
        """
        docs: List[str] = []
        metadatas: List[Dict[str, Any]] = []
        ids: List[str] = []

        # 1. Chunk and index the final audit report
        sections = report_markdown.split("\n## ")
        for idx, sec in enumerate(sections):
            content = ("## " + sec) if idx > 0 else sec
            clean = content.strip()
            if len(clean) > 30:
                doc_id = f"audit_{audit_id}_report_sec_{idx}"
                docs.append(clean[:3500])
                metadatas.append({
                    "audit_id": audit_id,
                    "repo_target": repo_target,
                    "type": "audit_report_section",
                    "section_index": idx
                })
                ids.append(doc_id)

        # 2. Index structured MCP findings
        for f_idx, finding in enumerate(mcp_findings):
            tool = finding.get("tool", "mcp_tool")
            args = str(finding.get("args", {}))
            result = str(finding.get("result", ""))
            doc_text = f"MCP Tool: {tool}\nTarget / Query: {args}\nEvidence / Finding:\n{result}"
            
            doc_id = f"audit_{audit_id}_mcp_{f_idx}"
            docs.append(doc_text[:3000])
            metadatas.append({
                "audit_id": audit_id,
                "repo_target": repo_target,
                "type": "mcp_trajectory_finding",
                "tool": tool
            })
            ids.append(doc_id)

        if docs:
            # Delete existing chunks for this audit if re-indexed
            try:
                self.collection.delete(where={"audit_id": audit_id})
            except Exception:
                pass

            self.collection.add(
                documents=docs,
                metadatas=metadatas,
                ids=ids
            )

        return len(docs)

    async def answer_question(
        self,
        audit_id: int,
        repo_target: str,
        user_question: str
    ) -> Dict[str, Any]:
        """
        Retrieves relevant audit findings and architecture context, then answers user Q&A.
        """
        # Query ChromaDB for top-k relevant chunks matching this specific audit
        try:
            results = self.collection.query(
                query_texts=[user_question],
                n_results=5,
                where={"audit_id": audit_id}
            )
            matched_docs = results.get("documents", [[]])[0]
        except Exception:
            matched_docs = []

        context_block = "\n\n---\n\n".join(matched_docs) if matched_docs else "No specific vector matches retrieved."

        system_prompt = (
            f"You are the Principal Security Architect and Technical Advisor for the repository '{repo_target}'.\n"
            f"You are answering questions about a completed Multi-MCP audit of this repository.\n"
            f"Answer accurately, provide concrete code snippets/patches where appropriate, and cite the findings.\n\n"
            f"SEMANTIC CONTEXT RETRIEVED FROM AUDIT VECTOR STORE:\n"
            f"{context_block}"
        )

        model = get_model_chain(ModelTier.TIER_2_REASONING)
        response = await model.ainvoke([
            SystemMessage(content=system_prompt),
            HumanMessage(content=user_question)
        ])

        return {
            "answer": response.content,
            "audit_id": audit_id,
            "repo_target": repo_target,
            "sources_used": len(matched_docs)
        }


repo_rag = RepoKnowledgeRAG()
