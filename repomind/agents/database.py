"""Database engineering agent: schema design, migrations, indexing,
transactions, integrity constraints and tenant isolation."""

from __future__ import annotations

import re

from ..models import AgentResult, Kind, Severity
from .base import Agent, AuditContext


class DatabaseAgent(Agent):
    name = "database"
    category = "database"
    llm_focus = ("Review the data model: normalisation, missing indexes on columns used in filters and joins, "
                 "transaction boundaries around multi-step writes, integrity constraints and tenant isolation.")
    llm_queries = ["class Model Column ForeignKey index", "CREATE TABLE INDEX", "session commit rollback transaction", "where filter join"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx = ctx.idx
        sql_files = [f for f in idx.files.values() if f.lang == "sql"]
        models = idx.text_search(r"class \w+\((\w+\.)?(Base|Model|SQLModel|Document|DeclarativeBase)\b|@Entity|model \w+ \{|new Schema\(|CREATE TABLE|sa\.Table\(", limit=200)
        prisma = [p for p in idx.configs if p.endswith(".prisma")]
        res.facts["model_count"] = len(models)

        fks = len(idx.text_search(r"ForeignKey|REFERENCES|relationship\(|@relation|references:|ref:\s*['\"]", limit=200))
        uniq = len(idx.text_search(r"unique\s*=\s*True|UNIQUE|@unique|unique:\s*true|UniqueConstraint", limit=200))
        nullable = len(idx.text_search(r"nullable\s*=\s*False|NOT NULL|required:\s*true|CheckConstraint|CHECK\s*\(", limit=200))
        if models or sql_files or prisma:
            res.assess("schema_design", min(95, 50 + 4 * min(5, fks) + 3 * min(5, uniq) + 2 * min(5, nullable)),
                       f"{len(models)} models/tables, {fks} relations, {uniq} unique constraints, {nullable} not-null/check constraints.")
            res.assess("integrity", min(95, 35 + 8 * min(4, fks) + 6 * min(4, uniq) + 4 * min(4, nullable)),
                       f"Integrity enforced by {fks} foreign keys, {uniq} unique and {nullable} not-null/check constraints.")
        else:
            res.assess("schema_design", 45, "Database used without declared models or schema files (ad-hoc queries).")
            res.assess("integrity", 40, "No declared constraints.")

        mig = [p for p in list(idx.files) + list(idx.configs) if re.search(r"(alembic|migrations?/|prisma/migrations|flyway|liquibase|knexfile|db/migrate)", p)]
        deps = ctx.repo.all_dependencies
        document_db = deps & {"mongoose", "mongodb", "pymongo", "motor", "mongoengine", "beanie", "odmantic"}
        relational = deps & {"sqlalchemy", "sqlmodel", "django", "prisma", "@prisma/client", "sequelize", "typeorm", "pg", "mysql2",
                             "knex", "drizzle-orm", "psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "peewee", "tortoise-orm"}
        create_all = idx.text_search(r"create_all\(|sync\(\s*\{\s*(force|alter)|synchronize:\s*true", include_configs=False, limit=3)
        if document_db and not relational and not sql_files and not mig:
            res.assess("migrations", None, f"Document database ({', '.join(sorted(document_db))}): the schema lives in the "
                       "application models, so versioned migrations are optional.")
        else:
            res.assess("migrations", 92 if mig else (40 if create_all else 30),
                       f"{len(mig)} migration files." if mig else ("Schema created with create_all/sync at runtime." if create_all else "No migrations."))
            if not mig:
                res.find("migrations", "No schema migrations", Severity.medium,
                         "Schema changes are not versioned; deploying a model change to an existing database is manual and risky.",
                         "Adopt a migration tool (Alembic, Prisma Migrate, Flyway) and commit every schema change as a migration.",
                         [ctx.ev(f, ln) for f, ln, _ in create_all[:1]], kind=Kind.absence, confidence=0.8)

        indexes = len(idx.text_search(r"index\s*=\s*True|CREATE (UNIQUE )?INDEX|Index\(|@@index|@index|\.index\(|db_index\s*=\s*True|indexes\s*=", limit=200))
        filtered = set(m.group(1) for _, _, line in idx.text_search(r"filter_by\((\w+)\s*=|\.filter\(\w+\.(\w+)\s*==|WHERE\s+(\w+)\s*=", include_configs=False, limit=200)
                       for m in [re.search(r"filter_by\((\w+)|\.filter\(\w+\.(\w+)|WHERE\s+(\w+)", line)] if m and m.group(1))
        res.assess("indexing", min(95, 40 + 8 * indexes) if (models or sql_files) else 50,
                   f"{indexes} explicit indexes; columns used in filters include {', '.join(sorted(filtered)[:6]) or 'n/a'}.")
        if (models or sql_files) and indexes == 0 and len(models) >= 2:
            res.find("indexing", "No secondary indexes declared", Severity.medium,
                     "Only primary keys are indexed; lookups by other columns become full scans as tables grow.",
                     "Add indexes for columns used in WHERE, JOIN and ORDER BY clauses.", kind=Kind.absence, confidence=0.7)

        tx = idx.text_search(r"\.begin\(|transaction\.atomic|@transactional|\$transaction|BEGIN|rollback\(|with session\.begin|async with .*\.begin\(", include_configs=False, limit=50)
        commits = len(idx.text_search(r"\.commit\(\)", include_configs=False, limit=200))
        res.assess("transactions", 85 if tx else (55 if commits else 45),
                   f"{len(tx)} explicit transaction scopes / rollbacks; {commits} manual commits.")

        tenant = idx.text_search(r"\b(tenant_id|org_id|organization_id|workspace_id|account_id)\b", include_configs=False, limit=50)
        multi_user = idx.has(r"\b(user_id|owner_id)\b", include_configs=False)
        res.assess("tenant_isolation", (85 if tenant else 50) if multi_user or tenant else None,
                   f"Tenant keys found in {len({f for f, _, _ in tenant})} files." if tenant else "Per-user ownership only; no tenant key.")
