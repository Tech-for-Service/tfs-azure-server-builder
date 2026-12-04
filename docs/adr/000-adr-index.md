# ADR 000: Architecture Decision Records Index

This directory contains records of architectural decisions made in the TFS Azure Server Builder project.

## ADR Index

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [001](001-tcp-forwarding-enabled.md) | Keep TCP Forwarding Enabled (Accept OpenSSH Default) | Accepted | 2025-01-18 |
| [002](002-shared-storage-account.md) | Shared Storage Account for Compliance Reports | Accepted | 2025-01-18 |

## What is an ADR?

An Architecture Decision Record (ADR) captures an important architectural decision made along with its context and consequences. ADRs help teams:

- Understand why certain design decisions were made
- Onboard new team members faster
- Avoid revisiting already-settled decisions
- Document trade-offs and alternatives considered

## ADR Format

Each ADR follows this structure:

- **Status**: Accepted, Proposed, Deprecated, or Superseded
- **Context**: The issue or situation motivating the decision
- **Decision**: The change or approach we're proposing or have agreed to
- **Consequences**: The positive and negative outcomes of the decision
- **Alternatives Considered**: Other options that were evaluated
- **References**: Links to related documentation or discussions

## Creating a New ADR

1. Copy an existing ADR as a template
2. Number it sequentially (e.g., `003-new-decision.md`)
3. Fill in all sections
4. Update this index
5. Commit with a descriptive message
