Historical language-aware sandbox implementation note

The current repository contains a language-aware sandbox runner with Python,
JavaScript and TypeScript execution paths. A Java executor image is also
present, but Java is not currently a supported repository source-discovery or
automatic repair workflow.

The current implementation and safe deployment instructions are in:

- README.md
- docs/PHASE3_RUNBOOK.md
- docs/PHASE3_IMPLEMENTATION_STATUS.md

Do not apply old sandbox archives or copy individual files over the current
source tree. The sandbox runner, worker integration and Docker Compose services
are already part of the current Phase 3 source snapshot.
