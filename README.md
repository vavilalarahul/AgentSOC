# AgentSOC - Perception Layer

## Overview

AgentSOC is a modular Security Operations Center (SOC) framework designed to process authentication logs, enrich them with contextual enterprise knowledge, detect suspicious behavior, and generate standardized Enriched Incident Objects (EIOs).

This repository contains the implementation of the **Perception Layer**, which transforms raw authentication events into structured, validated security incidents ready for downstream analysis.

---

# Features

* Authentication log normalization
* Sliding-window event clustering
* Enterprise knowledge enrichment (IAM + CMDB)
* Contextual enrichment
* Risk indicator generation
* MITRE ATT&CK technique hints
* Schema validation using Pydantic
* JSON output generation
* Automated unit tests

---

# Project Structure

```
agentsoc/
│
├── api/
│   └── main.py
│
├── perception/
│   ├── normalize.py
│   ├── cluster.py
│   ├── enrich.py
│   ├── flags.py
│   ├── pipeline.py
│   └── schema.py
│
├── knowledge_store/
│   └── store.py
│
├── data/
│   ├── raw/
│   └── knowledge_store/
│
├── output/
│   └── eio_output.json
│
├── tests/
│   ├── __init__.py
│   └── test_perception.py
│
└── README.md
```

---

# Pipeline Workflow

```
Raw Authentication Logs
            │
            ▼
Normalization
            │
            ▼
Sliding Window Clustering
            │
            ▼
Knowledge Enrichment
            │
            ▼
Deviation Flag Generation
            │
            ▼
Schema Validation
            │
            ▼
Enriched Incident Object (EIO)
            │
            ▼
JSON Output
```

---

# Components

## 1. normalize.py

Reads LANL authentication logs and converts each event into a normalized format suitable for processing.

Outputs:

* User
* Source
* Target
* Event Type
* Action
* Outcome
* Raw Timestamp

---

## 2. cluster.py

Groups related authentication events using a configurable sliding time window.

Example:

```
Failure
Failure
Failure
Success
```

becomes one incident cluster instead of four separate alerts.

---

## 3. enrich.py

Adds contextual information using the internal knowledge store.

Examples include:

* User type
* Department
* Privilege tier
* Authentication strength
* Asset criticality
* Network zone

---

## 4. flags.py

Derives security indicators and deviation flags.

Examples:

* Brute-force pattern
* Cross-tier access
* Rare destination access
* High-frequency activity
* MITRE ATT&CK technique hints

---

## 5. schema.py

Validates every generated incident using Pydantic models.

Only schema-compliant incidents are exported.

---

## 6. pipeline.py

Coordinates the complete perception pipeline.

Execution order:

```
Normalize
      ↓
Cluster
      ↓
Enrich
      ↓
Generate Flags
      ↓
Validate Schema
      ↓
Generate JSON
```

---

# Running the Pipeline

Execute:

```bash
python api/main.py data/raw/auth_sample.txt
```

Expected output:

```
AgentSOC Perception Layer

Pipeline completed successfully.
Generated 2487 Enriched Incident Objects.
Results saved to:
output/eio_output.json
```

---

# Output

The pipeline generates:

```
output/eio_output.json
```

Each record follows the Enriched Incident Object (EIO) schema and contains:

* Incident ID
* Event metadata
* Actor information
* Source entity
* Target entity
* Context
* Event statistics
* Risk indicators
* Source events
* Enrichment metadata

---

# Running Tests

Run all perception tests:

```bash
python -m unittest tests.test_perception
```

Expected output:

```
...
----------------------------------------------------------------------
Ran 3 tests

OK
```

The current test suite validates:

* Single successful login
* Repeated authentication failures
* Brute-force followed by successful login

---

# Technologies Used

* Python 3
* Pydantic
* JSON
* unittest
* LANL Authentication Dataset

---

# Current Status

| Module               | Status   |
| -------------------- | -------- |
| Knowledge Store      | Complete |
| Normalization        | Complete |
| Clustering           | Complete |
| Enrichment           | Complete |
| Risk Flag Generation | Complete |
| Schema Validation    | Complete |
| Pipeline             | Complete |
| CLI                  | Complete |
| Unit Tests           | Complete |

---

# Future Enhancements

* Real-time log ingestion
* Streaming pipeline support
* SIEM integration
* Threat intelligence enrichment
* Behavioral baselines across multiple observation windows
* Additional MITRE ATT&CK mappings
* Visualization dashboard

---

# Author

Developed as part of the **AgentSOC** research project for contextual cybersecurity event analysis using the LANL authentication dataset.
