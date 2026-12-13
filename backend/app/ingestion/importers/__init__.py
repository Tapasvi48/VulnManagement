"""Scanner importers that feed the ingestion pipeline through its public entry point
(app.ingestion.pipeline.run_ingestion): Qualys VMDR, Rapid7 InsightVM, Tenable.io and a generic
CSV / JSON importer with a column mapping.

Each importer turns the scanner's API answer or export file into a canonical file the pipeline
already parses (a .nessus XML for a complete scan, a Tenable-style CSV for a partial export),
records a ScanImport and runs the pipeline on it, so asset identity, grouping, lifecycle and
scoring stay in one place.
"""
