# Provenance

- **Fixture:** synthetic paper structure for the paper profile end-to-end test.
- **Paper text:** original synthetic text, CC0-1.0.
- **Cited metadata:** arXiv:2210.02534, "Time travel for knowledge graphs: live queries over
  RDF change histories", Arcangelo Massari and Silvio Peroni, 2022. Metadata was retrieved
  with the arXiv MCP `export_citations` tool; no paper body text is copied.
- **Why synthetic:** the test needs explicit Theorem/Lemma/Proof blocks and deterministic
  spans. A real paper body would add copyright and parsing noise without testing the kernel
  contract more deeply.
