# com-acme-text-tools

Reference 3rd-party signed reverse-domain nodelet_extension WebAssembly pack under AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/.

## Namespace and Verbs

- Reverse-domain namespace: com.acme.texttools
- Exported canonical verbs: ext:com.acme.texttools:count_words plus ext:com.acme.texttools:normalize_text
- Strict sandbox bounds: max_memory_pages 32 (2 MiB, within the 64-page / 4 MiB ceiling), max_fuel 250000 (within the 1000000 ceiling) plus timeout_ms 500 (within the 2000 ms ceiling).

## Build and Sign Workflow

Compile for wasm32-unknown-unknown in release profile then sign extension.gaplune using aep-nodelet sign with FIPS 204 ML-DSA-65 plus SHA-256 pinning before mounting through aep-extension-loader.
