//! O(N) incremental sliding-window scanner for streaming token/chunk validation.

use crate::pipeline::{ScanPolicy, ScanResult, ScannerPipeline};

pub const DEFAULT_OVERLAP_BYTES: usize = 4096;

pub struct SlidingWindowScanner {
    pipeline: ScannerPipeline,
    overlap_bytes: usize,
    tail: String,
    total_bytes: usize,
}

impl SlidingWindowScanner {
    pub fn new(policy: ScanPolicy, overlap_bytes: usize) -> Self {
        Self {
            pipeline: ScannerPipeline::new(policy),
            overlap_bytes: overlap_bytes.max(64),
            tail: String::new(),
            total_bytes: 0,
        }
    }

    pub fn with_default_overlap(policy: ScanPolicy) -> Self {
        Self::new(policy, DEFAULT_OVERLAP_BYTES)
    }

    pub fn reset(&mut self) {
        self.tail.clear();
        self.total_bytes = 0;
    }

    pub fn total_bytes_scanned(&self) -> usize {
        self.total_bytes
    }

    /// Push a new stream chunk and scan only `overlap_tail + chunk` (O(N) across the stream).
    pub fn push(&mut self, chunk: &str) -> ScanResult {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        let mut window = String::with_capacity(self.tail.len() + chunk.len());
        window.push_str(&self.tail);
        window.push_str(chunk);

        let result = self.pipeline.scan(&window);

        // Keep at most `overlap_bytes` trailing UTF-8 characters for cross-chunk boundary detection.
        if window.len() <= self.overlap_bytes {
            self.tail = window;
        } else {
            let mut cut = window.len() - self.overlap_bytes;
            while cut < window.len() && !window.is_char_boundary(cut) {
                cut += 1;
            }
            self.tail = window[cut..].to_string();
        }

        result
    }
}
