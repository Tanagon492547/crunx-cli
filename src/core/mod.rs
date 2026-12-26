pub mod distiller;
pub mod drift;
pub mod graph;
pub mod imports;
pub mod invariants;
pub mod orchestrator;
pub mod partial_report;
pub mod redactor;
pub mod scan_job;
pub mod skeleton;
pub mod stack;
pub mod verifier;

/// Fast 0-token heuristic (~4 characters per token, UTF-8 safe).
pub fn estimate_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    if chars == 0 {
        0
    } else {
        chars.div_ceil(4)
    }
}
