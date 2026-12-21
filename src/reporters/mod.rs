pub mod fs_guard;
pub mod markdown;
pub mod model;

use model::ScanReport;

/// Trait-First Extensibility:
/// - `MarkdownReporter` renders token-efficient `.md` reports from the intermediate JSON `ScanReport`.
pub trait Reporter: Send + Sync {
    fn extension(&self) -> &'static str;
    fn render(&self, report: &ScanReport) -> String;
}
