pub mod fs_guard;
pub mod html;
mod html_style;
pub mod markdown;
pub mod model;

use model::ScanReport;

/// Trait-First Extensibility:
/// - Phase 1: `MarkdownReporter` renders `.md` from the intermediate JSON `ScanReport`.
/// - Phase 4: `HtmlReporter` renders `--format html` (0 Token) from the same model.
pub trait Reporter: Send + Sync {
    fn extension(&self) -> &'static str;
    fn render(&self, report: &ScanReport) -> String;
}
