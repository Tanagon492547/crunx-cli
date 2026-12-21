use std::path::Path;

use tree_sitter::{Language, Node, Parser};

const FALLBACK_MAX_LINES: usize = 25;
const MAX_DECLARATION_CHARS: usize = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedLanguage {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
}

impl SupportedLanguage {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "py" => Some(Self::Python),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    fn ts_language(self) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

/// Extracts AST-based API skeletons (signatures, structs, traits, interfaces, classes)
/// for Hop 1–2 dependency files so function bodies do not blow the 4K–8K token budget.
pub fn extract_skeleton(path: &Path, source: &str) -> String {
    let Some(lang) = SupportedLanguage::from_path(path) else {
        return fallback_preview(source);
    };

    let mut parser = Parser::new();
    if parser.set_language(&lang.ts_language()).is_err() {
        return fallback_preview(source);
    }

    let Some(tree) = parser.parse(source, None) else {
        return fallback_preview(source);
    };

    let mut out = Vec::new();
    collect_node_skeletons(tree.root_node(), source, &mut out, 0);

    if out.is_empty() {
        fallback_preview(source)
    } else {
        out.join("\n")
    }
}

fn collect_node_skeletons(node: Node<'_>, source: &str, out: &mut Vec<String>, depth: usize) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let kind = child.kind();

        if kind == "export_statement" {
            collect_node_skeletons(child, source, out, depth);
            continue;
        }

        if is_function_like(kind) {
            out.push(format_signature_without_body(child, source, depth));
            continue;
        }

        if is_container_like(kind) {
            let header = format_container_header(child, source, depth);
            out.push(header);
            if let Some(body) = child.child_by_field_name("body") {
                collect_node_skeletons(body, source, out, depth + 1);
            }
            continue;
        }

        if is_type_or_const_decl(kind) {
            let text = slice_capped(&source[child.byte_range()], MAX_DECLARATION_CHARS);
            out.push(indent_lines(&text, depth));
        }
    }
}

fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "function_signature"
            | "function_signature_item"
            | "method_definition"
            | "method_declaration"
            | "function_definition"
    )
}

fn is_container_like(kind: &str) -> bool {
    matches!(
        kind,
        "impl_item" | "trait_item" | "class_declaration" | "class_definition"
    )
}

fn is_type_or_const_decl(kind: &str) -> bool {
    matches!(
        kind,
        "struct_item"
            | "enum_item"
            | "type_item"
            | "const_item"
            | "interface_declaration"
            | "type_alias_declaration"
            | "type_declaration"
    )
}

fn format_signature_without_body(node: Node<'_>, source: &str, depth: usize) -> String {
    let sig_end = node
        .child_by_field_name("body")
        .map(|b| b.start_byte())
        .unwrap_or_else(|| node.end_byte());
    let raw = source[node.start_byte()..sig_end].trim_end();
    indent_lines(&format!("{raw} {{ ... }}"), depth)
}

fn format_container_header(node: Node<'_>, source: &str, depth: usize) -> String {
    let header_end = node
        .child_by_field_name("body")
        .map(|b| b.start_byte())
        .unwrap_or_else(|| node.end_byte());
    let raw = source[node.start_byte()..header_end].trim_end();
    indent_lines(&format!("{raw} {{ ... }}"), depth)
}

fn indent_lines(text: &str, depth: usize) -> String {
    if depth == 0 {
        return text.to_string();
    }
    let pad = "  ".repeat(depth);
    text.lines()
        .map(|line| format!("{pad}{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn slice_capped(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}\n// ...[truncated]")
    }
}

/// Returns `true` for the 5 full tree-sitter languages plus 15+ extended source extensions.
pub fn is_scannable_source_file(path: &Path) -> bool {
    if SupportedLanguage::from_path(path).is_some() {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase) else {
        return false;
    };
    matches!(
        ext.as_str(),
        "vue"
            | "svelte"
            | "astro"
            | "php"
            | "java"
            | "kt"
            | "kts"
            | "cs"
            | "dart"
            | "rb"
            | "swift"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "sql"
            | "sh"
    )
}

fn fallback_preview(source: &str) -> String {
    const SIGNATURE_KEYWORDS: &[&str] = &[
        "class ",
        "interface ",
        "struct ",
        "enum ",
        "function ",
        "def ",
        "fn ",
        "pub ",
        "public ",
        "private ",
        "protected ",
        "export ",
        "CREATE TABLE",
        "ALTER TABLE",
        "<script",
    ];
    let sig_lines: Vec<&str> = source
        .lines()
        .filter(|l| {
            let trimmed = l.trim();
            !trimmed.is_empty() && SIGNATURE_KEYWORDS.iter().any(|kw| trimmed.contains(kw))
        })
        .take(FALLBACK_MAX_LINES)
        .collect();
    if !sig_lines.is_empty() {
        return sig_lines.join("\n");
    }
    source
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(FALLBACK_MAX_LINES)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rust_skeleton_without_function_bodies() {
        let src = r#"
pub struct User {
    pub id: u64,
}

impl User {
    pub fn greet(&self, prefix: &str) -> String {
        let secret_logic = "do not include in skeleton";
        format!("{prefix}: {} {secret_logic}", self.id)
    }
}

pub fn helper(x: i32) -> i32 {
    let hidden_body = x * 42;
    hidden_body + 1
}
"#;
        let skel = extract_skeleton(Path::new("demo.rs"), src);
        assert!(skel.contains("pub struct User"));
        assert!(skel.contains("pub fn greet(&self, prefix: &str) -> String"));
        assert!(skel.contains("pub fn helper(x: i32) -> i32"));
        assert!(!skel.contains("do not include in skeleton"));
        assert!(!skel.contains("hidden_body"));
    }

    #[test]
    fn extracts_typescript_skeleton_without_method_bodies() {
        let src = r#"
export interface AuthConfig {
    issuer: string;
}

export class AuthService {
    verifyToken(token: string): boolean {
        const internalDetail = token.length > 10;
        return internalDetail;
    }
}

export function createAuth(cfg: AuthConfig): AuthService {
    console.log("body omitted", cfg.issuer);
    return new AuthService();
}
"#;
        let skel = extract_skeleton(Path::new("auth.ts"), src);
        assert!(skel.contains("interface AuthConfig"));
        assert!(skel.contains("class AuthService"));
        assert!(skel.contains("verifyToken(token: string): boolean"));
        assert!(skel.contains("function createAuth(cfg: AuthConfig): AuthService"));
        assert!(!skel.contains("internalDetail"));
        assert!(!skel.contains("body omitted"));
    }

    #[test]
    fn recognizes_extended_languages_and_extracts_signature_fallback() {
        for ext in ["vue", "svelte", "astro", "php", "java", "kt", "cs", "dart", "rb", "swift", "c", "cpp", "h", "hpp", "sql", "sh"] {
            let p = std::path::PathBuf::from(format!("demo.{ext}"));
            assert!(is_scannable_source_file(&p), "expected .{ext} to be scannable");
        }
        assert!(!is_scannable_source_file(Path::new("README.md")));
        assert!(!is_scannable_source_file(Path::new("image.png")));

        let php_src = "<?php\n// comment line\n$tmp = 1;\npublic class AuthController {\n    public function login($user) {\n        return true;\n    }\n}\n";
        let preview = extract_skeleton(Path::new("AuthController.php"), php_src);
        assert!(preview.contains("public class AuthController"));
        assert!(preview.contains("public function login($user)"));
        assert!(!preview.contains("$tmp = 1;"));
    }
}
